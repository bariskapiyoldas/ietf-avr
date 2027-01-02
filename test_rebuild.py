import tempfile
import unittest
from dataclasses import asdict
from itertools import permutations
from pathlib import Path

import test_avr
from agent import Agent, provision_agent
from avr import Denied, Ed25519PrivateKey, digest, sign
from guarded import Health
from journal import Journaled, provision
from rebuild import Rebuilt, rebuild


class RebuildTests(unittest.TestCase):
    """R1 has an operation in some state, then the coordinator's journal is lost."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.old_key, self.new_key, self.x, self.o = [
            Ed25519PrivateKey.generate() for _ in range(4)]
        self.f = test_avr.AVRTests()
        self.f.setUp()
        base = self.f.c
        self.devices = list(base.devices.values())
        self.groups, self.policy, self.vendor = base.groups, base.policy, base.vendor
        provision(self.root / "old.db")
        self.old = self.f.c = Journaled(
            self.devices, self.groups, self.policy, self.vendor,
            path=self.root / "old.db", executor=self.x.public_key(),
            observer=self.o.public_key(), key=self.old_key)
        self.agents = {}
        for d in self.devices:
            provision_agent(self.root / (d.name + ".db"))
            self.agents[d.name] = self.agent(d.name)
        self.traffic = []

    def agent(self, name, boot="boot-1"):
        return Agent(name, self.old_key.public_key(),
                     path=self.root / (name + ".db"), boot_id=boot)

    def drain_order(self):
        self.grant, self.sig = self.f.reserve()
        return self.old.start_drain(self.grant, self.sig, 10)

    def deliver(self, order, name="R1"):
        return self.agents[name].drain(
            *order, 10, running=self.f.old, drain=lambda: self.traffic.append("drain"))

    def survey(self, name):
        report = self.agents[name].adopt(self.new_key.public_key(), 1)
        return report, sign(self.x, report)

    def rebuild(self, surveys=None, *, path="new.db", withdrawn=(), observed=20):
        surveys = surveys or {d.name: self.survey(d.name) for d in self.devices}
        for d in self.devices:
            d.observed, d.drained = observed, False
        return rebuild(
            surveys, path=self.root / path, devices=self.devices, groups=self.groups,
            policy=self.policy, vendor=self.vendor, executor=self.x.public_key(),
            observer=self.o.public_key(), key=self.new_key, number=1, withdrawn=withdrawn,
            surveyed_at=20)

    def admit(self, c, name="R2"):
        self.f.c = c
        return self.f.reserve(name, 20)

    # What goes wrong without the procedure

    def test_empty_journal_admits_the_peer_while_r1_is_drained(self):
        self.deliver(self.drain_order())
        provision(self.root / "empty.db")
        empty = Journaled(
            self.devices, self.groups, self.policy, self.vendor,
            path=self.root / "empty.db", executor=self.x.public_key(),
            observer=self.o.public_key(), key=self.new_key)
        for d in self.devices:
            d.observed = 20  # the inventory does not show the drain
        self.admit(empty)  # both routers can now be out of service

    def test_reading_devices_without_a_new_key_misses_a_delayed_order(self):
        order = self.drain_order()  # still in the network
        with self.agents["R1"]._write() as db:
            self.assertFalse(db.execute("SELECT 1 FROM operations").fetchone())
        self.assertEqual(self.deliver(order), "drained")  # arrives after the reading

    # The procedure

    def test_unfinished_operation_blocks_the_peer(self):
        self.deliver(self.drain_order())
        c = self.rebuild()
        self.assertEqual([(d, s) for d, _, s in c.holds()], [("R1", "drained")])
        for name, reason in (("R1", "held"), ("R2", "unavailability")):
            with self.assertRaisesRegex(Denied, reason):
                self.admit(c, name)
        self.assertFalse(any(d.drained for d in self.devices))

    def test_idle_domain_admits_one_operation(self):
        c = self.rebuild()
        self.assertEqual(c.holds(), [])
        self.admit(c)

    def test_delayed_order_is_refused_after_the_report(self):
        order = self.drain_order()
        self.rebuild()
        with self.assertRaisesRegex(Denied, "untrusted"):
            self.deliver(order)
        self.assertEqual(self.traffic, [])

    def test_every_order_of_delivery_and_reports(self):
        """A delayed drain order lands before, between or after the two reports."""
        seen = set()
        for number, sequence in enumerate(permutations(("order", "R1", "R2"))):
            with self.subTest(sequence=sequence):
                if number:
                    self.doCleanups()
                    self.setUp()
                order, surveys = self.drain_order(), {}
                for event in sequence:
                    if event != "order":
                        surveys[event] = self.survey(event)
                        continue
                    try:
                        self.deliver(order)
                    except Denied:
                        pass
                c = self.rebuild(surveys)
                delivered = bool(self.traffic)
                self.assertEqual(delivered, sequence.index("order") < sequence.index("R1"))
                self.assertEqual(delivered, bool(c.holds()))
                seen.add(delivered)
        self.assertEqual(seen, {True, False})

    def test_silent_device_stops_the_rebuild(self):
        with self.assertRaisesRegex(Denied, "every device"):
            self.rebuild({"R1": self.survey("R1")})
        self.assertFalse((self.root / "new.db").exists())

    def test_report_for_another_key_or_device_is_refused(self):
        good = {n: self.survey(n) for n in self.agents}
        with self.assertRaisesRegex(Denied, "wrong report"):
            self.rebuild({"R1": good["R2"], "R2": good["R1"]})
        report = dict(good["R1"][0], key="00" * 32)
        with self.assertRaisesRegex(Denied, "predates"):
            self.rebuild(dict(good, R1=(report, sign(self.x, report))))
        with self.assertRaisesRegex(Denied, "untrusted"):
            self.rebuild(dict(good, R1=(report, good["R1"][1])))

    def test_health_older_than_the_survey_is_refused(self):
        with self.assertRaisesRegex(Denied, "after the survey"):
            self.rebuild(observed=19)

    def test_new_key_survives_agent_restart_and_old_key_cannot_return(self):
        order = self.drain_order()
        self.survey("R1")
        self.agents["R1"] = self.agent("R1", "boot-2")
        with self.assertRaisesRegex(Denied, "untrusted"):
            self.deliver(order)
        with self.assertRaisesRegex(Denied, "retired key"):
            self.agents["R1"].adopt(self.old_key.public_key(), 2)

    def test_holds_and_withdrawals_survive_another_restart(self):
        self.deliver(self.drain_order())
        c = self.rebuild(withdrawn=[digest(b"bad build")])
        again = Rebuilt(
            self.devices, self.groups, self.policy, self.vendor, path=self.root / "new.db",
            executor=self.x.public_key(), observer=self.o.public_key(), key=self.new_key)
        self.assertEqual(again.holds(), c.holds())
        self.assertTrue(again.is_withdrawn(digest(b"bad build")))
        with self.assertRaisesRegex(Denied, "stale authority"):
            c.withdraw_message(c.holds()[0][1], "restore")

    def test_evidence_releases_the_hold(self):
        self.deliver(self.drain_order())
        c = self.rebuild()
        token = c.holds()[0][1]
        message = c.withdraw_message(token, "restore")
        self.agents["R1"].restore(*message, restore=lambda: 22)
        r = self.agents["R1"].receipt(token, running=self.f.old, boot=self.f.old)
        h = Health(token, "R1", 22, 24, True)
        with self.assertRaisesRegex(Denied, "interval"):
            c.release_hold(25, r, sign(self.x, asdict(r)), h, sign(self.o, asdict(h)))
        self.assertTrue(c.holds())
        c.release_hold(24, r, sign(self.x, asdict(r)), h, sign(self.o, asdict(h)))
        self.assertEqual(c.holds(), [])
        self.devices[1].observed = 24
        self.f.c = c
        self.f.reserve("R2", 24)


if __name__ == "__main__":
    unittest.main()
