import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

import test_avr
from agent import Agent, provision_agent
from avr import Denied, Ed25519PrivateKey, digest, sign
from guarded import Health
from journal import Journaled, provision


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.path, self.agent_path = root / "journal.db", root / "r1.db"
        provision(self.path)
        provision_agent(self.agent_path)
        self.key, self.x, self.o = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.f = test_avr.AVRTests()
        self.f.setUp()
        self.runs = []
        self.restart()
        self.agent = self.new_agent()

    def restart(self):
        a = self.f.c
        self.c = self.f.c = Journaled(
            list(a.devices.values()),
            a.groups,
            a.policy,
            a.vendor,
            path=self.path,
            executor=self.x.public_key(),
            observer=self.o.public_key(),
            key=self.key,
        )
        return self.c

    def new_agent(self, name="R1", boot_id="boot-1"):
        return Agent(name, self.key.public_key(), path=self.agent_path, boot_id=boot_id)

    def decide(self):
        self.grant, self.sig = self.f.reserve()
        self.c.authorize_drain(self.grant, self.sig, 10)
        self.c.devices["R1"].drained = True
        return self.c.start_decision(self.grant, self.sig, 11, "req-1")

    def install(self, image):
        self.runs.append(digest(image))
        return 12

    def run_agent(self, decision, *, now=11, install=None, running=None, image=None):
        return self.agent.execute(
            *decision,
            now,
            running=running or self.f.old,
            image=image or self.f.new,
            install=install or self.install,
        )

    def finish(self, running, approved=False):
        token = digest(self.sig)
        r = self.agent.receipt(token, running=running, boot=running)
        h = Health(token, "R1", 16, 18, True)
        self.c.devices["R1"].drained = False
        return self.c.reconcile(
            self.grant["id"], 18, r, sign(self.x, asdict(r)),
            h, sign(self.o, asdict(h)), approved_fallback=approved,
        )

    def test_repeated_delivery_installs_once(self):
        decision = self.decide()
        self.assertEqual(self.run_agent(decision), "installed")
        self.agent = self.new_agent()
        self.assertEqual(self.run_agent(decision, now=50), "installed")
        self.assertEqual(len(self.runs), 1)
        self.assertEqual(self.finish(digest(self.f.new)), "verified")

    def test_lost_reply_returns_the_same_decision(self):
        decision = self.decide()
        self.restart()
        again = self.c.start_decision(self.grant, self.sig, 40, "req-1")
        self.assertEqual(again, decision)
        with self.assertRaisesRegex(Denied, "another request"):
            self.c.start_decision(self.grant, self.sig, 11, "req-2")

    def test_late_decision_does_not_start(self):
        decision = self.decide()
        with self.assertRaisesRegex(Denied, "latest start"):
            self.run_agent(decision, now=decision[0]["latest_start"])
        self.assertEqual(self.runs, [])

    def test_installer_failure_is_not_retried_or_released(self):
        decision = self.decide()

        def broken(image):
            raise OSError("power lost")

        with self.assertRaises(OSError):
            self.run_agent(decision, install=broken)
        self.agent = self.new_agent()
        self.assertEqual(self.run_agent(decision), "started")
        self.assertEqual(self.runs, [])
        with self.assertRaisesRegex(Denied, "terminal"):
            self.agent.receipt(digest(self.sig), running=self.f.old, boot=self.f.old)
        with self.assertRaisesRegex(Denied, "already started"):
            self.agent.revoke(*self.c.revoke_message(self.grant["id"]), restore=lambda: 13)
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 12)

    def interrupted_install(self):
        decision = self.decide()

        def broken(image):
            raise OSError("power lost")

        with self.assertRaises(OSError):
            self.run_agent(decision, install=broken)
        return digest(self.sig)

    def recover(self, token, running, next_boot=None):
        return self.agent.recover(
            token, 14, running=running, next_boot=next_boot or running,
            restore=lambda: None,
        )

    def test_restart_settles_an_interrupted_install_without_an_operator(self):
        for running, outcome, state in (
            ("old", "interrupted", "restored_exposure_open"),
            ("new", "installed", "verified"),
        ):
            with self.subTest(running=running):
                self.setUp()
                token = self.interrupted_install()
                image = self.f.old if running == "old" else digest(self.f.new)
                (late,) = self.c.overdue(40)
                self.assertIn("restart", late[2])
                with self.assertRaisesRegex(Denied, "restart"):
                    self.recover(token, image)
                self.agent = self.new_agent(boot_id="boot-2")
                self.assertEqual(self.recover(token, image), outcome)
                self.assertEqual(self.finish(image), state)
                self.assertEqual(self.c.overdue(40), [])
                self.f.reserve("R2", 18)

    def test_staged_or_unknown_image_is_not_settled(self):
        token = self.interrupted_install()
        self.agent = self.new_agent(boot_id="boot-2")
        with self.assertRaisesRegex(Denied, "staged"):
            self.recover(token, self.f.old, digest(self.f.new))
        with self.assertRaisesRegex(Denied, "unknown image"):
            self.recover(token, "corrupt")
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 12)

    def test_restart_after_an_undelivered_decision_can_still_be_settled(self):
        order = self.drain_order()
        self.agent.drain(*order, 10, running=self.f.old, drain=lambda: None)
        self.c.devices["R1"].drained = True
        self.c.start_decision(self.grant, self.sig, 11, "req-1")
        self.agent = self.new_agent(boot_id="boot-2")
        self.assertEqual(self.recover(digest(self.sig), self.f.old), "cancelled")
        self.agent.revoke(*self.c.revoke_message(self.grant["id"]), restore=lambda: 15)
        self.assertEqual(self.finish(self.f.old), "released_not_started")

    def test_undelivered_decision_is_revoked_then_released(self):
        decision = self.decide()
        self.restart()
        with self.assertRaisesRegex(Denied, "terminal"):
            self.agent.receipt(digest(self.sig), running=self.f.old, boot=self.f.old)
        self.agent.revoke(*self.c.revoke_message(self.grant["id"]), restore=lambda: 13)
        with self.assertRaises(Denied):
            self.run_agent(decision)
        self.assertEqual(self.finish(self.f.old), "released_not_started")
        self.assertEqual(self.runs, [])
        self.f.reserve("R2", 18)

    def test_fence_rejects_older_coordinator(self):
        decision = self.decide()
        self.restart()
        self.agent.fence(*self.c.fence_message("R1"))
        with self.assertRaisesRegex(Denied, "stale authority"):
            self.run_agent(decision)

    def test_old_grant_cannot_start_after_restart(self):
        grant, sig = self.f.reserve()
        self.restart()
        with self.assertRaisesRegex(Denied, "earlier coordinator"):
            self.c.authorize_drain(grant, sig, 11)
        with self.assertRaisesRegex(Denied, "earlier coordinator"):
            self.c.start_decision(grant, sig, 11, "req-1")

    def drain_order(self):
        self.grant, self.sig = self.f.reserve()
        return self.c.start_drain(self.grant, self.sig, 10)

    def test_drain_then_install(self):
        order = self.drain_order()
        calls = []
        for _ in range(2):
            self.agent.drain(*order, 10, running=self.f.old, drain=lambda: calls.append(1))
        self.assertEqual(calls, [1])
        self.c.devices["R1"].drained = True
        decision = self.c.start_decision(self.grant, self.sig, 11, "req-1")
        self.assertEqual(self.run_agent(decision), "installed")
        self.assertEqual(self.finish(digest(self.f.new)), "verified")

    def test_cancelled_drain_releases_and_never_installs(self):
        order = self.drain_order()
        self.agent.drain(*order, 10, running=self.f.old, drain=lambda: None)
        self.restart()
        self.agent.restore(*self.c.restore_message(self.grant["id"]), restore=lambda: 12)
        with self.assertRaisesRegex(Denied, "cancelled"):
            self.agent.drain(*self.c_drain_replay(order), 10, running=self.f.old,
                             drain=lambda: self.fail("drained again"))
        self.assertEqual(self.finish(self.f.old), "restored_exposure_open")
        self.f.reserve("R2", 18)

    def c_drain_replay(self, order):
        """The same order with the newest epoch, as a late retransmission could carry."""
        record = {**order[0], "epoch": self.c.epoch}
        return record, sign(self.key, record)

    def test_revoking_a_drained_device_returns_its_traffic(self):
        order = self.drain_order()
        self.agent.drain(*order, 10, running=self.f.old, drain=lambda: None)
        self.c.devices["R1"].drained = True
        self.c.start_decision(self.grant, self.sig, 11, "req-1")
        returned = []

        def restore():
            returned.append(True)
            return 13

        self.agent.revoke(*self.c.revoke_message(self.grant["id"]), restore=restore)
        self.assertEqual(returned, [True])
        self.assertEqual(self.finish(self.f.old), "released_not_started")

    def test_interrupted_drain_cannot_be_released(self):
        order = self.drain_order()

        def broken():
            raise OSError("reply lost")

        with self.assertRaises(OSError):
            self.agent.drain(*order, 10, running=self.f.old, drain=broken)
        with self.assertRaisesRegex(Denied, "drain unresolved"):
            self.agent.restore(*self.c.restore_message(self.grant["id"]), restore=lambda: 12)
        with self.assertRaisesRegex(Denied, "terminal"):
            self.agent.receipt(digest(self.sig), running=self.f.old, boot=self.f.old)
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 12)

    def test_agent_checks_device_artifact_and_signature(self):
        record, signature = self.decide()
        with self.assertRaisesRegex(Denied, "wrong device"):
            self.new_agent("R2").execute(
                record, signature, 11, running=self.f.old,
                image=self.f.new, install=self.install,
            )
        with self.assertRaisesRegex(Denied, "source"):
            self.run_agent((record, signature), running="other")
        with self.assertRaisesRegex(Denied, "digest"):
            self.run_agent((record, signature), image=b"changed")
        with self.assertRaisesRegex(Denied, "untrusted"):
            self.run_agent(({**record, "latest_start": 999}, signature))
        with self.assertRaisesRegex(Denied, "message type"):
            self.run_agent((self.grant | {"domain": "lab"}, self.sig))
        self.assertEqual(self.runs, [])


if __name__ == "__main__":
    unittest.main()
