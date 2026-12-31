import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import test_avr
from avr import Denied, Device, Ed25519PrivateKey, Group, digest, sign
from guarded import Health, Receipt
from journal import Journaled, provision


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "journal.db"
        provision(self.path)
        self.x, self.o = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.f = test_avr.AVRTests()
        self.f.setUp()
        self.restart()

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
        )
        return self.c

    def finish(self, job_id, *, operation="installed", running=None):
        job = self.c.jobs[job_id]
        token, name = digest(job.signature), job.grant["device"]
        running = running or job.grant["target"]
        r = Receipt(token, name, operation, 16, running, running, False, True)
        h = Health(token, name, 16, 18, True)
        return self.c.reconcile(
            job_id, 18, r, sign(self.x, asdict(r)), h, sign(self.o, asdict(h))
        )

    def add_second_service(self):
        for name in ("R3", "R4"):
            self.c.devices[name] = Device(name, "router", self.f.old, 100, 10)
        self.c.groups.append(Group(frozenset({"R3", "R4"}), 75))

    def test_restart_keeps_capacity_reserved(self):
        self.f.activate()
        self.c.devices["R1"].drained = False
        self.restart()
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 12)

    def test_restart_then_reconcile_releases(self):
        grant, _ = self.f.activate()
        self.restart()
        self.assertEqual(self.finish(grant["id"]), "verified")
        self.f.reserve("R2", 18)

    def test_abrupt_process_exit_is_recoverable(self):
        script = """
import os, sys
from test_journal import JournalTests
t = JournalTests()
t.setUp()
t.path = sys.argv[1]
t.restart()
t.f.activate()
os._exit(23)
"""
        path = Path(self.tmp.name) / "crash.db"
        provision(path)
        done = subprocess.run(
            [sys.executable, "-B", "-c", script, str(path)],
            cwd=Path(__file__).parent,
        )
        self.assertEqual(done.returncode, 23)
        self.path = path
        # The child used its own synthetic inventory with the same images.
        self.restart()
        (job_id,) = self.c.open_jobs()
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 12)
        self.assertEqual(self.finish(job_id), "verified")
        self.f.reserve("R2", 18)

    def test_replaced_coordinator_cannot_act(self):
        grant, sig = self.f.reserve()
        old = self.c
        new = self.restart()
        with self.assertRaisesRegex(Denied, "stale authority"):
            old.authorize_drain(grant, sig, 11)
        with self.assertRaisesRegex(Denied, "earlier coordinator"):
            new.authorize_drain(grant, sig, 11)

    def test_unused_reservation_can_be_cancelled_after_restart(self):
        grant, _ = self.f.reserve()
        self.restart()
        self.c.cancel(grant["id"], 11)
        self.restart()
        self.f.reserve("R2", 12)

    def test_drain_needs_evidence_after_restart(self):
        grant, sig = self.f.reserve()
        self.c.authorize_drain(grant, sig, 10)
        self.restart()
        with self.assertRaisesRegex(Denied, "reconciliation"):
            self.c.cancel(grant["id"], 11)
        state = self.finish(
            grant["id"], operation="drain-cancelled", running=self.f.old
        )
        self.assertEqual(state, "restored_exposure_open")

    def test_closed_operation_cannot_be_reconciled_again(self):
        grant, _ = self.f.activate()
        self.finish(grant["id"])
        self.restart()
        with self.assertRaisesRegex(Denied, "closed"):
            self.finish(grant["id"])

    def test_identifiers_are_not_reused(self):
        first, _ = self.f.reserve()
        self.c.cancel(first["id"], 11)
        self.restart()
        second, _ = self.f.reserve("R1", 12)
        self.assertNotEqual(first["id"], second["id"])
        self.assertLess(first["epoch"], second["epoch"])

    def test_unrelated_service_is_not_blocked(self):
        self.add_second_service()
        self.f.reserve("R1")
        self.f.reserve("R3")
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2")
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R4")

    def test_topology_change_stops_admission_until_restored(self):
        grant, _ = self.f.activate()
        original = list(self.c.groups)
        self.add_second_service()
        self.restart()
        with self.assertRaisesRegex(Denied, "topology"):
            self.f.reserve("R3", 12)
        with self.assertRaisesRegex(Denied, "topology"):
            self.finish(grant["id"])
        self.c.groups[:] = original
        self.assertEqual(self.finish(grant["id"]), "verified")

    def test_refusals_are_audited_across_restarts(self):
        self.f.reserve("R1")
        with self.assertRaises(Denied):
            self.f.reserve("R2")
        self.restart()
        events = self.c.history()
        self.assertEqual([e["state"] for e in events], ["reserved", "denied"])
        self.assertEqual(events[1]["subject"], "R2")
        self.assertIn("budget", events[1]["reason"])

    def test_concurrent_requests_admit_one(self):
        def attempt(name):
            try:
                self.f.reserve(name)
                return 1
            except Denied:
                return 0

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(attempt, ["R1", "R2"] * 20)), 1)

    def test_malformed_manifest_is_refused(self):
        key, image = self.f.vendor, self.f.new
        good = dict(
            advisory="ADV-1", product="router", source=self.f.old,
            target=digest(image), status="affected", fixed=True,
            issued=0, expires=100,
        )
        cases = [None, [], {"advisory": "ADV-1"}]
        cases += [{k: v for k, v in good.items() if k != field} for field in good]
        cases += [{**good, "expires": "100"}, {**good, "fixed": 1}]
        for record in cases:
            with self.subTest(record=record), self.assertRaises(Denied):
                self.c.reserve("R1", record, sign(key, record), image, 10)
        with self.assertRaisesRegex(Denied, "bytes"):
            self.c.reserve("R1", good, sign(key, good), None, 10)
        self.assertEqual(self.c.open_jobs(), {})


if __name__ == "__main__":
    unittest.main()
