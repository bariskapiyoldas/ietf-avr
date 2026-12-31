"""Private integration fixture. All reports are trusted synthetic inputs."""

import unittest
import test_avr
from avr import Denied, require
from test_policy_01 import Outcome, reconcile


def finish(c, job_id, now, evidence, *, fallback_authorized=False):
    with c.lock:
        j = c.jobs[job_id]
        require(j.state == "activating", "not in flight")
        if evidence.terminal is not None:
            require(evidence.terminal >= j.activated_at, "old observation")
        result = reconcile(evidence, now)
        if result[0] != "release":
            return result
        require(evidence.running in ("A", "B"), "unexpected build")
        if evidence.running == "A":
            require(fallback_authorized, "unapproved recovery")
        d = c.devices[j.grant["device"]]
        d.image = j.grant["source" if evidence.running == "A" else "target"]
        d.healthy, d.drained, d.observed = True, False, now
        j.state = "verified" if result[1] == "fixed" else "restored_exposure_open"
        c._record(j.state, job_id, now)
        return result


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.f = test_avr.AVRTests()
        self.f.setUp()
        self.c = self.f.c
        self.job = self.f.activate()[0]["id"]
        self.c.devices["R1"].drained = False  # traffic returns before job completion
        self.done = Outcome(terminal=17, probes_from=17, probes_until=19)

    def test_delayed_reboot(self):
        early = Outcome(terminal=None, pending=True, probes_from=12, probes_until=16)
        self.assertEqual(finish(self.c, self.job, 16, early)[0], "retain")
        with self.assertRaisesRegex(Denied, "budget"):
            self.f.reserve("R2", 16)
        self.assertEqual(finish(self.c, self.job, 19, self.done), ("release", "fixed"))
        self.f.reserve("R2", 19)

    def test_fallback(self):
        old = Outcome(terminal=17, probes_from=17, probes_until=19, running="A")
        with self.assertRaisesRegex(Denied, "unapproved"):
            finish(self.c, self.job, 19, old)
        self.assertEqual(
            finish(self.c, self.job, 19, old, fallback_authorized=True),
            ("release", "affected"),
        )
        self.assertEqual(self.c.devices["R1"].image, self.f.old)
        self.assertEqual(self.c.jobs[self.job].state, "restored_exposure_open")
