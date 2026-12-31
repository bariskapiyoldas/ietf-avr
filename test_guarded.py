import unittest, tempfile, test_avr, subprocess, sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from avr import Device, Group, Denied, digest, sign, Ed25519PrivateKey
from guarded import provision, Guarded, Receipt, Health


class Lab(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "guard.db"
        provision(self.path)
        self.x, self.o = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.f = test_avr.AVRTests()
        self.f.setUp()
        self.restart()

    def restart(self):
        a = self.f.c
        self.c = self.f.c = Guarded(
            list(a.devices.values()),
            a.groups,
            a.policy,
            a.vendor,
            path=self.path,
            executor=self.x.public_key(),
            observer=self.o.public_key(),
        )

    def start(self, drain=False):
        if drain:
            g, s = self.f.reserve()
            self.c.authorize_drain(g, s, 10)
        else:
            g, s = self.f.activate()
        self.i = g["id"]
        self.c.devices["R1"].drained = False
        target = g["source" if drain else "target"]
        self.r = Receipt(
            digest(s),
            "R1",
            "drain-cancelled" if drain else "installed",
            16,
            target,
            target,
            False,
            True,
        )
        self.h = Health(digest(s), "R1", 16, 18, True)

    def finish(self, *, r=None, h=None, key=None, approved=False):
        r, h = r or self.r, h or self.h
        return self.c.reconcile(
            self.i,
            18,
            r,
            sign(self.x, asdict(r)),
            h,
            sign(key or self.o, asdict(h)),
            approved_fallback=approved,
        )

    def blocked(self):
        with self.assertRaisesRegex(Denied, "pending operation"):
            self.f.reserve("R2", 18)

    def test_report_cannot_release(self):
        self.start()
        with self.assertRaises(Denied):
            self.c.report(self.i, 12, digest(self.f.new), True, True, 12)
        self.blocked()
        self.assertEqual(self.finish(), "verified")
        self.f.reserve("R2", 18)

    def test_cancel_drain(self):
        self.start(True)
        with self.assertRaises(Denied):
            self.c.cancel(self.i, 12, restored=True)
        self.blocked()
        self.assertEqual(self.finish(), "restored_exposure_open")
        self.f.reserve("R2", 18)

    def test_restart(self):
        self.start()
        self.restart()
        self.blocked()

    def test_abrupt_process_exit(self):
        cmd = """from test_guarded import Lab
import os,sys
l=Lab()
l.setUp()
l.path=sys.argv[1]
l.restart()
l.start()
os._exit(23)"""
        self.assertEqual(
            subprocess.run(
                [sys.executable, "-B", "-c", cmd, str(self.path)]
            ).returncode,
            23,
        )
        self.blocked()

    def test_topology(self):
        self.start()
        self.c.devices["R3"] = Device("R3", "router", self.f.old, 100, 10)
        self.c.groups[:] = [Group(frozenset({"R2", "R3"}), 75)]
        self.blocked()
        with self.assertRaisesRegex(Denied, "topology"):
            self.finish()

    def test_fallback(self):
        self.start()
        r = replace(self.r, running=self.f.old, boot=self.f.old, operation="recovered")
        with self.assertRaises(Denied):
            self.finish(r=r)
        self.assertEqual(self.finish(r=r, approved=True), "restored_exposure_open")

    def test_withdrawal(self):
        g, s = self.f.reserve()
        self.c.withdraw(g["target"])
        with self.assertRaisesRegex(Denied, "withdrawn"):
            self.c.authorize_drain(g, s, 11)

    def test_withdrawal_after_start(self):
        self.start()
        self.c.withdraw(self.r.running)
        self.assertEqual(self.finish(), "restored_exposure_open")
        with self.assertRaisesRegex(Denied, "withdrawn"):
            self.f.reserve("R2", 18)

    def test_replay(self):
        self.start()
        self.finish()
        with self.assertRaises(Denied):
            self.finish()

    def test_wrong_signer(self):
        self.start()
        with self.assertRaises(Denied):
            self.finish(key=self.x)
        self.blocked()

    def test_concurrent(self):
        def attempt(n):
            try:
                self.f.reserve(n)
            except Denied:
                return 0
            return 1

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(attempt, ["R1", "R2"] * 50)), 1)


def case(attr, kwargs):
    def test(self):
        self.start()
        with self.assertRaises(Denied):
            self.finish(**{attr: replace(getattr(self, attr), **kwargs)})
        self.blocked()

    return test


for k, settings in [
    (
        "r",
        dict(
            pending=True,
            terminal=10,
            complete=False,
            token="other",
            boot="other",
            device="R2",
        ),
    ),
    ("h", dict(start=17, end=17, continuous=False, device="R2", token="other")),
]:
    for name, v in settings.items():
        setattr(Lab, "test_" + k + "_" + name, case(k, {name: v}))
