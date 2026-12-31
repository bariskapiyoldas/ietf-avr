"""Illustrative decision tests only. No I/O, device driver or trust verification.
All observations and trust results are synthetic. Times are minutes after 02:00.
Run: python -m unittest -v test_policy_01
"""

from dataclasses import dataclass, replace
import unittest


@dataclass(frozen=True)
class Evidence:
    mode: str = "mirror"
    feature: bool | None = True
    platform: str = "P"
    running: str = "A"
    trusted: bool = True
    conflict: bool = False
    clock_ok: bool = True
    original_expiry: int = 20
    sequence: int = 7
    snapshot: str = "s7"
    fixed: tuple = ("B", "C")
    supported: tuple = ("B",)
    approved: tuple = ("B",)
    withdrawn: tuple = ()
    staged: str = "B"
    digest_ok: bool = True


def decision(e, now, last=(7, "s7")):
    if e.mode not in ("direct", "mirror", "offline"):
        return "review"
    if not e.trusted or not e.clock_ok or now >= e.original_expiry or e.conflict:
        return "review"
    if e.mode == "offline" and (
        e.sequence < last[0] or (e.sequence == last[0] and e.snapshot != last[1])
    ):
        return "review"
    if (e.platform, e.running) != ("P", "A") or e.feature is None:
        return "unknown"
    if e.feature is False:
        return "not-applicable-now"
    targets = set(e.fixed).intersection(e.supported, e.approved).difference(e.withdrawn)
    if len(targets) != 1:
        return "review"
    if e.staged not in targets or not e.digest_ok:
        return "quarantine"
    return "request-admission"


@dataclass(frozen=True)
class Outcome:
    terminal: int | None = 9
    pending: bool | None = False
    probes_from: int = 9
    probes_until: int = 11
    independent: bool = True
    service_ok: bool = True
    identity_verified: bool = True
    running: str = "B"
    fix_valid: bool = True


def reconcile(o, now):
    # Only the example job. Evidence is assumed bound to this job.
    if (
        o.terminal is None
        or o.pending is not False
        or not o.identity_verified
        or not o.independent
        or not o.service_ok
        or not (o.terminal <= o.probes_from <= now - 2 and o.probes_until == now)
    ):
        return "retain", "unconfirmed"
    if o.running == "A":
        return "release", "affected"
    return "release", ("fixed" if o.running == "B" and o.fix_valid else "unconfirmed")


class PolicyTests(unittest.TestCase):
    def test_three_modes(self):
        for m in ("direct", "mirror", "offline"):
            with self.subTest(mode=m):
                self.assertEqual(decision(Evidence(mode=m), 3), "request-admission")

    def test_feature_change(self):
        self.assertEqual(decision(Evidence(feature=False), 1), "not-applicable-now")
        self.assertEqual(decision(Evidence(feature=True), 2), "request-admission")

    def test_recheck_after_staging(self):
        e = Evidence()
        self.assertEqual(decision(e, 0), "request-admission")
        self.assertEqual(decision(replace(e, withdrawn=("B",)), 3), "review")

    def test_reimport_does_not_extend_validity(self):
        e = Evidence(mode="offline")
        self.assertEqual(decision(e, 19), "request-admission")
        self.assertEqual(decision(e, 20), "review")

    def test_lost_reply_then_recovery(self):
        early = Outcome(terminal=None, pending=None, probes_from=3, probes_until=6)
        self.assertEqual(reconcile(early, 6), ("retain", "unconfirmed"))
        self.assertEqual(reconcile(Outcome(), 11), ("release", "fixed"))

    def test_vulnerable_fallback(self):
        self.assertEqual(reconcile(Outcome(running="A"), 11), ("release", "affected"))

    def test_withdrawn_fix_after_boot(self):
        self.assertEqual(
            reconcile(Outcome(fix_valid=False), 11), ("release", "unconfirmed")
        )


def selection_case(attrs, expected):
    def test(self):
        self.assertEqual(decision(Evidence(**attrs), 3), expected)

    return test


for name, attrs, expected in [
    ("hidden_feature", dict(feature=None), "unknown"),
    ("other_platform", dict(platform="Q"), "unknown"),
    ("changed_image", dict(running="D"), "unknown"),
    ("stale_snapshot", dict(mode="offline", sequence=6), "review"),
    ("equivocation", dict(mode="offline", snapshot="other"), "review"),
    ("no_time", dict(clock_ok=False), "review"),
    ("unsigned", dict(trusted=False), "review"),
    ("conflicting_advisory", dict(conflict=True), "review"),
    ("missing_path", dict(supported=()), "review"),
    ("tie", dict(approved=("B", "C"), supported=("B", "C")), "review"),
    ("wrong_digest", dict(digest_ok=False), "quarantine"),
    ("wrong_package", dict(staged="C"), "quarantine"),
]:
    setattr(PolicyTests, "test_" + name, selection_case(attrs, expected))


def hold_case(attrs):
    def test(self):
        self.assertEqual(reconcile(Outcome(**attrs), 11), ("retain", "unconfirmed"))

    return test


for field, value in [
    ("terminal", None),
    ("pending", True),
    ("pending", None),
    ("probes_from", 8),
    ("probes_from", 10),
    ("probes_until", 10),
    ("independent", False),
    ("service_ok", False),
    ("identity_verified", False),
]:
    setattr(PolicyTests, f"test_hold_{field}_{value}", hold_case({field: value}))
