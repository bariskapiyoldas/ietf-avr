"""Rebuild coordinator state after the journal is lost. Local lab model only.

A new empty journal would admit a peer while a device is still in the middle of
an operation. Here every device in the inventory first adopts a new authority
key and reports its operations. An operation that is not finished holds the
device's capacity until signed evidence releases it.

The enrollment channel gives each attempt a number higher than any before it,
kept outside the journal.

The operator supplies what the devices cannot: inventory, capacity groups,
policy, fresh health observations and the list of withdrawn targets.
"""

from contextlib import closing
from dataclasses import asdict
import sqlite3

from avr import require, sign, verified
from journal import Journaled, provision

FINISHED = ("installed", "cancelled", "revoked", "interrupted")
TERMINAL_RECEIPTS = ("installed", "drain-cancelled", "never-started", "interrupted")


def holds_from(surveys, *, devices, key, number, executor, domain="lab"):
    """Check one signed survey per device and return the unfinished operations.

    `surveys` maps a device name to (report, signature). A missing, extra or
    mismatched report stops the rebuild: silence is not evidence of idleness.
    """
    require(set(surveys) == set(devices), "every device must report")
    holds = []
    for name, (report, signature) in sorted(surveys.items()):
        require(verified(executor, report, signature), "untrusted report")
        require(report.get("type") == "survey" and report.get("domain") == domain
                and report.get("device") == name, "wrong report")
        require(report.get("key") == key.public_key().public_bytes_raw().hex(),
                "report predates the new key")
        require(report.get("number") == number, "report from another enrollment")
        holds += [(name, token, state) for token, state in report["operations"]
                  if state not in FINISHED]
    return holds


def rebuild(surveys, *, path, devices, groups, policy, vendor, executor, observer,
            key, number, withdrawn, surveyed_at, domain="lab"):
    """Create the replacement journal. Nothing is written unless checks pass."""
    names = [d.name for d in devices]
    holds = holds_from(surveys, devices=names, key=key, number=number,
                       executor=executor, domain=domain)
    require(all(d.observed >= surveyed_at for d in devices),
            "health must be observed after the survey")
    provision(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE holds (token TEXT PRIMARY KEY, device TEXT NOT NULL,"
                   " state TEXT NOT NULL)")
        db.executemany("INSERT INTO holds VALUES(?, ?, ?)",
                       [(token, name, state) for name, token, state in holds])
        db.executemany("INSERT OR IGNORE INTO withdrawn VALUES(?)",
                       [(target,) for target in withdrawn])
    return Rebuilt(devices, groups, policy, vendor, path=path, executor=executor,
                   observer=observer, domain=domain, key=key)


class Rebuilt(Journaled):
    """A journaled coordinator that also honours holds taken from device surveys."""

    def holds(self):
        with closing(self.db()) as db:
            return db.execute("SELECT device, token, state FROM holds ORDER BY device").fetchall()

    def _budget(self, name, now, exclude=None):
        held = {device for device, _, _ in self.holds()}
        require(name not in held, "device held after rebuild")
        before = {n: self.devices[n].drained for n in held}
        try:
            for n in held:
                self.devices[n].drained = True  # not counted as usable capacity
            super()._budget(name, now, exclude)
        finally:
            for n, drained in before.items():
                self.devices[n].drained = drained

    def withdraw_message(self, token, kind):
        """Ask a device to restore traffic ("restore") or bar a start ("revoke")."""
        require(kind in ("restore", "revoke"), "unknown request")
        with self._write() as db:
            row = db.execute("SELECT device FROM holds WHERE token = ?", (token,)).fetchone()
            require(row is not None, "no such hold")
            record = {"type": kind, "domain": self.domain, "epoch": self.epoch,
                      "grant": "rebuilt", "device": row[0], "token": token}
            return record, sign(self.key, record)

    def release_hold(self, now, r, rs, h, hs):
        """Release one hold on a terminal receipt and a later health observation."""
        with self._write() as db:
            row = db.execute("SELECT device FROM holds WHERE token = ?", (r.token,)).fetchone()
            require(row is not None, "no such hold")
            require(verified(self.executor, asdict(r), rs)
                    and verified(self.observer, asdict(h), hs), "untrusted evidence")
            require(r.token == h.token and r.device == h.device == row[0], "wrong operation")
            require(r.operation in TERMINAL_RECEIPTS, "operation unresolved")
            require(r.complete is True and r.pending is False and h.continuous is True,
                    "incomplete")
            require(r.boot == r.running, "pending boot change")
            require(all(type(v) is int for v in (r.terminal, h.start, h.end, now)), "bad clock")
            require(r.terminal <= h.start <= h.end - 2 and h.end == now,
                    "invalid observation interval")
            d = self.devices[r.device]
            d.image, d.healthy, d.drained, d.observed = r.running, True, False, now
            db.execute("DELETE FROM holds WHERE token = ?", (r.token,))
            self._event(db, now, "hold_released", r.device, r.operation)
