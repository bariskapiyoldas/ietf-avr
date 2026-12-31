"""Conservative single-domain lab model. One disruptive job across the domain.
The local SQLite guard stops automation after a crash. No automatic recovery.
Use a new file only for initial lab provisioning. No live network operations.
"""

from avr import Coordinator, require, digest, verified
from dataclasses import dataclass, asdict
import sqlite3
from pathlib import Path
from contextlib import closing


def provision(path):
    with Path(path).open("xb"):
        pass
    with closing(sqlite3.connect(path)) as db:
        db.execute(
            "CREATE TABLE pending (slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL)"
        )
        db.execute("CREATE TABLE withdrawn (target TEXT PRIMARY KEY NOT NULL)")


@dataclass(frozen=True)
class Receipt:
    token: str
    device: str
    operation: str
    terminal: int
    running: str
    boot: str
    pending: bool
    complete: bool


@dataclass(frozen=True)
class Health:
    token: str
    device: str
    start: int
    end: int
    continuous: bool


class Guarded(Coordinator):
    def __init__(self, *args, path, executor, observer):
        super().__init__(*args)
        self.path = Path(path).resolve().as_uri() + "?mode=rw"
        require(
            len({k.public_bytes_raw() for k in (executor, observer, self.vendor)}) == 3,
            "distinct keys required",
        )
        self.executor, self.observer = executor, observer
        self.scope = None
        self.drain_time = {}

    def db(self):
        return sqlite3.connect(self.path, uri=True)

    def topology(self):
        return tuple(
            (frozenset(g.members), g.min_capacity, g.max_unavailable)
            for g in self.groups
        )

    def withdraw(self, target):
        with self.lock, closing(self.db()) as db, db:
            db.execute("INSERT OR IGNORE INTO withdrawn VALUES(?)", (target,))

    def is_withdrawn(self, target):
        with closing(self.db()) as db:
            return (
                db.execute(
                    "SELECT 1 FROM withdrawn WHERE target=?", (target,)
                ).fetchone()
                is not None
            )

    def _proof(self, name, record, sig, image, now):
        super()._proof(name, record, sig, image, now)
        require(not self.is_withdrawn(record["target"]), "withdrawn")

    def reserve(self, name, record, sig, image, now):
        with self.lock, closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            require(
                not db.execute("SELECT 1 FROM pending").fetchone(),
                "pending operation or restart",
            )
            g, s = super().reserve(name, record, sig, image, now)
            self.scope = self.topology()
            db.execute("INSERT INTO pending VALUES(1,?)", (digest(s),))
            return g, s

    def owner(self, job):
        with closing(self.db()) as db:
            require(
                db.execute("SELECT token FROM pending").fetchone()
                == (digest(job.signature),),
                "unowned operation",
            )
        require(self.scope == self.topology(), "topology changed")

    def _transition(self, grant, sig, now, drain):
        with self.lock:
            i = grant["id"]
            require(i in self.jobs, "unknown job")
            self.owner(self.jobs[i])
            if not drain:
                require(now >= self.drain_time.get(i, now), "time reversal")
            super()._transition(grant, sig, now, drain)
            if drain:
                self.drain_time[i] = now

    def release(self, job):
        with closing(self.db()) as db, db:
            require(
                db.execute(
                    "DELETE FROM pending WHERE token=?", (digest(job.signature),)
                ).rowcount
                == 1,
                "lost ownership",
            )

    def report(self, *args, **kwargs):
        require(False, "signed terminal and service evidence required")

    def cancel(self, job_id, now, **kwargs):
        with self.lock:
            j = self.jobs[job_id]
            self.owner(j)
            require(not j.drain_authorized, "signed drain reconciliation required")
            super().cancel(job_id, now)
            self.release(j)

    def _terminal(self, r, g, drain, approved_fallback):
        """Which executor outcomes may end an operation."""
        if drain:
            require(
                r.operation == "drain-cancelled" and r.running == g["source"],
                "drain unresolved",
            )
        elif r.running == g["source"]:
            require(
                r.operation == "recovered" and approved_fallback is True,
                "fallback approval",
            )
        else:
            require(
                r.running == g["target"] and r.operation == "installed",
                "unexpected terminal state",
            )

    def _outcome(self, r, g):
        if r.running == g["target"] and not self.is_withdrawn(r.running):
            return "verified"
        return "restored_exposure_open"

    def reconcile(self, i, now, r, rs, h, hs, *, approved_fallback=False):
        with self.lock:
            j = self.jobs[i]
            self.owner(j)
            require(
                verified(self.executor, asdict(r), rs)
                and verified(self.observer, asdict(h), hs),
                "untrusted evidence",
            )
            g = j.grant
            require(
                r.token == h.token == digest(j.signature)
                and r.device == h.device == g["device"],
                "wrong operation",
            )
            require(
                r.complete is True and r.pending is False and h.continuous is True,
                "incomplete",
            )
            require(r.boot == r.running, "pending boot change")
            drain = j.state == "reserved" and j.drain_authorized
            require(drain or j.state == "activating", "not in progress")
            start = self.drain_time[i] if drain else j.activated_at
            require(
                all(type(v) is int for v in [start, r.terminal, h.start, h.end, now]),
                "bad clock",
            )
            require(
                start <= r.terminal <= h.start <= h.end - 2 and h.end == now,
                "invalid observation interval",
            )
            self._terminal(r, g, drain, approved_fallback)
            d = self.devices[g["device"]]
            d.image, d.healthy, d.drained, d.observed = r.running, True, False, now
            self.used.add(i)
            j.state = self._outcome(r, g)
            self._record(j.state, i, now)
            self.release(j)
            return j.state
