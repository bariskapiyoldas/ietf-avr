"""Persistent lab model: reservations that survive a coordinator restart.

guarded.py stops all automation after a restart because the job itself is lost.
This model writes each job to SQLite before returning any permission, so the new
coordinator can reconcile it with signed evidence. Grants from the earlier
process are never honoured. Local simulation only; no live network operations.
"""

from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3

from avr import Coordinator, Denied, Job, digest, require, sign
from guarded import Guarded

OPEN = ("reserved", "activating")


def provision(path):
    """Create a new journal. Refuses to overwrite an existing file."""
    with Path(path).open("xb"):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE authority (epoch INTEGER NOT NULL)")
        db.execute("INSERT INTO authority VALUES(0)")
        db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        db.execute("CREATE TABLE withdrawn (target TEXT PRIMARY KEY NOT NULL)")
        db.execute(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, time,"
            " state TEXT NOT NULL, subject TEXT, reason TEXT, epoch INTEGER, policy INTEGER)"
        )


class Journaled(Guarded):
    """One active coordinator per journal; the newest instance takes over.

    Unlike Guarded, unrelated capacity groups may have operations open at the
    same time. The group budgets in Coordinator._budget decide admission.
    """

    def __init__(self, *args, path, executor, observer, domain="lab", key=None):
        super().__init__(*args, path=path, executor=executor, observer=observer)
        # Device agents need a key that outlives the process. Old grants are
        # then told apart by their epoch instead of by their signature.
        if key is not None:
            self.key = key
        self.domain = domain
        self.scopes = {}
        self.decisions = {}
        self._tx = None
        with closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE authority SET epoch = epoch + 1")
            self.epoch = db.execute("SELECT epoch FROM authority").fetchone()[0]
        self._load()

    # Storage

    @contextmanager
    def _write(self):
        """One transaction. On any failure, memory is rebuilt from the journal."""
        with self.lock, closing(self.db()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                current = db.execute("SELECT epoch FROM authority").fetchone()
                require(current == (self.epoch,), "stale authority")
                self._tx = db
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                self._load()
                raise
            finally:
                self._tx = None

    def _load(self):
        with closing(self.db()) as db:
            rows = db.execute("SELECT id, record FROM jobs").fetchall()
        self.jobs, self.used, self.drain_time, self.scopes = {}, set(), {}, {}
        self.decisions = {}
        for job_id, text in rows:
            r = json.loads(text)
            # The artifact bytes are not kept: a reloaded job can be cancelled
            # or reconciled, but its grant can no longer start anything.
            self.jobs[job_id] = Job(
                r["grant"],
                bytes.fromhex(r["signature"]),
                r["manifest"],
                bytes.fromhex(r["manifest_signature"]),
                b"",
                r["state"],
                r["drain_authorized"],
                r["activated_at"],
            )
            self.scopes[job_id] = r["scope"]
            if r.get("decision"):
                self.decisions[job_id] = r["decision"]
            if r["drain_time"] is not None:
                self.drain_time[job_id] = r["drain_time"]
            if r["state"] != "reserved":
                self.used.add(job_id)
        # Jobs are never deleted, so identifiers are not reused after a restart.
        self.counter = len(self.jobs)

    def _save(self, job):
        job_id = job.grant["id"]
        record = {
            "grant": job.grant,
            "signature": job.signature.hex(),
            "manifest": job.manifest,
            "manifest_signature": job.manifest_signature.hex(),
            "state": job.state,
            "drain_authorized": job.drain_authorized,
            "activated_at": job.activated_at,
            "drain_time": self.drain_time.get(job_id),
            "scope": self.scopes[job_id],
            "decision": self.decisions.get(job_id),
        }
        self._tx.execute(
            "INSERT OR REPLACE INTO jobs VALUES(?, ?)", (job_id, json.dumps(record))
        )

    def _event(self, db, time, state, subject, reason=None):
        db.execute(
            "INSERT INTO events (time, state, subject, reason, epoch, policy)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (time, state, subject, reason, self.epoch, self.policy.revision),
        )

    def _record(self, state, job, now):
        super()._record(state, job, now)
        self._event(self._tx, now, state, job)

    def history(self):
        """Audit events from every coordinator that used this journal."""
        with closing(self.db()) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY seq")]

    def open_jobs(self):
        """Operations that still hold capacity, for an operator to reconcile."""
        return {i: j for i, j in self.jobs.items() if j.state in OPEN}

    # Hooks used by Guarded

    def _scope(self):
        return sorted(
            [sorted(g.members), g.min_capacity, g.max_unavailable] for g in self.groups
        )

    def owner(self, job):
        require(job.state in OPEN, "operation closed")
        require(self.scopes[job.grant["id"]] == self._scope(), "topology changed")
        require(job.grant["device"] in self.devices, "device missing from inventory")

    def release(self, job):
        self._save(job)

    def _known(self, job_id):
        require(job_id in self.jobs, "unknown job")

    # Operations

    def reserve(self, name, record, sig, image, now):
        try:
            with self._write():
                require(
                    all(self.scopes[i] == self._scope() for i in self.open_jobs()),
                    "topology changed while an operation is open",
                )
                grant, _ = Coordinator.reserve(self, name, record, sig, image, now)
                job = self.jobs[grant["id"]]
                job.grant.update(domain=self.domain, epoch=self.epoch)
                job.signature = sign(self.key, job.grant)
                self.scopes[grant["id"]] = self._scope()
                self._save(job)
                return dict(job.grant), job.signature
        except Denied as denied:
            # The refused transaction was rolled back; record the decision apart.
            with closing(self.db()) as db, db:
                self._event(db, now, "denied", str(name), str(denied))
            raise

    def _transition(self, grant, sig, now, drain):
        with self._write():
            require(isinstance(grant, dict) and "id" in grant, "invalid grant")
            self._known(grant["id"])
            require(grant.get("epoch") == self.epoch, "grant from an earlier coordinator")
            super()._transition(grant, sig, now, drain)
            self._save(self.jobs[grant["id"]])

    def cancel(self, job_id, now, **kwargs):
        with self._write():
            self._known(job_id)
            super().cancel(job_id, now, **kwargs)

    def reconcile(self, i, *args, **kwargs):
        with self._write():
            self._known(i)
            return super().reconcile(i, *args, **kwargs)

    def overdue(self, now, limit=15):
        """Operations open for too long, with the next step. Nothing is released here."""
        late = []
        for i, job in self.open_jobs().items():
            since = job.activated_at or self.drain_time.get(i, job.grant["issued"])
            if now - since < limit:
                continue
            if job.state == "activating" or job.drain_authorized:
                step = "restart the device and let its agent recover"
            else:
                step = "cancel the unused reservation"
            late.append((i, job.grant["device"], step))
        return late

    # Messages to the device agent (see agent.py)

    def start_decision(self, grant, sig, now, request_id):
        """Consume the grant once. A retry with the same request gets the same answer."""
        require(isinstance(request_id, str) and request_id, "missing request identifier")
        with self._write():
            require(isinstance(grant, dict) and "id" in grant, "invalid grant")
            self._known(grant["id"])
            i = grant["id"]
            job = self.jobs[i]
            if i in self.decisions:
                require(grant == job.grant and sig == job.signature, "grant not recognised")
                record, signature = self.decisions[i]
                require(record["request"] == request_id, "grant consumed by another request")
                return dict(record), bytes.fromhex(signature)
            require(grant.get("epoch") == self.epoch, "grant from an earlier coordinator")
            Guarded._transition(self, grant, sig, now, False)
            record = {
                "type": "start",
                "domain": self.domain,
                "epoch": self.epoch,
                "grant": i,
                "request": request_id,
                "device": job.grant["device"],
                "source": job.grant["source"],
                "target": job.grant["target"],
                "token": digest(job.signature),
                "latest_start": job.grant["expires"],
            }
            signature = sign(self.key, record)
            self.decisions[i] = [record, signature.hex()]
            self._save(job)
            return dict(record), signature

    def start_drain(self, grant, sig, now):
        """Authorize the drain once and return the order for the agent."""
        with self._write():
            require(isinstance(grant, dict) and "id" in grant, "invalid grant")
            self._known(grant["id"])
            i = grant["id"]
            job = self.jobs[i]
            require(grant.get("epoch") == self.epoch, "grant from an earlier coordinator")
            if job.drain_authorized:
                require(job.state == "reserved", "operation closed")
                require(grant == job.grant and sig == job.signature, "grant not recognised")
            else:
                Guarded._transition(self, grant, sig, now, True)
                self._save(job)
            record = {"type": "drain", "domain": self.domain, "epoch": self.epoch,
                      "grant": i, "device": job.grant["device"],
                      "source": job.grant["source"], "token": digest(job.signature),
                      "latest_start": job.grant["expires"]}
            return record, sign(self.key, record)

    def restore_message(self, job_id):
        """Ask the agent to give up a drain that never led to activation."""
        with self._write():
            self._known(job_id)
            job = self.jobs[job_id]
            require(job.state == "reserved" and job.drain_authorized, "no drain to cancel")
            record = {"type": "restore", "domain": self.domain, "epoch": self.epoch,
                      "grant": job_id, "device": job.grant["device"],
                      "token": digest(job.signature)}
            return record, sign(self.key, record)

    def fence_message(self, device):
        """Tell an agent to refuse anything older than this coordinator."""
        with self._write():
            record = {"type": "fence", "domain": self.domain, "epoch": self.epoch,
                      "device": device}
            return record, sign(self.key, record)

    def revoke_message(self, job_id):
        """Ask the agent to promise that an unstarted operation never runs."""
        with self._write():
            self._known(job_id)
            job = self.jobs[job_id]
            require(job.state == "activating", "nothing to revoke")
            record = {"type": "revoke", "domain": self.domain, "epoch": self.epoch,
                      "grant": job_id, "device": job.grant["device"],
                      "token": digest(job.signature)}
            return record, sign(self.key, record)

    def _terminal(self, r, g, drain, approved_fallback):
        if not drain and r.operation in ("never-started", "interrupted"):
            require(r.running == g["source"], "unexpected terminal state")
            return
        super()._terminal(r, g, drain, approved_fallback)

    def _outcome(self, r, g):
        if r.operation == "never-started":
            return "released_not_started"
        return super()._outcome(r, g)
