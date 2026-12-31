"""Device-side lab agent: run a start decision at most once, or never.

The agent writes its intent to SQLite before it touches the (simulated)
installer. A crash or an installer error therefore leaves the operation
"started", which is never run again and never reported as finished.
Local simulation only; `install` is a callable supplied by the caller.
"""

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from avr import digest, require, verified
from guarded import Receipt


def provision_agent(path):
    """Create a new agent journal. Refuses to overwrite an existing file."""
    with Path(path).open("xb"):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE fence (epoch INTEGER NOT NULL)")
        db.execute("INSERT INTO fence VALUES(0)")
        db.execute(
            "CREATE TABLE operations (token TEXT PRIMARY KEY, state TEXT NOT NULL,"
            " terminal INTEGER)"
        )


class Agent:
    def __init__(self, name, authority_key, *, path, domain="lab"):
        self.name, self.authority, self.domain = name, authority_key, domain
        self.path = Path(path).resolve().as_uri() + "?mode=rw"

    @contextmanager
    def _write(self):
        with closing(sqlite3.connect(self.path, uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def _accept(self, db, kind, record, signature):
        """Check origin, addressee and age, then remember the newest epoch."""
        require(
            isinstance(record, dict) and verified(self.authority, record, signature),
            "untrusted message",
        )
        require(record.get("type") == kind, "wrong message type")
        require(record["domain"] == self.domain, "wrong domain")
        require(record["device"] == self.name, "wrong device")
        (epoch,) = db.execute("SELECT epoch FROM fence").fetchone()
        require(record["epoch"] >= epoch, "stale authority")
        db.execute("UPDATE fence SET epoch = ?", (record["epoch"],))

    def _state(self, db, token):
        row = db.execute(
            "SELECT state, terminal FROM operations WHERE token = ?", (token,)
        ).fetchone()
        return row or (None, None)

    def state(self, token):
        """None, or draining, drained, started, installed, revoked, restoring, cancelled."""
        with self._write() as db:
            return self._state(db, token)[0]

    def fence(self, record, signature):
        with self._write() as db:
            self._accept(db, "fence", record, signature)

    def _idle(self, db, token):
        """No other operation may be in the middle of changing the device."""
        require(
            not db.execute(
                "SELECT 1 FROM operations WHERE token != ? AND state IN"
                " ('draining', 'drained', 'started', 'restoring')",
                (token,),
            ).fetchone(),
            "another operation is unresolved",
        )

    def _set(self, db, token, state, terminal=None):
        db.execute(
            "INSERT OR REPLACE INTO operations VALUES(?, ?, ?)", (token, state, terminal)
        )

    def drain(self, record, signature, now, *, running, drain):
        """Withdraw traffic once. An interrupted drain stays "draining"."""
        token = record.get("token") if isinstance(record, dict) else None
        with self._write() as db:
            self._accept(db, "drain", record, signature)
            state, _ = self._state(db, token)
            if state is not None:
                require(state not in ("revoked", "restoring", "cancelled"), "drain cancelled")
                return state
            require(now < record["latest_start"], "latest start time passed")
            require(running == record["source"], "source identity changed")
            self._idle(db, token)
            self._set(db, token, "draining")
        drain()
        with self._write() as db:
            self._set(db, token, "drained")
        return "drained"

    def restore(self, record, signature, *, restore):
        """Give up a drain: return traffic and bar the operation for good."""
        return self._withdraw("restore", "cancelled", record, signature, restore)

    def revoke(self, record, signature, *, restore):
        """Bar an activation that has not started, even if its decision arrives later."""
        return self._withdraw("revoke", "revoked", record, signature, restore)

    def _withdraw(self, kind, final, record, signature, restore):
        """`restore` returns traffic and must be safe to repeat.

        A drain or installation still in progress is refused, because it could
        finish after the traffic had been returned.
        """
        with self._write() as db:
            self._accept(db, kind, record, signature)
            token = record["token"]
            state, _ = self._state(db, token)
            if state == final:
                return state
            require(state != "draining", "drain unresolved")
            require(state in (None, "drained", "restoring"), "operation already started")
            self._set(db, token, "restoring")
        finished = restore()
        require(type(finished) is int, "restore gave no completion time")
        with self._write() as db:
            self._set(db, token, final, finished)
        return final

    def execute(self, record, signature, now, *, running, image, install):
        """Start once. Repeating a delivered decision returns the stored state."""
        with self._write() as db:
            self._accept(db, "start", record, signature)
            state, _ = self._state(db, record["token"])
            if state not in (None, "drained"):
                require(state not in ("revoked", "restoring", "cancelled"), "operation revoked")
                require(state != "draining", "drain unresolved")
                return state
            require(now < record["latest_start"], "latest start time passed")
            require(running == record["source"], "source identity changed")
            require(digest(image) == record["target"], "image digest mismatch")
            self._idle(db, record["token"])
            self._set(db, record["token"], "started")
        # The intent is committed. An exception below leaves it "started".
        finished = install(image)
        require(type(finished) is int, "installer gave no completion time")
        with self._write() as db:
            db.execute(
                "UPDATE operations SET state = 'installed', terminal = ?"
                " WHERE token = ?",
                (finished, record["token"]),
            )
        return "installed"

    def receipt(self, token, *, running, boot):
        """Terminal evidence. There is none while an operation is unresolved."""
        with self._write() as db:
            state, terminal = self._state(db, token)
        names = {"installed": "installed", "revoked": "never-started",
                 "cancelled": "drain-cancelled"}
        require(state in names, "no terminal record")
        operation = names[state]
        return Receipt(token, self.name, operation, terminal, running, boot, False, True)
