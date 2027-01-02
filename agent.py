"""Device-side lab agent: run a start decision at most once, or never.

The agent writes its intent to SQLite before it touches the (simulated)
installer. A crash or an installer error therefore leaves the operation
"started", which is never run again and never reported as finished.
Local simulation only; `install` is a callable supplied by the caller.
"""

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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
            " terminal INTEGER, boot TEXT, source TEXT, target TEXT)"
        )


class Agent:
    def __init__(self, name, authority_key, *, path, domain="lab", boot_id="boot-1"):
        """`boot_id` must change on every restart of the device."""
        self.name, self.authority, self.domain = name, authority_key, domain
        self.boot_id = boot_id
        self.path = Path(path).resolve().as_uri() + "?mode=rw"

    @contextmanager
    def _write(self):
        with closing(sqlite3.connect(self.path, uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def _accept(self, db, kind, record, signature):
        """Check origin, addressee and age, then remember the newest epoch."""
        require(
            isinstance(record, dict) and verified(self._authority(db), record, signature),
            "untrusted message",
        )
        require(record.get("type") == kind, "wrong message type")
        require(record["domain"] == self.domain, "wrong domain")
        require(record["device"] == self.name, "wrong device")
        (epoch,) = db.execute("SELECT epoch FROM fence").fetchone()
        require(record["epoch"] >= epoch, "stale authority")
        db.execute("UPDATE fence SET epoch = ?", (record["epoch"],))

    def _enrolled(self, db):
        """The replacement authority keys, oldest first. Usually there are none."""
        db.execute(
            "CREATE TABLE IF NOT EXISTS enrolled"
            " (number INTEGER PRIMARY KEY, key BLOB UNIQUE NOT NULL)"
        )
        return db.execute("SELECT number, key FROM enrolled ORDER BY number").fetchall()

    def _authority(self, db):
        keys = self._enrolled(db)
        return Ed25519PublicKey.from_public_bytes(keys[-1][1]) if keys else self.authority

    def adopt(self, new_key, number):
        """Replace the authority key and report what the device has recorded.

        For a coordinator that lost its journal. The caller stands for a trusted
        enrollment channel outside the coordinator's own messages. The change
        and the report are one transaction, so no command signed with the old
        key can take effect after the report was taken. The enrollment channel
        numbers each replacement, and a device never goes back to a lower
        number. Without that order, a late call from an abandoned successor
        could take back a device that a newer successor had already read.
        Repeating the call with the same key and number returns the report.
        """
        raw = new_key.public_bytes_raw()
        with self._write() as db:
            keys = self._enrolled(db)
            current = keys[-1] if keys else (0, None)
            if current != (number, raw):
                require(type(number) is int and number > current[0], "stale enrollment")
                require(raw != self.authority.public_bytes_raw()
                        and all(raw != key for _, key in keys), "retired key")
                db.execute("INSERT INTO enrolled VALUES(?, ?)", (number, raw))
                # Epochs issued under the old key no longer order anything.
                db.execute("UPDATE fence SET epoch = 0")
            rows = db.execute("SELECT token, state FROM operations ORDER BY token")
            return {"type": "survey", "domain": self.domain, "device": self.name,
                    "key": raw.hex(), "number": number,
                    "operations": [list(row) for row in rows]}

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

    def _set(self, db, token, state, terminal=None, source=None, target=None):
        db.execute(
            "INSERT INTO operations VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(token) DO"
            " UPDATE SET state = excluded.state, terminal = excluded.terminal,"
            " boot = excluded.boot, source = coalesce(excluded.source, source),"
            " target = coalesce(excluded.target, target)",
            (token, state, terminal, self.boot_id, source, target),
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
            self._set(db, token, "draining", source=record["source"])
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
            # A cancelled drain never started, so it may also be revoked.
            allowed = (None, "drained", "restoring")
            if kind == "revoke":
                allowed += ("cancelled",)
            require(state in allowed, "operation already started")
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
            self._set(db, record["token"], "started",
                      source=record["source"], target=record["target"])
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

    def recover(self, token, now, *, running, next_boot, restore):
        """Settle an unfinished operation after a restart, without an operator.

        The restart ends whatever installer or drain was still running. What
        the device then runs, with nothing staged for a later boot, decides
        the outcome. `restore` returns traffic and must be safe to repeat.
        """
        with self._write() as db:
            row = db.execute(
                "SELECT state, boot, source, target FROM operations WHERE token = ?",
                (token,),
            ).fetchone()
        require(row is not None, "unknown operation")
        state, boot, source, target = row
        require(state in ("draining", "drained", "started", "restoring"),
                "nothing to recover")
        require(boot != self.boot_id, "restart the device first")
        require(running == next_boot, "a different image is staged")
        if state == "started":
            require(running in (source, target), "unknown image, replace or reinstall")
            final = "installed" if running == target else "interrupted"
        else:
            require(running == source, "unknown image, replace or reinstall")
            final = "cancelled"
        restore()
        with self._write() as db:
            self._set(db, token, final, now)
        return final

    def receipt(self, token, *, running, boot):
        """Terminal evidence. There is none while an operation is unresolved."""
        with self._write() as db:
            state, terminal = self._state(db, token)
        names = {"installed": "installed", "revoked": "never-started",
                 "cancelled": "drain-cancelled", "interrupted": "interrupted"}
        require(state in names, "no terminal record")
        operation = names[state]
        return Receipt(token, self.name, operation, terminal, running, boot, False, True)
