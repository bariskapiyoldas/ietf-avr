"""AVR design experiment: local, in-memory simulation; no real device access."""
from dataclasses import dataclass
from hashlib import sha256
import json
from threading import RLock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def sign(key, record):
    return key.sign(encode(record))

def verified(key, record, signature):
    try:
        key.verify(signature, encode(record))
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False

def digest(data):
    return sha256(data).hexdigest()

class Denied(Exception):
    pass

def require(test, reason):
    if not test:
        raise Denied(reason)

MANIFEST_FIELDS = {"advisory": str, "product": str, "source": str, "target": str,
                   "status": str, "fixed": bool, "issued": int, "expires": int}

def require_manifest(record, image):
    """Refuse malformed input as a decision, not as a KeyError or TypeError."""
    require(isinstance(record, dict), "manifest is not an object")
    require(isinstance(record.get("advisory"), str) and record["advisory"].strip(),
            "missing advisory identity")
    for name, kind in MANIFEST_FIELDS.items():
        require(type(record.get(name)) is kind, f"manifest field missing or invalid: {name}")
    require(isinstance(image, bytes), "image is not bytes")

@dataclass
class Device:
    name: str
    product: str
    image: str
    capacity: int
    observed: int
    healthy: bool = True
    drained: bool = False

@dataclass(frozen=True)
class Group:
    members: frozenset
    min_capacity: int
    max_unavailable: int = 1

@dataclass(frozen=True)
class Policy:
    revision: int
    start: int
    end: int
    max_age: int = 10
    ttl: int = 5
    auto: bool = True

@dataclass
class Job:
    grant: dict
    signature: bytes
    manifest: dict
    manifest_signature: bytes
    image: bytes
    state: str = "reserved"
    drain_authorized: bool = False
    activated_at: int | None = None

class Coordinator:
    """Single authoritative owner. No distributed consensus or persistence."""
    def __init__(self, devices, groups, policy, vendor_public_key):
        self.devices = {d.name: d for d in devices}
        self.groups = groups
        self.policy = policy
        self.vendor = vendor_public_key
        self.key = Ed25519PrivateKey.generate()
        self.jobs = {}
        self.used = set()
        self.audit = []
        self.counter = 0
        self.lock = RLock()
        self.frozen = False

    def _record(self, state, job, now):
        self.audit.append({"time": now, "state": state, "job": job, "policy": self.policy.revision})

    def _window(self, now):
        require(not self.frozen, "domain frozen")
        require(self.policy.auto, "operator approval required")
        require(self.policy.start <= now < self.policy.end, "outside maintenance window")

    def _fresh(self, d, now):
        return 0 <= now-d.observed <= self.policy.max_age

    def _proof(self, name, record, signature, image, now):
        require(verified(self.vendor, record, signature), "untrusted manifest")
        d = self.devices[name]
        require(record["product"] == d.product, "wrong product")
        require(record["source"] == d.image, "source identity changed")
        require(record["status"] == "affected", "applicability not established")
        require(record["fixed"] is True, "fix not established")
        require(record["issued"] <= now < record["expires"], "stale or future advisory")
        require(digest(image) == record["target"], "image digest mismatch")
        require(record["target"] != d.image, "no version change")
        require(self._fresh(d, now) and d.healthy, "device health unknown or bad")

    def _budget(self, name, now, exclude=None):
        require(any(name in g.members for g in self.groups), "no service dependency policy")
        reserved = {j.grant["device"] for k,j in self.jobs.items()
                    if k != exclude and j.state in {"reserved","activating","verifying","uncertain"}}
        require(name not in reserved, "device already reserved")
        for group in self.groups:
            if name not in group.members:
                continue
            unavailable = reserved | {name}
            # stale, drained or failed peers are not counted as service capacity.
            usable = [self.devices[n] for n in group.members
                      if n not in unavailable and self._fresh(self.devices[n],now)
                      and self.devices[n].healthy and not self.devices[n].drained]
            require(len(group.members)-len(usable) <= group.max_unavailable,
                    "unavailability budget exceeded")
            require(sum(d.capacity for d in usable) >= group.min_capacity,
                    "insufficient remaining service capacity")

    def reserve(self, name, record, sig, image, now):
        with self.lock:
            self._window(now)
            require(name in self.devices, "unknown device")
            require(not self.devices[name].drained, "already drained")
            require_manifest(record, image)
            self._proof(name, record, sig, image, now)
            self._budget(name, now)
            self.counter += 1
            g = {"id": str(self.counter), "device": name, "source":record["source"],
                 "target":record["target"],"manifest":digest(encode(record)),
                 "revision":self.policy.revision,"issued":now,
                 "expires":min(now+self.policy.ttl,self.policy.end,record["expires"])}
            signature = sign(self.key,g)
            self.jobs[g["id"]] = Job(dict(g),signature,dict(record),sig,bytes(image))
            self._record("reserved",g["id"],now)
            return dict(g),signature

    def authorize_drain(self, grant, sig, now):
        """Check the budget before a simulated external drain."""
        return self._transition(grant, sig, now, drain=True)

    def activate(self, grant, sig, now):
        return self._transition(grant, sig, now, drain=False)

    def _transition(self, grant, sig, now, drain):
        with self.lock:
            require(verified(self.key.public_key(),grant,sig), "invalid grant signature")
            i = grant["id"]
            require(i in self.jobs and i not in self.used, "unknown or replayed grant")
            job = self.jobs[i]
            require(job.state == "reserved" and grant == job.grant, "grant not active")
            self._window(now)
            require(grant["issued"] <= now < grant["expires"], "grant expired")
            require(grant["revision"] == self.policy.revision, "policy changed")
            name = grant["device"]
            self._proof(name,job.manifest,job.manifest_signature,job.image,now)
            require(digest(encode(job.manifest)) == grant["manifest"], "manifest changed")
            self._budget(name,now,exclude=i)
            if drain:
                require(not job.drain_authorized, "drain already authorized")
                require(not self.devices[name].drained, "already drained")
                job.drain_authorized = True
                self._record("drain_authorized", i, now)
                return
            require(job.drain_authorized, "drain unauthorized")
            require(self.devices[name].drained, "traffic drain not verified")
            self.used.add(i)
            job.state = "activating"
            job.activated_at = now
            self._record("activating",i,now)

    def report(self, job_id, now, running, post_health, independent, observed):
        """Trusted local test fixture; real authenticated observation is not implemented."""
        with self.lock:
            j = self.jobs[job_id]
            require(j.state == "activating", "not in flight")
            d = self.devices[j.grant["device"]]
            # Failure or uncertainty keeps reservation; no automatic recovery here.
            if not (running == j.grant["target"] and post_health is True and independent is True
                    and j.activated_at <= observed <= now and now-observed <= self.policy.max_age):
                j.state = "uncertain"
                self.frozen = True
                self._record("uncertain",job_id,now)
                return "uncertain"
            d.image = running
            d.healthy = True
            d.drained = False  # simulated evidence also covers restoration into service
            d.observed = observed
            j.state = "verified"
            self._record("verified",job_id,now)
            return "verified"

    def cancel(self, job_id, now, *, restored=False):
        with self.lock:
            j = self.jobs[job_id]
            require(j.state == "reserved", "cannot release in-flight or uncertain work")
            require(not self.devices[j.grant["device"]].drained, "restore drained device first")
            require(not j.drain_authorized or restored is True,
                    "independent restoration evidence required")
            j.state = "cancelled"
            self.used.add(job_id)
            self._record("cancelled",job_id,now)
