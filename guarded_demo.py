"""Section 8.1 using simulated minutes after 02:00, temporary keys and storage."""

from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from avr import Denied, Device, Group, Policy, digest, sign
from guarded import Guarded, Health, Receipt, provision


def run(path):
    vendor, executor, observer = [Ed25519PrivateKey.generate() for _ in range(3)]
    image = b"synthetic B"
    a, b = digest(b"synthetic A"), digest(image)
    devices = [Device(n, "P", a, 100, 0) for n in ("R1", "R2")]
    provision(path)
    c = Guarded(
        devices,
        [Group(frozenset(("R1", "R2")), 75)],
        Policy(1, 0, 60, max_age=15),
        vendor.public_key(),
        path=path,
        executor=executor.public_key(),
        observer=observer.public_key(),
    )
    m = dict(
        product="P",
        source=a,
        target=b,
        status="affected",
        fixed=True,
        issued=0,
        expires=60,
        advisory="ADV-7",
        revision=3,
    )

    def reserve(name, now):
        return c.reserve(name, m, sign(vendor, m), image, now)

    g, sig = reserve("R1", 0)
    print("02:00 R1 reserved")
    c.authorize_drain(g, sig, 1)
    devices[0].drained = True
    c.activate(g, sig, 3)
    print("02:03 R1 activation started, reply lost")
    devices[0].drained = False
    try:
        reserve("R2", 6)
    except Denied as exc:
        if "pending operation" not in str(exc):
            raise
        print("02:06 R2 blocked after R1 start deadline")
    else:
        raise RuntimeError("R2 admitted before reconciliation")
    token = digest(sig)
    r = Receipt(token, "R1", "installed", 9, b, b, False, True)
    h = Health(token, "R1", 9, 11, True)
    state = c.reconcile(
        g["id"], 11, r, sign(executor, asdict(r)), h, sign(observer, asdict(h))
    )
    if state != "verified":
        raise RuntimeError("R1 has unresolved exposure")
    print("02:11 R1 verified after two simulated minutes")
    reserve("R2", 11)
    print("02:11 R2 admitted on a new request")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        run(Path(tmp) / "lab.db")
