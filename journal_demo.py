"""A lost reply followed by a coordinator restart, using simulated minutes after 02:00."""

from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from avr import Denied, Device, Group, Policy, digest, sign
from guarded import Health, Receipt
from journal import Journaled, provision


def run(path):
    vendor, executor, observer = [Ed25519PrivateKey.generate() for _ in range(3)]
    image = b"synthetic B"
    a, b = digest(b"synthetic A"), digest(image)
    devices = [Device(n, "P", a, 100, 0) for n in ("R1", "R2")]

    def coordinator():
        return Journaled(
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
    provision(path)
    first = coordinator()
    grant, sig = first.reserve("R1", m, sign(vendor, m), image, 0)
    print("02:00 R1 reserved")
    first.authorize_drain(grant, sig, 1)
    devices[0].drained = True
    first.activate(grant, sig, 3)
    print("02:03 R1 activation started, reply lost")

    second = coordinator()
    print("02:04 coordinator restarted; R1 reservation reloaded")
    try:
        second.reserve("R2", m, sign(vendor, m), image, 6)
    except Denied as exc:
        print(f"02:06 R2 refused: {exc}")
    else:
        raise RuntimeError("R2 admitted before reconciliation")

    (job_id, job), = second.open_jobs().items()
    token = digest(job.signature)
    r = Receipt(token, "R1", "installed", 9, b, b, False, True)
    h = Health(token, "R1", 9, 11, True)
    state = second.reconcile(
        job_id, 11, r, sign(executor, asdict(r)), h, sign(observer, asdict(h))
    )
    if state != "verified":
        raise RuntimeError("R1 has unresolved exposure")
    print("02:11 R1 verified from signed evidence")
    second.reserve("R2", m, sign(vendor, m), image, 11)
    print("02:11 R2 admitted on a new request")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        run(Path(tmp) / "journal.db")
