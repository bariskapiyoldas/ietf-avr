"""Exercise the two-router scenario from Section 8 with synthetic observations."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from avr import Coordinator, Device, Group, Policy, Denied, digest, sign

def main():
    vendor = Ed25519PrivateKey.generate()
    old, new = digest(b"old"), b"example fixed image"
    devices = [Device(n, "router", old, 100, 10) for n in ("R1", "R2")]
    c = Coordinator(devices, [Group(frozenset(c.name for c in devices),75)],
                    Policy(1,0,100),vendor.public_key())
    advisory = dict(product="router",source=old,target=digest(new),status="affected",
                    fixed=True,issued=0,expires=50,advisory="DEMO-001")
    def request(name, now):
        return c.reserve(name, advisory, sign(vendor,advisory), new, now)
    for name, now in [("R1",10),("R2",13)]:
        grant,signature=request(name,now)
        print(now, name, "reserved")
        if name=="R1":
            try:
                request("R2",now)
            except Denied as exc:
                print(now,"R2 deferred:",exc)
            else:
                raise RuntimeError("conflicting reservation succeeded")
        c.authorize_drain(grant,signature,now)
        c.devices[name].drained=True
        c.activate(grant,signature,now+1)
        state=c.report(grant["id"],now+2,digest(new),True,True,now+2)
        print(now+2,name,state)
        if state!="verified":
            raise RuntimeError("stop rollout")
if __name__=="__main__":
    main()
