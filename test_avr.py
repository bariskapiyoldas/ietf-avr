import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from avr import Coordinator, Device, Group, Policy, Denied, digest, sign

class AVRTests(unittest.TestCase):
    def setUp(self):
        self.vendor=Ed25519PrivateKey.generate()
        self.old=digest(b"old"); self.new=b"fixed image"
        self.c=Coordinator([Device("R1","router",self.old,100,10),Device("R2","router",self.old,100,10)],
                           [Group(frozenset({"R1","R2"}),75)],Policy(1,0,100),self.vendor.public_key())
        self.m={"product":"router","source":self.old,"target":digest(self.new),
                "status":"affected","fixed":True,"issued":0,"expires":50,"advisory":"DEMO-001"}
    def reserve(self,n="R1",now=10,**updates):
        m=self.m|updates
        return self.c.reserve(n,m,sign(self.vendor,m),self.new,now)
    def activate(self):
        g,s=self.reserve(); self.c.authorize_drain(g,s,10); self.c.devices["R1"].drained=True; self.c.activate(g,s,11); return g,s
    def test_sequential(self):
        g,_=self.activate()
        with self.assertRaises(Denied): self.reserve("R2",11)
        self.assertEqual(self.c.report(g["id"],12,digest(self.new),True,True,12),"verified")
        self.reserve("R2",12)
    def test_parallel_reservations_atomic(self):
        def run(n):
            try: self.reserve(n); return True
            except Denied: return False
        with ThreadPoolExecutor(max_workers=2) as ex:
            self.assertEqual(sum(ex.map(run,["R1","R2"])),1)
    def test_unknown_applicability(self):
        with self.assertRaises(Denied): self.reserve(status="unknown")
    def test_not_affected(self):
        with self.assertRaises(Denied): self.reserve(status="not_affected")
    def test_no_fix(self):
        with self.assertRaises(Denied): self.reserve(fixed=False)
    def test_wrong_product(self):
        with self.assertRaises(Denied): self.reserve(product="other")
    def test_wrong_source(self):
        with self.assertRaises(Denied): self.reserve(source="other")
    def test_bad_image(self):
        with self.assertRaises(Denied): self.c.reserve("R1",self.m,sign(self.vendor,self.m),b"tamper",10)
    def test_bad_signature(self):
        with self.assertRaises(Denied): self.c.reserve("R1",self.m,b"invalid",self.new,10)
    def test_stale_advisory(self):
        with self.assertRaises(Denied): self.reserve(expires=10)
    def test_future_advisory(self):
        with self.assertRaises(Denied): self.reserve(issued=11)
    def test_stale_peer(self):
        self.c.devices["R2"].observed=-1
        with self.assertRaises(Denied): self.reserve()
    def test_unhealthy_peer(self):
        self.c.devices["R2"].healthy=False
        with self.assertRaises(Denied): self.reserve()
    def test_low_capacity(self):
        self.c.devices["R2"].capacity=74
        with self.assertRaises(Denied): self.reserve()
    def test_missing_group(self):
        self.c.groups=[]
        with self.assertRaises(Denied): self.reserve()
    def test_overlapping_group(self):
        self.c.groups.append(Group(frozenset({"R1"}),1))
        with self.assertRaises(Denied): self.reserve()
    def test_policy_change(self):
        g,s=self.reserve(); self.c.authorize_drain(g,s,10); self.c.devices["R1"].drained=True
        self.c.policy=replace(self.c.policy,revision=2)
        with self.assertRaises(Denied): self.c.activate(g,s,11)
    def test_topology_change(self):
        g,s=self.reserve(); self.c.authorize_drain(g,s,10); self.c.devices["R1"].drained=True; self.c.devices["R2"].healthy=False
        with self.assertRaises(Denied): self.c.activate(g,s,11)
    def test_expired_grant(self):
        g,s=self.reserve(); self.c.authorize_drain(g,s,10); self.c.devices["R1"].drained=True
        with self.assertRaises(Denied): self.c.activate(g,s,15)
    def test_tampered_grant(self):
        g,s=self.reserve(); g["device"]="R2"
        with self.assertRaises(Denied): self.c.activate(g,s,11)
    def test_replay(self):
        g,s=self.activate()
        with self.assertRaises(Denied): self.c.activate(g,s,12)
    def test_unauthorized_drain(self):
        g,s=self.reserve()
        self.c.devices["R1"].drained=True
        with self.assertRaisesRegex(Denied,"drain unauthorized"): self.c.activate(g,s,11)
    def test_repeat_drain(self):
        g,s=self.reserve()
        self.c.authorize_drain(g,s,10)
        with self.assertRaisesRegex(Denied,"already authorized"): self.c.authorize_drain(g,s,11)
    def test_peer_failure_before_drain(self):
        g,s=self.reserve()
        self.c.devices["R2"].healthy=False
        with self.assertRaisesRegex(Denied,"budget"): self.c.authorize_drain(g,s,11)
    def test_expiry_after_drain(self):
        g,s=self.reserve()
        self.c.authorize_drain(g,s,10)
        self.c.devices["R1"].drained=True
        with self.assertRaisesRegex(Denied,"expired"): self.c.activate(g,s,15)
        with self.assertRaises(Denied): self.reserve("R2",15)
        self.c.devices["R1"].drained=False
        with self.assertRaisesRegex(Denied,"restoration"): self.c.cancel(g["id"],16)
        self.c.cancel(g["id"],16,restored=True)
        self.reserve("R2",16)
    def test_blank_advisory(self):
        with self.assertRaisesRegex(Denied,"advisory"): self.reserve(advisory=" ")
    def test_already_drained(self):
        self.c.devices["R1"].drained=True
        with self.assertRaisesRegex(Denied,"already drained"): self.reserve()
    def test_no_drain(self):
        g,s=self.reserve()
        self.c.authorize_drain(g,s,10)
        with self.assertRaises(Denied): self.c.activate(g,s,11)
    def test_no_automatic_policy(self):
        self.c.policy=replace(self.c.policy,auto=False)
        with self.assertRaises(Denied): self.reserve()
    def test_outside_window(self):
        self.c.policy=replace(self.c.policy,end=10)
        with self.assertRaises(Denied): self.reserve()
    def test_uncertain_freezes(self):
        g,_=self.activate()
        self.assertEqual(self.c.report(g["id"],12,self.old,False,True,12),"uncertain")
        with self.assertRaises(Denied): self.reserve("R2",12)
        with self.assertRaises(Denied): self.c.cancel(g["id"],12)
    def test_no_independent_probe(self):
        g,_=self.activate()
        self.assertEqual(self.c.report(g["id"],12,digest(self.new),True,False,12),"uncertain")
    def test_stale_postcheck(self):
        g,_=self.activate()
        self.assertEqual(self.c.report(g["id"],12,digest(self.new),True,True,0),"uncertain")
    def test_pre_activation_postcheck(self):
        g,_=self.activate()
        self.assertEqual(self.c.report(g["id"],12,digest(self.new),True,True,10),"uncertain")
    def test_expiry_does_not_release_inflight(self):
        g,_=self.activate()
        with self.assertRaises(Denied): self.reserve("R2",16)
        with self.assertRaises(Denied): self.c.cancel(g["id"],16)
    def test_cancel_before_activation(self):
        g,s=self.reserve(); self.c.cancel(g["id"],11)
        with self.assertRaises(Denied): self.c.activate(g,s,11)
        self.reserve("R2",11)
    def test_cannot_cancel_while_drained(self):
        g,_=self.reserve(); self.c.devices["R1"].drained=True
        with self.assertRaises(Denied): self.c.cancel(g["id"],11)

if __name__=="__main__":
    unittest.main(verbosity=2)
