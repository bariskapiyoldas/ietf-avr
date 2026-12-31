from test_avr import AVRTests
from avr import digest, Coordinator


def fixture():
    f = AVRTests()
    f.setUp()
    return f


f = fixture()
g, _ = f.activate()
print(
    "1. Single observation with no queue evidence:",
    f.c.report(g["id"], 12, digest(f.new), True, True, 12),
)
print("R2 admitted:", f.reserve("R2", 12)[0]["device"])
f = fixture()
g, s = f.reserve()
f.c.authorize_drain(g, s, 10)
f.c.cancel(g["id"], 11, restored=True)
print(
    "2. No cancellation receipt for drain, R2 admitted:",
    f.reserve("R2", 11)[0]["device"],
)
f = fixture()
g, _ = f.activate()
f.c.devices["R1"].drained = False
f.c = Coordinator(
    list(f.c.devices.values()), f.c.groups, f.c.policy, f.vendor.public_key()
)
print("3. Restart loses jobs, R2 admitted:", f.reserve("R2", 12)[0]["device"])
f = fixture()
f.activate()
from avr import Group, Device

f.c.devices["R3"] = Device("R3", "router", f.old, 100, 10)
f.c.groups[:] = [Group(frozenset({"R2", "R3"}), 75)]
print("4. Old topology dropped, R2 admitted:", f.reserve("R2", 12)[0]["device"])
