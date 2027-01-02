"""Two replacement coordinators recover the same domain at the same time.

Each one enrols both devices, reads them, and drains one router if both reports
show no unfinished work. Every ordering of the six steps is run against real
agents and real signed orders.
"""

import tempfile
import unittest
from itertools import permutations, product
from pathlib import Path

from agent import Agent, provision_agent
from avr import Denied, Ed25519PrivateKey, sign
from rebuild import holds_from

DEVICES = ("R1", "R2")
STEPS = [(who, what) for who in "AB" for what in ("R1", "R2", "drain")]


def orderings():
    """A successor orders a drain only after it has both reports."""
    for order in permutations(STEPS):
        if all(order.index((who, d)) < order.index((who, "drain"))
               for who in "AB" for d in DEVICES):
            yield order


def run(root, order, targets, numbers, numbered):
    old, executor = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys = {who: Ed25519PrivateKey.generate() for who in "AB"}
    agents = {}
    for d in DEVICES:
        path = root / d
        path.unlink(missing_ok=True)
        provision_agent(path)
        agents[d] = Agent(d, old.public_key(), path=path)
    reports, arrivals, out = {"A": {}, "B": {}}, {d: 0 for d in DEVICES}, set()
    for who, what in order:
        key = keys[who]
        if what != "drain":
            arrivals[what] += 1
            # The unnumbered control accepts whichever request arrives last.
            number = numbers[who] if numbered else arrivals[what]
            try:
                report = agents[what].adopt(key.public_key(), number)
            except Denied:
                continue
            reports[who][what] = (report, sign(executor, report))
            continue
        if set(reports[who]) != set(DEVICES):
            continue
        found = []
        for d in DEVICES:  # each report is checked under the number it carries
            found += holds_from(
                {d: reports[who][d]}, devices=[d], key=key,
                number=reports[who][d][0]["number"], executor=executor.public_key())
        if found:
            continue
        device = targets[who]
        message = {"type": "drain", "domain": "lab", "epoch": 1, "device": device,
                   "source": "A", "token": who, "latest_start": 99}
        try:
            agents[device].drain(message, sign(key, message), 1,
                                 running="A", drain=lambda: out.add(device))
        except Denied:
            pass
    return out


class SuccessorTests(unittest.TestCase):
    def count(self, numbers, numbered):
        total = both = some = 0
        with tempfile.TemporaryDirectory() as tmp:
            for order, (a, b) in product(orderings(), list(product(DEVICES, DEVICES))):
                out = run(Path(tmp), order, {"A": a, "B": b}, numbers, numbered)
                total += 1
                both += len(out) == 2
                some += len(out) > 0
        return total, both, some

    def test_without_an_enrollment_order_both_routers_can_be_drained(self):
        total, both, _ = self.count({"A": 0, "B": 0}, numbered=False)
        self.assertEqual(total, 320)
        self.assertGreater(both, 0)
        print(f"\nunnumbered: {both} of {total} runs drained both routers")

    def test_numbered_enrollment_never_drains_both(self):
        for numbers in ({"A": 1, "B": 2}, {"A": 2, "B": 1}):
            total, both, some = self.count(numbers, numbered=True)
            self.assertEqual(both, 0)
            self.assertGreater(some, 0)  # the rule still lets work proceed
            print(f"\nnumbers {numbers}: {both} of {total} both, {some} with one drain")

    def test_a_repeated_number_stalls_instead_of_draining_both(self):
        total, both, some = self.count({"A": 1, "B": 1}, numbered=True)
        self.assertEqual(both, 0)
        print(f"\nsame number: {both} of {total} both, {some} with one drain")


if __name__ == "__main__":
    unittest.main()
