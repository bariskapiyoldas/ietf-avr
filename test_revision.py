"""Regression checks for the review branch."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
from io import StringIO
from dataclasses import replace
from sqlite3 import OperationalError
import test_guarded
from avr import Denied, digest
from guarded_demo import run


class Revision(unittest.TestCase):
    def setUp(self):
        self.lab = test_guarded.Lab()
        self.lab.setUp()
        self.addCleanup(self.lab.doCleanups)

    def test_withdrawal_survives_restart(self):
        self.lab.c.withdraw(digest(self.lab.f.new))
        self.lab.restart()
        with self.assertRaisesRegex(Denied, "withdrawn"):
            self.lab.f.reserve()

    def test_missing_database_does_not_reinitialize(self):
        self.lab.path.unlink()
        with self.assertRaises(OperationalError):
            self.lab.f.reserve()
        self.assertFalse(self.lab.path.exists())

    def test_withdrawal_during_drain(self):
        g, s = self.lab.f.reserve()
        c = self.lab.c
        c.authorize_drain(g, s, 10)
        c.devices["R1"].drained = True
        c.withdraw(g["target"])
        with self.assertRaisesRegex(Denied, "withdrawn"):
            c.activate(g, s, 11)
        self.lab.blocked()

    def test_health_before_terminal_event(self):
        self.lab.start()
        with self.assertRaisesRegex(Denied, "interval"):
            self.lab.finish(h=replace(self.lab.h, start=15))
        self.lab.blocked()

    def test_example(self):
        output = StringIO()
        with TemporaryDirectory() as tmp, redirect_stdout(output):
            run(Path(tmp) / "demo.db")
        self.assertEqual(
            [line.split()[2] for line in output.getvalue().splitlines()],
            ["reserved", "activation", "blocked", "verified", "admitted"],
        )
