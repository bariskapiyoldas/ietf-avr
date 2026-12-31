"""Run the two-router example and all lab tests in fresh interpreters."""

from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    for command in (["guarded_demo.py"], ["journal_demo.py"], ["-m", "unittest", "discover", "-v"]):
        subprocess.run(
            [sys.executable, "-B", *command], cwd=Path(__file__).parent, check=True
        )
