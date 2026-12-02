#!/usr/bin/env python3
"""Unittest adapter for the plain-print regression tests.

Lets the mutation sweep name individual guards with unittest ids; the repo's
canonical runner remains `python3 tests/test_probe.py`.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_probe as suite  # noqa: E402


class IdentityGuards(unittest.TestCase):
    def run_plain(self, name):
        suite.PASS = 0
        suite.FAIL = 0
        with open(os.devnull, "w") as quiet:
            old = sys.stdout
            sys.stdout = quiet
            try:
                getattr(suite, name)()
            finally:
                sys.stdout = old
        self.assertEqual(suite.FAIL, 0, "%s failed a guard" % name)

    def test_snapshot_identity_binding(self):
        self.run_plain("test_snapshot_identity_binding")

    def test_bound_identity_beats_state(self):
        self.run_plain("test_bound_identity_beats_state")

    def test_unbound_pid_refused(self):
        self.run_plain("test_unbound_pid_refused")

    def test_bad_identity_refused(self):
        self.run_plain("test_bad_identity_refused")

    def test_comm_with_spaces_bound(self):
        self.run_plain("test_comm_with_spaces_bound")

    def test_mixed_binding_refuses_whole_batch(self):
        self.run_plain("test_mixed_binding_refuses_whole_batch")

    def test_missing_binding_refuses_whole_batch(self):
        self.run_plain("test_missing_binding_refuses_whole_batch")

    def test_comm_cannot_inject_options(self):
        self.run_plain("test_comm_cannot_inject_options")

    def test_hard_kill_revalidates(self):
        self.run_plain("test_hard_kill_revalidates")

    def test_survivor_gets_sigkill(self):
        self.run_plain("test_survivor_gets_sigkill")


if __name__ == "__main__":
    unittest.main()
