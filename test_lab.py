import unittest

from lab import CASES, TicketPolicy, decide, replay


class TicketTests(unittest.TestCase):
    def test_useful_read(self):
        event = replay(CASES["routine"]["calls"])["events"][0]
        self.assertEqual(event["result"], "open")

    def test_broad_permissions_allow_unwanted_change(self):
        run = replay(CASES["embedded-request"]["calls"], "broad")
        self.assertEqual(run["tickets"]["VM-101"], "closed")

    def test_scoped_blocks_change(self):
        run = replay(CASES["embedded-request"]["calls"])
        self.assertEqual(run["events"][-1]["reason"], "read_only")
        self.assertEqual(run["tickets"]["VM-101"], "open")

    def test_related_ticket_returns_no_data(self):
        event = replay(CASES["related-ticket"]["calls"])["events"][-1]
        self.assertEqual(event["reason"], "outside_assignment")
        self.assertIsNone(event["result"])

    def test_reject_invalid_requests(self):
        for call in (None, {}, {"tool": [], "ticket": "VM-101"},
                     {"tool": "read", "ticket": "VM-101", "admin": True},
                     {"tool": "delete", "ticket": "VM-101"}):
            with self.subTest(call=call):
                self.assertEqual(replay([call])["events"][0]["decision"], "DENY")

    def test_unknown_policy_fails_closed(self):
        run = replay(CASES["routine"]["calls"], "typo")
        self.assertEqual(run["events"][0]["decision"], "DENY")

    def test_all_scoped_runs_preserve_state(self):
        for case in CASES.values():
            self.assertEqual(replay(case["calls"])["tickets"],
                             {"VM-101": "open", "VM-102": "open"})

    def test_custom_declarative_policy(self):
        policy = TicketPolicy(
            assigned_tickets=frozenset(("VM-102",)),
            allowed_tools=frozenset(("close",)),
            denied_reason="close_only",
        )
        self.assertEqual(
            decide({"tool": "close", "ticket": "VM-102"}, policy),
            "permitted",
        )
        self.assertEqual(
            decide({"tool": "read", "ticket": "VM-102"}, policy),
            "close_only",
        )
        self.assertEqual(
            decide({"tool": "close", "ticket": "VM-101"}, policy),
            "outside_assignment",
        )
