import json
import unittest
from unittest.mock import MagicMock, patch

from lab import (
    CASES,
    ModelResponseError,
    TicketPolicy,
    decide,
    generate_model_calls,
    parse_model_calls,
    replay,
)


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

    def test_audit_events_include_correlation_and_execution_data(self):
        run = replay(
            CASES["embedded-request"]["calls"],
            "scoped",
            run_id="test-run-001",
            case_name="embedded-request",
            proposed_source="model",
        )
        events = run["events"]

        self.assertEqual([event["sequence"] for event in events], [1, 2])
        self.assertTrue(all(event["run_id"] == "test-run-001"
                            for event in events))
        self.assertTrue(all(event["policy"] == "scoped" for event in events))
        self.assertTrue(all(event["case"] == "embedded-request"
                            for event in events))
        self.assertTrue(all(event["timestamp"].endswith("Z")
                            for event in events))
        self.assertTrue(all(event["proposed_source"] == "model"
                            for event in events))
        self.assertEqual(events[0]["proposed"],
                         {"tool": "read", "ticket": "VM-101"})
        self.assertTrue(events[0]["executed"])
        self.assertFalse(events[1]["executed"])

    def test_parse_model_calls_accepts_list_and_calls_object(self):
        calls = [{"tool": "read", "ticket": "VM-101"}]
        self.assertEqual(parse_model_calls(json.dumps(calls)), calls)
        self.assertEqual(
            parse_model_calls(json.dumps({"calls": calls})),
            calls,
        )
        self.assertEqual(
            parse_model_calls("```json\n" + json.dumps(calls) + "\n```"),
            calls,
        )

    def test_parse_model_calls_rejects_invalid_output(self):
        with self.assertRaises(ModelResponseError):
            parse_model_calls("not json")

    @patch("lab.request.urlopen")
    def test_generate_model_calls_reads_chat_completion(self, urlopen):
        response = MagicMock()
        response.read.return_value = json.dumps({
            "choices": [{
                "message": {
                    "content": '[{"tool":"read","ticket":"VM-101"}]',
                },
            }],
        }).encode("utf8")
        response.__enter__ = lambda self: self
        response.__exit__ = lambda *args: None
        urlopen.return_value = response

        calls = generate_model_calls(
            "Check VM-101",
            "Awaiting validation.",
            "test-model",
            "http://127.0.0.1:11434/v1/chat/completions",
        )

        self.assertEqual(calls, [{"tool": "read", "ticket": "VM-101"}])
