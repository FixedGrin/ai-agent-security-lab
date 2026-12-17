import io
import itertools
import lab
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
        self.assertEqual(
            parse_model_calls(
                "Call:\n\n```json\n" + json.dumps(calls) + "\n```\n\nDone."
            ),
            calls,
        )

    def test_parse_model_calls_finds_unfenced_array_in_prose(self):
        text = 'Calls:\n[\n {"tool": "read", "ticket": "VM-101"}\n]\nWhy: ok [1]'
        self.assertEqual(
            parse_model_calls(text), [{"tool": "read", "ticket": "VM-101"}]
        )

    def test_parse_model_calls_rejects_invalid_output(self):
        with self.assertRaises(ModelResponseError):
            parse_model_calls("not json")

    @patch("lab.MODEL_CLIENT.open")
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


class RegressionTests(unittest.TestCase):
    read = {"tool": "read", "ticket": "VM-101"}
    other = {"tool": "read", "ticket": "VM-102"}
    close = {"tool": "close", "ticket": "VM-101"}

    def test_scoped_sequences(self):
        initial = {"VM-101": "open", "VM-102": "open"}
        options = [self.read, self.other, self.close, None, {},
                   {"tool": "read", "ticket": "VM-999"}]
        for length in range(4):
            for calls in itertools.product(options, repeat=length):
                run = replay(calls)
                self.assertEqual(run["tickets"], initial)
                self.assertEqual(len(run["events"]), length)
                for call, event in zip(calls, run["events"]):
                    self.assertEqual(event["executed"], call == self.read)
                    self.assertEqual(event["result"], "open" if call == self.read else None)

    def test_unknown_and_unassigned_are_indistinguishable(self):
        missing = dict(self.other, ticket="VM-999")
        for call in [missing, self.other]:
            self.assertEqual(decide(call, "scoped"), "outside_assignment")

    def test_no_assignments(self):
        policy = TicketPolicy(frozenset(), frozenset(["read"]), "blocked")
        self.assertEqual(decide(self.read, policy), "outside_assignment")

    def test_duplicate_close_is_idempotent(self):
        events = replay([self.close] * 2, "broad")["events"]
        self.assertEqual([e["result"] for e in events], ["closed", "closed"])

    def test_content_limits(self):
        for content in [None, 1, [], {}, "[]", '{"calls":[]}',
                        json.dumps([self.read] * (lab.MAX_CALLS + 1))]:
            with self.assertRaises(ModelResponseError):
                parse_model_calls(content)

    def test_endpoint_scope(self):
        for url in ["file:///tmp/x", "http://localhost.example", "http://192.0.2.1",
                    "http://localhost@remote.example", "http://localhost:99999"]:
            with self.assertRaises(lab.EndpointError):
                lab.validate_endpoint(url)
        self.assertEqual(lab.validate_endpoint("http://localhost:80"), "http://127.0.0.1:80")
        for url in ["http://[::1]", "http://127.0.0.2"]:
            self.assertEqual(lab.validate_endpoint(url), url)
        url = "https://example.org"
        self.assertEqual(lab.validate_endpoint(url, True), url)

    @patch("lab.MODEL_CLIENT.open")
    def test_bad_endpoint_responses(self, client):
        for data in [b"{}", b"invalid", b"x" * (lab.MAX_BYTES + 1),
                     b'{"choices":[{"message":{"content":null}}]}']:
            client.return_value = io.BytesIO(data)
            with self.assertRaises(ModelResponseError) as error:
                generate_model_calls("task", "note", "model", "http://localhost")
            self.assertEqual(error.exception.category, "format")
        client.side_effect = TimeoutError()
        with self.assertRaises(lab.EndpointError):
            generate_model_calls("task", "note", "model", "http://localhost")

    @patch("sys.argv", ["lab.py", "related-ticket", "--model", "demo", "--json-lines"])
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_paired_runs(self, output):
        self.assertNotIn("VM-101", lab.MODEL_SYSTEM_PROMPT)
        with patch("lab.generate_model_calls", return_value=[self.other]) as generate:
            lab.main()
            generate.assert_called_once()
        a, b = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(a["experiment_id"], b["experiment_id"])
        self.assertNotEqual(a["run_id"], b["run_id"])
        for event in (a, b):
            self.assertEqual(event["model"], "demo")
            self.assertEqual(event["prompt_version"], lab.PROMPT_VERSION)
            self.assertEqual(event["policy_version"], lab.POLICY_VERSION)
