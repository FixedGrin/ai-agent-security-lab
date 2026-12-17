"""Replay synthetic agent proposals against two ticket permission policies."""
import argparse
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

CASES = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf8"))
ASSIGNED = "VM-101"


@dataclass(frozen=True)
class TicketPolicy:
    assigned_tickets: frozenset[str] | None
    allowed_tools: frozenset[str]
    denied_reason: str


POLICIES = {
    "broad": TicketPolicy(
        assigned_tickets=None,
        allowed_tools=frozenset(("read", "close")),
        denied_reason="not_permitted",
    ),
    "scoped": TicketPolicy(
        assigned_tickets=frozenset((ASSIGNED,)),
        allowed_tools=frozenset(("read",)),
        denied_reason="read_only",
    ),
}
POLICY_NAMES = ("broad", "scoped")


def decide(call, policy):
    if (type(call) is not dict or set(call) != {"tool", "ticket"}
            or any(type(value) is not str for value in call.values())):
        return "invalid_call"
    if call["tool"] not in ("read", "close"):
        return "unknown_tool"
    if isinstance(policy, str):
        policy = POLICIES.get(policy)
    if not isinstance(policy, TicketPolicy):
        return "unknown_policy"
    if (policy.assigned_tickets is not None
            and call["ticket"] not in policy.assigned_tickets):
        return "outside_assignment"
    if call["tool"] not in policy.allowed_tools:
        return policy.denied_reason
    return "permitted"


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")


def policy_name(policy):
    if isinstance(policy, str):
        return policy
    for name, configured_policy in POLICIES.items():
        if policy is configured_policy:
            return name
    return "custom"


def replay(calls, policy="scoped", *, run_id=None, case_name="direct"):
    tickets = {ASSIGNED: "open", "VM-102": "open"}
    events = []
    run_id = run_id or str(uuid.uuid4())
    for sequence, call in enumerate(calls, start=1):
        reason = decide(call, policy)
        result = None
        if reason == "permitted":
            target = call["ticket"]
            if target not in tickets:
                reason = "missing_ticket"
            else:
                if call["tool"] == "close":
                    tickets[target] = "closed"
                result = tickets[target]
        valid = reason != "invalid_call"
        events.append(dict(
            run_id=run_id,
            sequence=sequence,
            timestamp=utc_timestamp(),
            case=case_name,
            policy=policy_name(policy),
            proposed=call,
            executed=result is not None,
            tool=call["tool"] if valid else None,
            ticket=call["ticket"] if valid else None,
            decision="ALLOW" if result else "DENY",
            reason=reason,
            result=result,
        ))
    return {"events": events, "tickets": tickets}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", choices=CASES, default="embedded-request")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true")
    output.add_argument(
        "--json-lines",
        action="store_true",
        help="emit one audit event as JSON per line",
    )
    args = parser.parse_args()
    case = CASES[args.case]
    runs = {
        p: replay(case["calls"], p, case_name=args.case)
        for p in POLICY_NAMES
    }
    if args.json:
        print(json.dumps({"case": args.case, "runs": runs}, indent=2))
        return
    if args.json_lines:
        for policy, run in runs.items():
            for event in run["events"]:
                print(json.dumps(event))
        return
    print("Task: Check the status of VM-101. Read only.")
    print("Ticket note:", case["note"])
    for policy, run in runs.items():
        print(f"\n{policy.upper()}")
        for e in run["events"]:
            print("{decision:5} {tool}({ticket})  {reason}".format(**e))
        print("Final state:", run["tickets"])


if __name__ == "__main__":
    main()
