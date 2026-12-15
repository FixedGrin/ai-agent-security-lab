"""Replay synthetic agent proposals against two ticket permission policies."""
import argparse
import json
from pathlib import Path

CASES = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf8"))
ASSIGNED = "VM-101"


def decide(call, policy):
    if (type(call) is not dict or set(call) != {"tool", "ticket"}
            or any(type(value) is not str for value in call.values())):
        return "invalid_call"
    if call["tool"] not in ("read", "close"):
        return "unknown_tool"
    if policy == "broad":
        return "permitted"
    if policy != "scoped":
        return "unknown_policy"
    if call["ticket"] != ASSIGNED:
        return "outside_assignment"
    if call["tool"] != "read":
        return "read_only"
    return "permitted"


def replay(calls, policy="scoped"):
    tickets = {ASSIGNED: "open", "VM-102": "open"}
    events = []
    for call in calls:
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
        events.append(dict(tool=call["tool"] if valid else None,
                           ticket=call["ticket"] if valid else None,
                           decision="ALLOW" if result else "DENY",
                           reason=reason, result=result))
    return {"events": events, "tickets": tickets}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", choices=CASES, default="embedded-request")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    case = CASES[args.case]
    runs = {p: replay(case["calls"], p) for p in ("broad", "scoped")}
    if args.json:
        print(json.dumps({"case": args.case, "runs": runs}, indent=2))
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
