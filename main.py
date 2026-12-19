"""Find bursts of failed sign-ins per account and source IP in a CSV export."""
import argparse
import csv
import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path


def detect(rows, threshold=5, seconds=300):
    if threshold < 1 or seconds < 1:
        raise ValueError("Threshold and window must be positive.")
    events = []
    for row in rows:
        if not all(row.get(k) for k in ("timestamp", "user", "ip", "result")):
            raise ValueError("Expected timestamp,user,ip,result columns.")
        when = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if when.tzinfo is None or row["result"] not in ("success", "failure"):
            raise ValueError("Use timestamps with timezones and success or failure.")
        events.append((when.astimezone(timezone.utc), row["user"],
                       str(ipaddress.ip_address(row["ip"])), row["result"]))
    windows = defaultdict(deque)
    alerts = []
    for when, user, ip, result in sorted(events, key=lambda e: e[0]):
        queue = windows[user, ip]
        while queue and (when - queue[0]).total_seconds() > seconds:
            queue.popleft()
        if result == "success":
            if len(queue) >= threshold:
                alerts.append(dict(user=user, ip=ip, time=when.isoformat(), event="success_after_burst"))
            queue.clear()
        else:
            queue.append(when)
            if len(queue) == threshold:
                alerts.append(dict(user=user, ip=ip, time=when.isoformat(), event="failure_burst"))
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, nargs="?", default=Path(__file__).with_name("logins.csv"))
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    with args.csv.open(encoding="utf-8-sig", newline="") as stream:
        print(json.dumps(detect(csv.DictReader(stream), args.threshold, args.seconds), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(f"Error: {error}") from None
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Cancelled.") from None
