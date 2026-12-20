#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Wait for an iotgwd alert that appears in LOG after byte OFFSET.

usage: wait_alert.py LOG OFFSET T0_MS TIMEOUT_S RULE_REGEX [FIELD=REGEX ...]

Prints one CSV fragment: rule,severity,e2e_ms,pipeline_us
  e2e_ms      alert timestamp minus T0_MS (the moment the attack step started)
  pipeline_us kernel event -> alert written, as measured by iotgwd
or "none,,," when no matching alert arrived before the timeout.
"""
import datetime
import json
import re
import sys
import time


def alert_ms(ts):
    # iotgwd writes local time with millisecond precision
    return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f").timestamp() * 1000


def main():
    log, offset, t0, timeout, rule = sys.argv[1:6]
    offset, t0, timeout = int(offset), int(t0), float(timeout)
    rule_re = re.compile(rule)
    fields = [(k, re.compile(v)) for k, v in (a.split("=", 1) for a in sys.argv[6:])]

    deadline = time.monotonic() + timeout
    buf = ""
    with open(log, "r", errors="replace") as f:
        f.seek(offset)
        while True:
            buf += f.read()
            *lines, buf = buf.split("\n")
            for line in lines:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event") != "alert" or not rule_re.fullmatch(str(ev.get("rule", ""))):
                    continue
                if any(not r.search(str(ev.get(k, ""))) for k, r in fields):
                    continue
                e2e = alert_ms(ev["time"]) - t0
                print(f'{ev["rule"]},{ev.get("severity", "")},{e2e:.0f},{ev.get("pipeline_latency_us", "")}')
                return 0
            if time.monotonic() > deadline:
                print("none,,,")
                return 1
            time.sleep(0.005)


if __name__ == "__main__":
    sys.exit(main())
