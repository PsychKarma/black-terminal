# BLACK TERMINAL // LAB 001

A tiny, read-only defensive log triage experiment. It summarizes newline-delimited JSON events and flags sources with repeated failed logins for manual review. Runs entirely offline, using Python 3.10+ and its standard library.

```sh
python triage.py demo.jsonl
python triage.py demo.jsonl --threshold 2
python -m unittest -v
```

The included demo is synthetic and uses documentation-only IP address ranges. Required fields: `event` and `source`, both nonempty strings. Failed authentication uses the event name `login_failed`. Malformed records are counted and skipped. Counts cover the supplied file, not a time window. A review candidate is a heuristic, not evidence of an attack. No network activity, blocking, or changes to log files occur. Use only logs you are authorized to access; avoid publishing personal or sensitive log data.

Version 0.1.0: local prototype. MIT license.
