# BLACK TERMINAL // LAB 001

A tiny, read-only defensive log triage experiment. It summarizes newline-delimited JSON events and flags sources with repeated failed logins for manual review. Runs entirely offline, using Python 3.10+ and its standard library.

```sh
python triage.py demo.jsonl
python triage.py demo.jsonl --threshold 2
python triage.py demo.jsonl --redact-sources
python -m unittest -v
```

The included demo is synthetic and uses documentation-only IP address ranges. Required fields: `event` and `source`, both nonempty strings. Failed authentication uses the event name `login_failed`. Malformed records are counted and skipped. Counts cover the supplied file, not a time window. A review candidate is a heuristic, not evidence of an attack. No network activity, blocking, or changes to log files occur. Use only logs you are authorized to access; avoid publishing personal or sensitive log data.

### Input and sharing safeguards

Use `-` as the file argument to read standard input. UTF-8 JSONL records are limited to 1 MiB including the line terminator; oversized, invalid UTF-8, duplicate-key and nonstandard JSON records are counted as malformed. `--redact-sources` replaces review-candidate source values with report-local labels, not hashes. Event names and aggregate counts remain visible; review all output before sharing. This is a heuristic summary, not anonymization or an attack verdict.

Version 0.2.0: local prototype. MIT license.

### Resource limits

Event and source names longer than 1,024 characters are counted as malformed. Reports support at most 10,000 distinct event names and 10,000 distinct failed-login sources; exceeding either counter limit aborts with an error rather than silently dropping counts.
