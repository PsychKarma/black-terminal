"""Read-only JSONL event summarizer for authorized defensive lab logs."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

MAX_RECORD_BYTES = 1024 * 1024
MAX_DISTINCT_KEYS = 10000
MAX_KEY_CHARS = 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError('Nonstandard JSON constant')


def read_records(stream):
    """Yield bounded binary records; drain an oversized line once."""
    while True:
        line = stream.readline(MAX_RECORD_BYTES + 1)
        if not line:
            return
        if len(line) <= MAX_RECORD_BYTES:
            yield line
            continue
        while line and not line.endswith(b'\n'):
            line = stream.readline(MAX_RECORD_BYTES + 1)
        yield None


def summarize(lines, threshold=3, redact_sources=False):
    if type(threshold) is not int or threshold < 1:
        raise ValueError('Threshold must be a positive integer')
    counts, failures = Counter(), Counter()
    malformed = 0
    for line in lines:
        try:
            if isinstance(line, bytes):
                if len(line) > MAX_RECORD_BYTES:
                    raise ValueError('Oversized record')
                line = line.decode('utf-8')
            elif not isinstance(line, str) or len(line.encode('utf-8')) > MAX_RECORD_BYTES:
                raise ValueError('Invalid or oversized record')
            if not line.strip():
                continue
            event = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
            if not isinstance(event, dict):
                raise ValueError('Expected JSON object')
            kind, source = event.get('event'), event.get('source')
            if not isinstance(kind, str) or not kind.strip() or not isinstance(source, str) or not source.strip():
                raise ValueError('Expected nonempty event and source strings')
        except (ValueError, TypeError, RecursionError):
            malformed += 1
            continue
        if len(kind) > MAX_KEY_CHARS or len(source) > MAX_KEY_CHARS:
            malformed += 1
            continue
        if kind not in counts and len(counts) >= MAX_DISTINCT_KEYS:
            raise ValueError('Distinct event limit exceeded')
        if kind == 'login_failed' and source not in failures and len(failures) >= MAX_DISTINCT_KEYS:
            raise ValueError('Distinct failed-login source limit exceeded')
        counts[kind] += 1
        if kind == 'login_failed':
            failures[source] += 1
    candidates = [(source,count) for source,count in sorted(failures.items(), key=lambda x: (-x[1], x[0])) if count >= threshold]
    return {
        'valid_events': sum(counts.values()),
        'malformed_lines': malformed,
        'event_counts': dict(sorted(counts.items())),
        'review_candidates': [
            {'source': f'source-{i:03d}' if redact_sources else source, 'failed_logins': count}
            for i, (source, count) in enumerate(candidates, 1)
        ],
        'threshold': threshold,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', help='Authorized JSONL file, or - for standard input')
    parser.add_argument('--threshold', type=int, default=3)
    parser.add_argument('--redact-sources', action='store_true', help='Replace candidate source values with per-report labels; event names remain visible')
    args = parser.parse_args(argv)
    try:
        if args.file == '-':
            result = summarize(read_records(sys.stdin.buffer), args.threshold, args.redact_sources)
        else:
            with Path(args.file).open('rb') as f:
                result = summarize(read_records(f), args.threshold, args.redact_sources)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError) as e:
        print(f'Error: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
