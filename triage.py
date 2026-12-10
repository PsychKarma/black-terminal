"""Read-only JSONL event summarizer for authorized defensive lab logs."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def summarize(lines, threshold=3):
    if threshold < 1:
        raise ValueError('Threshold must be positive')
    counts, failures = Counter(), Counter()
    malformed = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError('Expected JSON object')
            kind, source = event.get('event'), event.get('source')
            if not isinstance(kind, str) or not kind.strip() or not isinstance(source, str) or not source.strip():
                raise ValueError('Expected nonempty event and source strings')
        except (ValueError, TypeError):
            malformed += 1
            continue
        counts[kind] += 1
        if kind == 'login_failed':
            failures[source] += 1
    return {
        'valid_events': sum(counts.values()),
        'malformed_lines': malformed,
        'event_counts': dict(sorted(counts.items())),
        'review_candidates': [
            {'source': source, 'failed_logins': count}
            for source, count in sorted(failures.items(), key=lambda x: (-x[1], x[0]))
            if count >= threshold
        ],
        'threshold': threshold,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('--threshold', type=int, default=3)
    args = parser.parse_args(argv)
    try:
        with args.file.open(encoding='utf-8') as f:
            result = summarize(f, args.threshold)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError) as e:
        print(f'Error: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
