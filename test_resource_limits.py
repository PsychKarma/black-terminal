import json
import unittest
from unittest.mock import patch
import triage

class ResourceLimits(unittest.TestCase):
    def test_event_limit(self):
        with patch.object(triage, 'MAX_DISTINCT_KEYS', 1):
            with self.assertRaises(ValueError):
                triage.summarize([json.dumps({'event': e, 'source': 's'}) for e in ['a', 'b']])
    def test_source_limit(self):
        with patch.object(triage, 'MAX_DISTINCT_KEYS', 1):
            with self.assertRaises(ValueError):
                triage.summarize([json.dumps({'event': 'login_failed', 'source': s}) for s in ['a', 'b']])
    def test_long_key(self):
        with patch.object(triage, 'MAX_KEY_CHARS', 4):
            self.assertEqual(triage.summarize(['{"event":"abcde","source":"s"}'])['malformed_lines'], 1)
