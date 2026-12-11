import io
import json
import unittest
from triage import MAX_RECORD_BYTES, read_records, summarize


def event(kind='login_failed', source='lab'):
    return json.dumps({'event': kind, 'source': source})


class TriageTests(unittest.TestCase):
    def test_candidate(self):
        result = summarize([event()] * 3 + [event('login_success')])
        self.assertEqual(result['valid_events'], 4)
        self.assertEqual(result['review_candidates'], [{'source': 'lab', 'failed_logins': 3}])

    def test_below_threshold(self):
        self.assertEqual(summarize([event()] * 2)['review_candidates'], [])

    def test_malformed(self):
        result = summarize(['{', '[]', '{"event":"x"}', '  ', event()])
        self.assertEqual(result['malformed_lines'], 3)
        self.assertEqual(result['valid_events'], 1)

    def test_sort(self):
        result = summarize([event(source='z')] * 2 + [event(source='a')] * 3, 2)
        self.assertEqual([x['source'] for x in result['review_candidates']], ['a', 'z'])

    def test_empty(self):
        self.assertEqual(summarize([])['valid_events'], 0)

    def test_bad_threshold(self):
        with self.assertRaises(ValueError):
            summarize([], 0)


    def test_duplicate_keys(self):
        result = summarize(['{"event":"login_failed","source":"a","source":"b"}'])
        self.assertEqual(result['malformed_lines'], 1)
        self.assertEqual(result['valid_events'], 0)

    def test_invalid_utf8_and_nonstandard_constant(self):
        result = summarize([b'\xff', '{"event":"x","source":"lab","extra":NaN}', event()])
        self.assertEqual(result['malformed_lines'], 2)
        self.assertEqual(result['valid_events'], 1)

    def test_bounded_records(self):
        stream = io.BytesIO(b'x' * (MAX_RECORD_BYTES + 200) + b'\n' + event().encode() + b'\n')
        result = summarize(read_records(stream))
        self.assertEqual(result['malformed_lines'], 1)
        self.assertEqual(result['valid_events'], 1)

    def test_redacted_sources(self):
        result = summarize([event(source='synthetic-a')] * 3 + [event(source='synthetic-b')] * 2, 2, redact_sources=True)
        self.assertEqual(result['review_candidates'], [
            {'source':'source-001','failed_logins':3},
            {'source':'source-002','failed_logins':2},
        ])
        self.assertNotIn('synthetic-a', json.dumps(result))

    def test_invalid_threshold_type(self):
        for bad in (True, 1.5, 0):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                summarize([], bad)

if __name__ == '__main__':
    unittest.main()
