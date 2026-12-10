import json
import unittest
from triage import summarize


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


if __name__ == '__main__':
    unittest.main()
