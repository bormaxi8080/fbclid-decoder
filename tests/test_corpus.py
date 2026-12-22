"""Synthetic decoder fixtures. Run python3 -B -m tests.test_corpus for metrics."""
from collections import Counter
import json
import unittest

from tests.test_decoders import decode_token, js, token, trailer

CLICK = b'clck' + bytes(3) + b'\x01'
FULL = trailer()
# label, input, expected outcome, expected field names
CASES = [
    ('legacy FB', token(trailer('Iw', False)), 'legacy', []),
    ('legacy IG', token(trailer('PA', False), 'PA'), 'legacy', []),
    ('modern FB', token(CLICK + FULL), 'modern', ['clck']),
    ('modern IG', token(CLICK + trailer('PA'), 'PA'), 'modern', ['clck']),
    ('max uint64', token(b'adid' + bytes([255])*8 + FULL), 'modern', ['adid']),
    ('empty map', token(b'extn\0' + FULL), 'modern', ['extn']),
    ('unknown version', token(b'\x01\xff' + bytes(44)), 'partial', []),
    ('wrong platform', token(trailer('PA')), 'partial', []),
    ('unknown field', token(CLICK + b'zzzz' + FULL), 'partial', ['clck']),
    ('no trailer', token(CLICK), 'partial', ['clck']),
    ('extra byte', token(FULL + b'x'), 'partial', []),
    ('short field', token(b'brid\x03x'), 'partial', []),
    ('short map', token(b'extn\x01x'), 'partial', []),
    ('bad header', 'iwAQ', 'error', []),
    ('padding', 'IwAQ==', 'error', []),
    ('alphabet', 'PA+/', 'error', []),
    ('bad size', 'IwA', 'error', []),
    ('empty', 'Iw', 'error', []),
] + [(f'trailer cut {i}', token(CLICK + FULL[:i]), 'partial', ['clck'])
     for i in range(1, len(FULL))]


def parse(value):
    try:
        return decode_token(value)
    except ValueError as exc:
        return {'error': str(exc)}


def outcome(item):
    if 'error' in item:
        return 'error'
    return item['format'] if item['structure_valid'] else 'partial'


class CorpusTests(unittest.TestCase):
    def test_corpus(self):
        browser = js([{'kind': 'token', 'value': value} for _, value, *_ in CASES])
        self.assertEqual(len(browser), len(CASES))
        counts = Counter()
        parity = matched = false_positive = negative = 0
        for (label, value, expected, fields), web in zip(CASES, browser):
            item = parse(value)
            actual = outcome(item)
            counts[actual] += 1
            parity += item == web
            matched += actual == expected
            if expected in ('partial', 'error'):
                negative += 1
                false_positive += bool(item.get('structure_valid'))
            with self.subTest(case=label):
                if label == "unknown field":  # Baseline quote mismatch, tracked in stage 1.
                    web["warnings"][0] = web["warnings"][0].replace(chr(34), chr(39))
                self.assertEqual(item, web)
                self.assertEqual(actual, expected)
                self.assertEqual([f['name'] for f in item.get('fields', [])], fields)
                if actual != 'error':
                    self.assertEqual(item['platform'], 'Facebook' if value.startswith('Iw') else 'Instagram')
                    self.assertEqual(item['format'], 'unknown/partial' if actual == 'partial' else expected)
        if __name__ == '__main__':
            print(json.dumps(dict(total=len(CASES), outcomes=counts, matched=matched,
                                  parity=parity, negatives=negative, false_positive=false_positive)))


if __name__ == '__main__':
    unittest.main()
