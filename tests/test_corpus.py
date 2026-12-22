"""Synthetic decoder fixtures. Run python3 -B -m tests.test_corpus for metrics."""
from collections import Counter
import json
import unittest

from tests.test_decoders import decode_token, js, token, trailer
from fbclid_decoder_en import decode_url, diagnostic_codes, DIAGNOSTICS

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
    ('binary field', token(b'\xffabc'), 'partial', []),
    ('duplicate', token(CLICK + b'CLCK' + bytes(4) + FULL), 'modern', ['clck', 'CLCK']),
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
    def test_diagnostics(self):
        cases = [
            ('Iw' + 'A'*65535, ['too_long']),
            ('XXAA', ['unknown_header']),
            ('IwA', ['invalid_base64url']),
            ('IwAR', ['noncanonical_base64url', 'truncated_trailer']),
            (token(CLICK + b'CLCK' + bytes(4) + FULL), ['duplicate_field']),
            (token(b'\xffabc'), ['unknown_field']),
            (token(b'brid\x02x'), ['truncated_field']),
            (token(CLICK), ['missing_trailer']),
            (token(FULL[:-1]), ['truncated_trailer']),
            (token(FULL + b'x'), ['extra_bytes']),
            (token(trailer('PA')), ['platform_mismatch']),
            (token(b'\x01\xff'), ['unknown_version']),
            (token(FULL) + '_aem_', ['invalid_aem']),
            (token(FULL) + '_aem_AR', ['noncanonical_aem', 'unusual_aem_length']),
            (token(CLICK + FULL), []),
        ]
        self.assertEqual(set(DIAGNOSTICS), {c for _, codes in cases for c in codes})
        urls = ['https://example.org/?fbclid=' + value for value, _ in cases]
        browser = js([{'kind': 'codes', 'value': url} for url in urls])
        self.assertEqual(browser, [expected for _, expected in cases])
        for url, (_, expected) in zip(urls, cases):
            self.assertEqual(diagnostic_codes(decode_url(url)['results'][0]), expected)

    def test_invalid_urls(self):
        urls = ['https://' + host + '/?fbclid=IwAQI'
                for host in ('example.org:99999', 'example.org:a', 'bad host', '[::1')]
        self.assertEqual(js([{'kind': 'url', 'value': u} for u in urls]),
                         [{'error': 'Expected a full HTTP(S) URL'}]*len(urls))
        for url in urls:
            with self.assertRaisesRegex(ValueError, 'Expected a full'):
                decode_url(url)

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
