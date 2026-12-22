"""Interpretation claims, privacy and parser parity."""
import json
import subprocess
import sys
import unittest
from urllib.parse import quote

from tests.test_corpus import CASES, CLICK, FULL, js, parse, token, trailer
from tests.test_decoders import ROOT
from fbclid_decoder_en import assess_confidence, decode_token, CONFIDENCE_TEXT

APP = b'srtc\x06app_id\x0a6628568379\x06app_id\x03xyz\x00'
FIELDS = (CLICK + b'tdcp' + bytes(4) + b'adid' + bytes(8) + b'brid\x03abc'
          + b'usrm' + bytes(8) + APP)
URL = 'https://example.org/?fbclid='


def cli(*args):
    return subprocess.run([sys.executable, '-B', str(ROOT / 'fbclid_decoder_en.py'), *args],
                          text=True, capture_output=True, timeout=15)


class ConfidenceTests(unittest.TestCase):
    def test_parity(self):
        values = [v for _, v, *_ in CASES] + [token(FIELDS + FULL), token(CLICK + FULL) + '_aem_']
        browser = js([{'kind': 'confidence', 'value': URL + quote(v, safe='')} for v in values])
        self.assertEqual(browser, [assess_confidence(parse(v)) for v in values])

    def test_claims(self):
        item = decode_token(token(FIELDS + FULL))
        before = json.dumps(item)
        confidence = assess_confidence(item)
        self.assertEqual(json.dumps(item), before)
        self.assertEqual(confidence['completeness'], 'complete')
        claims = confidence['claims']
        self.assertEqual([(c['evidence'], c['level']) for c in claims], [
            ('matched', 'high'), ('utc', 'confirmed'), ('click', 'medium'),
            ('utc', 'confirmed'), ('event', 'unknown'), ('ad', 'low'),
            ('browser', 'low'), ('opaque', 'unknown'), ('map', 'confirmed'),
            ('app', 'high'), ('no_app', 'unknown')])
        self.assertEqual(claims[3]['offset'], len(CLICK))
        for c in claims:
            for key in ('level', 'source', 'evidence'):
                self.assertTrue(all(CONFIDENCE_TEXT[c[key]]))

    def test_structure_and_coverage(self):
        item = decode_token(token(CLICK + FULL) + '_aem_')
        self.assertTrue(item['structure_valid'])
        self.assertEqual(assess_confidence(item)['completeness'], 'partial')
        self.assertEqual(assess_confidence(parse(token(FULL)))['completeness'], 'legacy_block')
        self.assertEqual(assess_confidence(parse('bad')), {'completeness': 'unavailable', 'claims': []})
        partial = assess_confidence(parse(token(CLICK*2 + trailer('PA'))))
        self.assertEqual(partial['claims'][0]['level'], 'low')
        self.assertEqual(partial['claims'][0]['evidence'], 'conflict')
        self.assertIn('duplicate', [c['evidence'] for c in partial['claims']])

    def test_cli(self):
        url = URL + token(FIELDS + FULL)
        baseline = cli('--json', '--diagnostics', url)
        for lang, phrase in [('en', 'Interpretation confidence'), ('ru', 'Достоверность интерпретации')]:
            args = ['--lang', lang, '--confidence', '--diagnostics', url]
            self.assertIn(phrase, cli(*args).stdout)
            result = cli(*args, '--json')
            self.assertEqual(result.returncode, baseline.returncode)
            data = json.loads(result.stdout)
            self.assertEqual(data['results'][0].pop('confidence'), assess_confidence(parse(token(FIELDS + FULL))))
            self.assertEqual(data, json.loads(baseline.stdout))
            safe = cli(*args, '--redacted')
            summary = json.loads(safe.stdout)['results'][0]['confidence']
            self.assertEqual(summary, {'completeness': 'complete', 'counts': {
                'confirmed': 3, 'high': 2, 'medium': 1, 'low': 2, 'unknown': 3}})
            for secret in ('example.org', 'brid', 'app_id', '6628568379', 'abc', token(FIELDS + FULL)):
                self.assertNotIn(secret, safe.stdout + safe.stderr)
