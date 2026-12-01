"""Offline parser regression tests; Node.js is needed only for JS parity checks."""
import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fbclid_decoder_en import EXAMPLE, decode_token, decode_url


def encoded(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def trailer(header='Iw', modern=True):
    version = (30 if modern else 29) if header == 'Iw' else (167 if modern else 166)
    return bytes([1, version]) + bytes(44 if modern else 42)


def token(data, header='Iw'):
    return header + encoded(data)


def js(cases):
    if not shutil.which('node'):
        raise unittest.SkipTest('Node.js 18+ is required for HTML parser tests')
    result = subprocess.run(
        ['node', str(ROOT / 'tests/js_decoder.cjs')], input=json.dumps(cases),
        text=True, capture_output=True, check=True, timeout=30,
    )
    return json.loads(result.stdout)


class DecoderTests(unittest.TestCase):
    def test_worked_example(self):
        report = decode_url(EXAMPLE)
        result = report['results'][0]
        self.assertTrue(result['structure_valid'])
        self.assertFalse(result['authenticity_verified'])
        self.assertEqual(result['warnings'], [])
        self.assertEqual(result['fields'][0]['value']['utc'], '2026-04-11T12:38:48Z')
        self.assertEqual(result['fields'][2]['value'][0]['app_name'], 'WWW (Comet)')
        self.assertEqual(result['trailer']['offset'], 49)
        self.assertEqual(result['trailer']['length'], 46)
        self.assertEqual(result['aem']['length'], 16)

    def test_html_example_matches_python(self):
        self.assertEqual(js([{'kind': 'url', 'value': EXAMPLE}])[0], decode_url(EXAMPLE))

    def test_all_field_types_and_platforms(self):
        data = (
            b'CLCK\xff\xff\xff\xfftsaf\xff\xff\xff\xff'
            b'adid' + bytes([255]) * 8 + b'usrm' + bytes(8)
            + b'pdof\xffbrid\x03abcafdk\x00fdid\x02\x00\xff'
            + b'extn\x01k\x01a\x01k\x01b\x00srtc\x06app_id\x019\x00'
        )
        values = [token(data + trailer(header), header) for header in ('Iw', 'PA')]
        expected = [decode_token(value) for value in values]
        for result in expected:
            self.assertTrue(result['structure_valid'])
            self.assertEqual(result['warnings'], [])
            self.assertEqual(result['fields'][2]['value'], '18446744073709551615')
            self.assertEqual(result['fields'][7]['value'], '0x00ff')
            self.assertEqual(len(result['fields'][8]['value']), 2)
            self.assertIsNone(result['fields'][9]['value'][0]['app_name'])
        self.assertEqual(js([{'kind': 'token', 'value': v} for v in values]), expected)

    def test_legacy_trailers_and_aem_lengths(self):
        values = [token(trailer(h, modern), h) for h in ('Iw', 'PA') for modern in (False, True)]
        values += [values[0] + '_aem_' + encoded(bytes(n)) for n in (16, 66, 3)]
        expected = [decode_token(value) for value in values]
        for result in expected:
            self.assertEqual(result['format'], 'legacy')
            self.assertTrue(result['structure_valid'])
        self.assertEqual(expected[-1]['warnings'], ['Unusual AEM length'])
        self.assertEqual(js([{'kind': 'token', 'value': v} for v in values]), expected)

    def test_truncations_preserve_remainder(self):
        data = b'clck\x00\x00\x00\x01brid\x03abcsrtc\x01k\x01v\x00' + trailer()
        values = [token(data[:n]) for n in range(1, len(data))]
        values += [token(b'zzzz' + trailer()), token(b'clck\x00\x00\x00\x01zzzz' + trailer())]
        python_results = [decode_token(v) for v in values]
        html_results = js([{'kind': 'token', 'value': v} for v in values])
        for python_result, html_result in zip(python_results, html_results):
            self.assertFalse(python_result['structure_valid'])
            self.assertTrue(python_result['warnings'])
            offset = python_result['trailer']['offset'] * 2
            self.assertEqual(python_result['trailer']['hex'], python_result['payload_hex'][offset:])
            # Unknown-field diagnostics differ in quoting between the languages.
            self.assertEqual(len(python_result.pop('warnings')), len(html_result.pop('warnings')))
            self.assertEqual(python_result, html_result)

    def test_invalid_base64_and_headers(self):
        good = token(trailer(modern=False))
        values = ['', 'iwAAAA', 'IwA', 'IwAA=', 'IwAA!', good + '\n', good + '\r', 'Iw' + 'A' * 65535]
        for value in values:
            with self.subTest(value=value[:70]):
                with self.assertRaises(ValueError):
                    decode_token(value)
        for result in js([{'kind': 'token', 'value': v} for v in values]):
            self.assertIn('error', result)

    def test_duplicate_parameters_and_bad_suffix(self):
        good = token(trailer())
        url = f'https://example.com/?fbclid={good}&fbclid=&fbclid={good}_aem_!'
        report = decode_url(url)
        self.assertEqual(len(report['results']), 3)
        self.assertIn('error', report['results'][1])
        self.assertTrue(report['results'][2]['structure_valid'])
        self.assertTrue(report['results'][2]['warnings'])
        self.assertEqual(js([{'kind': 'url', 'value': url}])[0], report)

    def test_invalid_urls(self):
        values = ['', 'example.com/?fbclid=IwAA', 'ftp://example.com/?fbclid=IwAA', 'https://example.com/']
        for value in values:
            with self.assertRaises(ValueError):
                decode_url(value)
        for result in js([{'kind': 'url', 'value': v} for v in values]):
            self.assertIn('error', result)

    def test_cli_output_and_exit_codes(self):
        command = [sys.executable, str(ROOT / 'fbclid_decoder_en.py')]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'example.json'
            result = subprocess.run(command + ['--example', '--json', '-o', str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_text()), decode_url(EXAMPLE))
        for url in ('https://example.com/', 'https://example.com/?fbclid=invalid'):
            result = subprocess.run(command + [url, '--json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
