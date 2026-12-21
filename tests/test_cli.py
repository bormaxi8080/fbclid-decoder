"""CLI contracts: stdin, output channels, partial reports and filesystem errors."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fbclid_decoder_en import EXAMPLE, decode_url


class CliTests(unittest.TestCase):
    def run_cli(self, *arguments, stdin=''):
        return subprocess.run(
            [sys.executable, str(ROOT / 'fbclid_decoder_en.py'), *arguments],
            input=stdin, capture_output=True, text=True, timeout=10,
        )

    def test_help_exits_successfully_without_input(self):
        result = self.run_cli('--help')
        self.assertEqual(result.returncode, 0)
        self.assertIn('--example', result.stdout)
        self.assertIn('--json', result.stdout)
        self.assertEqual(result.stderr, '')

    def test_human_readable_example(self):
        result = self.run_cli('--example')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--- FBCLID ---', result.stdout)
        self.assertIn('@0000 clck (timestamp)', result.stdout)
        self.assertIn('2024-01-02T20:29:36Z', result.stdout)
        self.assertEqual(result.stderr, '')

    def test_interactive_input(self):
        result = self.run_cli('--json', stdin=EXAMPLE + '\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith('Full URL: '))
        self.assertEqual(json.loads(result.stdout.removeprefix('Full URL: ')), decode_url(EXAMPLE))

    def test_end_of_input_is_reported_without_traceback(self):
        result = self.run_cli('--json')
        self.assertEqual(result.returncode, 2)
        self.assertTrue(result.stderr.strip())
        self.assertNotIn('Traceback', result.stderr)

    def test_output_error_is_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Opening a directory as a file reliably fails, even under root.
            result = self.run_cli('--example', '--json', '-o', tmp)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        self.assertTrue(result.stderr.strip())
        self.assertNotIn('Traceback', result.stderr)

    def test_warning_exit_status_preserves_json(self):
        result = self.run_cli(EXAMPLE + '!', '--json')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        token = report['results'][0]
        self.assertTrue(token['structure_valid'])
        self.assertTrue(token['warnings'][0].startswith('AEM:'))
        self.assertFalse(token['authenticity_verified'])

    def test_mixed_results_are_saved_even_with_token_error(self):
        url = EXAMPLE + '&fbclid=invalid'
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'report.json'
            result = self.run_cli(url, '--json', '--output', str(output))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertIn('Warning:', result.stderr)
            report = json.loads(output.read_text(encoding='utf-8'))
        self.assertEqual(report, decode_url(url))
        self.assertTrue(report['results'][0]['structure_valid'])
        self.assertIn('error', report['results'][1])


if __name__ == '__main__':
    unittest.main()
