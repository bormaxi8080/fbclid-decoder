import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from fbclid_decoder_en import EXAMPLE, FULL, SUMMARY, analysis, decode_url, redact
from tools.check import check


class Reports(unittest.TestCase):
    def test_redaction(self):
        url = EXAMPLE + '&fbclid=bad'
        report = decode_url(url)
        safe = redact(report)
        js = subprocess.check_output(['node', 'tests/js_decoder.cjs'], text=True,
                                     input=json.dumps([dict(kind='redact', value=url)]))
        self.assertEqual(json.loads(js), [safe])
        for value in (url, report['results'][0]['token'], report['results'][0]['payload_hex'], 'bad'):
            self.assertNotIn(value, js)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)/'private'
            dest.write_text('old')
            run = subprocess.run([sys.executable, 'fbclid_decoder_en.py', url, '--redacted',
                                  '-o', str(dest)], capture_output=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(dest.read_text()), safe)
            if os.name == 'posix':
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)

    def test_block(self):
        marker = 'Iw' + 'z'*48
        for prefix in ('', '?fbclid%3D'):
            with self.assertRaises(SystemExit) as failure:
                check(prefix + marker)
            self.assertNotIn(marker, str(failure.exception))

    def test_batch(self):
        import csv
        from fbclid_decoder_en import VERSION
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in ('csv', 'txt'):
                src = Path(tmp)/('input.' + suffix)
                src.write_text(('url\n' if suffix == 'csv' else '') + EXAMPLE + '\nwrong\n' + EXAMPLE)
                for source in (['--input', str(src)], ['--example']):
                    for fmt in ('csv', 'markdown', 'json'):
                        run = subprocess.run([sys.executable, 'fbclid_decoder_en.py', *source,
                                              '--redacted', '--format', fmt, '--fields', 'platform'],
                                             capture_output=True, text=True)
                        self.assertEqual(run.returncode, 2 if len(source)==2 else 0, run.stderr)
                        self.assertIn(VERSION, run.stdout)
                        self.assertNotIn(EXAMPLE.split('=')[1], run.stdout)
                        self.assertNotIn('field_count', run.stdout)
                        self.assertNotIn('wrong', run.stdout)
                        if fmt != 'markdown' and len(source)==2:
                            rows = (json.loads(run.stdout) if fmt=='json'
                                    else list(csv.DictReader(run.stdout.splitlines())))
                            self.assertEqual([r['status'] for r in rows], ['ok','error','ok'])

    def test_web_columns_match_cli(self):
        inputs = [EXAMPLE + '&fbclid=bad', 'invalid', EXAMPLE + '!']
        reports = json.loads(subprocess.check_output(
            ['node', 'tests/ui.cjs', 'fbclid_decoder_en.html', '--parity'], text=True))
        for actual, safe, fields in zip(reports, (True, False), (SUMMARY, FULL), strict=True):
            expected, _ = analysis(inputs, fields, safe)
            for web, cli in zip(actual, expected, strict=True):
                # Independent runs can start in different seconds.
                self.assertRegex(web.pop('utc'), r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$')
                cli.pop('utc')
                self.assertEqual(list(web), list(cli))
                self.assertEqual(web, cli)
