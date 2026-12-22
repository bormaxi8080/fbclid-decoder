"""End-to-end checks for deterministic offline evidence packages."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

from fbclid_decoder_en import KNOWLEDGE, VERSION
from tests.test_confidence import cli
from tests.test_corpus import CASES
from tests.test_decoders import ROOT
from tests.test_url_context import DEST, FB, wrap

LABEL = 'Архив №42'
COLLECTED = '2026-10-14T11:12:13+03:00'
RAW = ('\ufeffprivate notes\r\n<a href="' + wrap(DEST) + '">example</a>\r\n').encode()


def web(raw, name='test.html', safe=False, **options):
    request = dict(raw=base64.b64encode(raw).decode('ascii'), name=name, safe=safe,
                   label=LABEL, collected=COLLECTED, **options)
    result = subprocess.run(['node', 'tests/ui.cjs', 'fbclid_decoder_en.html', '--dfir'],
                            input=json.dumps(request).encode(), capture_output=True, cwd=ROOT, timeout=15)
    if result.returncode:
        raise AssertionError(result.stderr.decode())
    return result.stdout


class DfirTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / 'private.html'
        self.source.write_bytes(RAW)
        self.target = self.source.with_suffix('.zip')

    def build(self, *extra, code=0):
        result = cli('--dfir', '--source-label', LABEL, '--collected-at', COLLECTED,
                     '--input', str(self.source), '-o', str(self.target), *extra)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, '')
        data = self.target.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.assertIn(digest, result.stderr)
        checked = cli('--lang', 'ru', '--verify-dfir', str(self.target))
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn(digest, checked.stdout)
        if os.name == 'posix':
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        return data

    def test_reproducibility_and_provenance(self):
        data = self.build()
        self.assertEqual(data, self.build('--lang', 'ru', '--full'))
        self.assertEqual(data, web(RAW))
        self.assertNotIn(self.source.name.encode(), data)
        with ZipFile(io.BytesIO(data)) as z:
            self.assertEqual(z.read('source.bin'), RAW)
            meta = json.loads(z.read('metadata.json'))
            self.assertEqual(meta['decoder'], VERSION)
            self.assertEqual(meta['knowledge'], KNOWLEDGE['version'])
            self.assertEqual(meta['source'], dict(size=len(RAW), sha256=hashlib.sha256(RAW).hexdigest(),
                                                  label=LABEL, collected_at=COLLECTED))
            log = json.loads(z.read('transformations.json'))
            self.assertTrue(log[0]['bom'] and log[0]['normalize_cr'])
            self.assertEqual(log[3]['steps'], ['percent'])
            self.assertEqual(log[-1]['action'], 'decode_fbclid')
            self.assertEqual(json.loads(z.read('report.json'))['links'][1]['normalized'], DEST)
            self.assertEqual(z.read('SHA256SUMS').decode(), ''.join(
                f'{hashlib.sha256(z.read(n)).hexdigest()}  {n}\n' for n in z.namelist()[:-1]))

    def test_redaction_and_screen_mode(self):
        data = self.build('--redacted')
        self.assertEqual(data, web(RAW, safe=True))
        self.assertEqual(data, web(RAW, safe=True, screen=True))
        for secret in ['source.bin', LABEL, COLLECTED, FB, 'private', 'example.org', hashlib.sha256(RAW).hexdigest()]:
            self.assertNotIn(secret.encode(), data)
        with ZipFile(io.BytesIO(data)) as z:
            report = json.loads(z.read('report.json'))
            self.assertNotIn('links', report)
            self.assertEqual(report['summary']['tokens'], 1)

    def test_shared_decoder_corpus(self):
        raw = '\n'.join('https://example.org/?fbclid=' + token for _, token, *_ in CASES).encode()
        self.source.write_bytes(raw)
        self.assertEqual(self.build(code=2), web(raw))

    def test_csv_and_edited_input(self):
        self.source = self.source.with_suffix('.csv')
        raw = ('url,note\r\n"' + DEST + '",private\r\n').encode()
        self.source.write_bytes(raw)
        self.assertEqual(self.build(), web(raw, 'input.csv'))
        with ZipFile(io.BytesIO(web(RAW, edit=DEST))) as z:
            self.assertEqual(z.read('source.bin'), DEST.encode())

    def test_verify_detects_changes_and_unexpected_paths(self):
        data = self.build()
        for extra in (False, True):
            with ZipFile(io.BytesIO(data)) as src, ZipFile(self.target, 'w') as out:
                for name in src.namelist():
                    body = src.read(name)
                    if not extra and name == 'report.json':
                        body += b' '
                    out.writestr(name, body)
                if extra:
                    out.writestr('../unexpected', b'')
            self.assertEqual(cli('--verify-dfir', str(self.target)).returncode, 2)
        self.target.write_bytes(data[:40])
        self.assertEqual(cli('--verify-dfir', str(self.target)).returncode, 2)

    def test_invalid_options_and_partial_results(self):
        for args in [('--source-label', LABEL), ('--dfir',), ('--dfir', '--redacted', '--full'),
                     ('--dfir', '--collected-at', 'invalid'), ('--dfir', '--result', 'warning'),
                     ('--dfir', '--json')]:
            result = cli('--lang', 'ru', '--input', str(self.source), '-o',
                         str(self.source if len(args)==1 else self.target), *args)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(self.target.exists())
            self.assertEqual(self.source.read_bytes(), RAW)
        self.source.write_bytes(b'https://example.org/?fbclid=bad')
        with ZipFile(io.BytesIO(self.build(code=2))) as z:
            self.assertTrue(json.loads(z.read('metadata.json'))['review_required'])
            self.assertEqual(json.loads(z.read('transformations.json'))[-1]['status'], 'error')
