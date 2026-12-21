"""Exercise the standalone CLI with site-packages disabled."""
import base64
import itertools
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from fbclid_decoder_en import EXAMPLE, SUMMARY, Artwork, analysis, report_page

SCRIPT = Path(__file__).resolve().parents[1] / 'fbclid_decoder_en.py'


def pdf_text(data):
    chars = {code: chr(int(value, 16)) for code, value in
             re.findall(rb'<([a-f0-9]{2})> <([a-f0-9]{4})>', data)}
    return [''.join(chars[code[i:i+2]] for i in range(0, len(code), 2))
            for code in re.findall(rb'Tm <([a-f0-9]+)> Tj', data)]


class VisualCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root/'report'
        self.source = self.root/'private-marker.txt'
        self.source.write_text(('invalid\n'+EXAMPLE+'&note=secret-marker\n')*81, encoding='utf-8')

    def cli(self, *args, code=0):
        result = subprocess.run([sys.executable, '-IS', SCRIPT, *args], capture_output=True,
                                text=True, cwd=self.root, timeout=30)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertNotIn('Traceback', result.stderr)
        return result.stderr

    def test_cards_and_redaction(self):
        for lang in ('ru', 'en'):
            args = ['--lang', lang, '--example', '--format', 'png', '-o', self.dest]
            self.assertEqual(self.cli(*args), '')
            png = self.dest.read_bytes()
            self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
            self.assertEqual(struct.unpack('>II', png[16:24]), (1440, 810))
            self.cli(*args, '--redacted')
            self.assertEqual(self.dest.read_bytes(), png)
            self.cli(EXAMPLE.replace('example.com', 'secret.example'), '--lang', lang,
                     '--format', 'zip', '-o', self.dest)
            with zipfile.ZipFile(self.dest) as archive:
                self.assertEqual(archive.namelist(), ['fbclid-redacted.png'])
                self.assertEqual(archive.read(archive.namelist()[0]), png)

    def test_subset_pdf_zip_and_png(self):
        for lang in ('en', 'ru'):
            args = ['--input', self.source, '--lang', lang, '--result', 'recognized',
                    '--platform', 'facebook', '--token-format', 'modern',
                    '--fields', 'format,warning_count', '-o', self.dest]
            self.assertEqual(self.cli(*args, '--format', 'pdf', '--pages', '5, 1–2, 2', code=2), '')
            pdf = self.dest.read_bytes()
            self.assertTrue(pdf.startswith(b'%PDF-1.4'))
            self.assertIn(b'/Count 3 ', pdf)
            self.assertIn(b'/ToUnicode', pdf)
            labels = pdf_text(pdf)
            self.assertEqual(labels.count('Современный' if lang == 'ru' else 'Modern'), 41)
            self.assertEqual([s for s in labels if re.fullmatch(r'\d+ / 1', s)],
                             [f'{n} / 1' for n in [*range(2, 81, 2), 162]])
            self.assertNotRegex(' '.join(labels), 'Facebook|secret-marker|private-marker|payload|https|IwY2')
            self.cli(*args, '--format', 'zip', '--pages', 'even', code=2)
            with zipfile.ZipFile(self.dest) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.namelist(), [f'fbclid-redacted-{n}-of-5.png' for n in (2, 4)])
                second = archive.read(archive.namelist()[0])
            self.cli(*args, '--format', 'png', '--page', '2', code=2)
            self.assertEqual(second, self.dest.read_bytes())
            self.cli(*args, '--format', 'zip', '--pages', 'odd', code=2)
            with zipfile.ZipFile(self.dest) as archive:
                self.assertEqual(archive.namelist(), [f'fbclid-redacted-{n}-of-5.png' for n in (1, 3, 5)])

    def test_invalid_options_preserve_files(self):
        self.dest.write_bytes(b'original')
        for lang in ('ru', 'en'):
            for options in (['--pages', '1–2'], ['--pages', '0'], ['--pages', '3-1'],
                            ['--pages', 'even'], ['--result', 'error'], ['--fields', 'url,token']):
                error = self.cli('--lang', lang, '--example', '--format', 'png', '-o', self.dest,
                                 *options, code=2)
                self.assertRegex(error, '[А-Яа-я]' if lang == 'ru' else '[a-z]')
                self.assertEqual(self.dest.read_bytes(), b'original')
        self.assertIn('-o', self.cli('--example', '--format', 'pdf', code=2))
        self.assertIn('--pages', self.cli('--example', '--format', 'csv', '--pages', '1', code=2))
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_all_field_combinations_and_formats(self):
        art = Artwork()
        legacy = 'PA'+base64.urlsafe_b64encode(bytes([1, 166])+bytes(42)).decode().rstrip('=')
        urls = [EXAMPLE+'!', 'invalid', 'https://example.com/?fbclid=PAAQ',
                'https://example.com/?fbclid='+legacy]
        for ru in (True, False):
            for n in range(1, 6):
                for keys in itertools.combinations(SUMMARY, n):
                    rows, _ = analysis(urls, keys, True)
                    for row in rows:
                        page = report_page(art, [row], 1, keys, ru, False)
                        self.assertEqual(len(page.rgb), 1440*810*3)
                    page = report_page(art, rows, 1, keys, ru, True)
                    self.assertEqual(len(page.rgb), 1440*(504+76*4)*3)
                    labels = [item[0] for item in page.labels]
                    self.assertEqual('Instagram' in labels, 'platform' in keys)
                    self.assertEqual(('Старый' if ru else 'Legacy') in labels, 'format' in keys)
