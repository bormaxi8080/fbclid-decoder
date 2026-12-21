"""Exercise the standalone CLI with site-packages disabled."""
import base64
import csv
import json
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

    def test_confidential_default_and_selected_fields(self):
        for lang in ('en', 'ru'):
            prefix = self.root / lang
            args = ['--lang', lang, '--format', 'json,csv,markdown,png,pdf,zip',
                    '--zip-formats', 'json,csv,markdown,png,pdf', '-o', prefix]
            warning = self.cli(EXAMPLE, *args)
            self.assertIn('Warning:' if lang == 'en' else 'Предупреждение:', warning)
            with zipfile.ZipFile(prefix.with_suffix('.zip')) as archive:
                self.assertIsNone(archive.testzip())
                for ext in ('png', 'pdf'):
                    self.assertEqual(archive.read('fbclid-confidential.'+ext), prefix.with_suffix('.'+ext).read_bytes())
                for ext in ('json', 'csv', 'md'):
                    for data in (archive.read('fbclid-confidential.'+ext), prefix.with_suffix('.'+ext).read_bytes()):
                        self.assertIn(b'2024', data)
                        self.assertIn(b'IwY2', data)
                row = json.loads(archive.read('fbclid-confidential.json'))[0]
                self.assertEqual(row['url'], EXAMPLE)
                self.assertFalse(row['redacted'])
                self.assertTrue(row['app_ids'] and row['timestamps'] and row['payload_hex'] and row['aem'])
                labels = pdf_text(archive.read('fbclid-confidential.pdf'))
                self.assertIn('CONFIDENTIAL' if lang == 'en' else 'КОНФИДЕНЦИАЛЬНО', labels)
                self.assertIn(EXAMPLE, ''.join(labels))
            self.cli(EXAMPLE+'&fbclid=omit-me', *args, '--result', 'clean',
                     '--fields', 'token,url', code=2)
            with zipfile.ZipFile(prefix.with_suffix('.zip')) as archive:
                row = json.loads(archive.read('fbclid-confidential.json'))[0]
                self.assertEqual(row['url'], '')
                self.assertNotIn('fields', row)
                labels = ''.join(pdf_text(archive.read('fbclid-confidential.pdf')))
                self.assertNotRegex(labels, 'omit-me|app_id|2024')
                self.assertIn(EXAMPLE.split('=')[1], labels)

    def test_confidential_continuations(self):
        url = EXAMPLE + '&note=' + 'x'*4000 + 'last-marker'
        self.cli(url, '--fields', 'url', '--zip-formats', 'json,pdf,png', '-o', self.dest)
        with zipfile.ZipFile(self.dest) as archive:
            self.assertEqual(len(json.loads(archive.read('fbclid-confidential.json'))), 1)
            self.assertIn('fbclid-confidential-2-of-2.png', archive.namelist())
            self.assertIn('last-marker', ''.join(pdf_text(archive.read('fbclid-confidential.pdf'))))

    def test_cards_and_redaction(self):
        for lang in ('ru', 'en'):
            args = ['--redacted', '--lang', lang, '--example', '--format', 'png', '-o', self.dest]
            self.assertEqual(self.cli(*args), '')
            png = self.dest.read_bytes()
            self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
            self.assertEqual(struct.unpack('>II', png[16:24]), (1440, 810))
            self.cli(*args[1:])
            self.assertNotEqual(self.dest.read_bytes(), png)
            self.cli(EXAMPLE.replace('example.com', 'secret.example'), '--lang', lang,
                     '--redacted', '--format', 'zip', '-o', self.dest)
            with zipfile.ZipFile(self.dest) as archive:
                self.assertEqual(archive.namelist(), ['fbclid-redacted.png'])
                self.assertEqual(archive.read(archive.namelist()[0]), png)

    def test_subset_pdf_zip_and_png(self):
        for lang in ('en', 'ru'):
            args = ['--redacted', '--input', self.source, '--lang', lang, '--result', 'recognized',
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

    def test_zip_formats_share_pages_and_redaction(self):
        for lang in ('en', 'ru'):
            args = ['--redacted', '--input', self.source, '--lang', lang, '--result', 'recognized',
                    '--platform', 'facebook', '--token-format', 'modern', '--fields', 'format',
                    '--pages', '5, 1–2, 2', '-o', self.dest]
            self.cli(*args, '--format', 'pdf', code=2)
            pdf = self.dest.read_bytes()
            self.assertEqual(self.cli(*args, '--zip-formats', 'json, CSV, markdown',
                                      '--zip-formats', 'pdf,png', code=2), '')
            with zipfile.ZipFile(self.dest) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(z.namelist(), ['fbclid-redacted.'+ext for ext in ('json', 'csv', 'md', 'pdf')]
                                 + [f'fbclid-redacted-{n}-of-5.png' for n in (1, 2, 5)])
                self.assertEqual(z.read('fbclid-redacted.pdf'), pdf)
                self.assertTrue(all(z.read(n).startswith(b'\x89PNG') for n in z.namelist()[4:]))
                text = [z.read(n).decode() for n in z.namelist()[:3]]
                self.assertNotRegex(''.join(text), 'private-marker|secret-marker|https|IwY2|platform|utc|basis')
                expected = [*range(2, 81, 2), 162]
                rows = json.loads(text[0])
                self.assertEqual([r['row'] for r in rows], expected)
                self.assertTrue(all(r['redacted'] and r['format'] == 'modern' for r in rows))
                self.assertEqual([int(r['row']) for r in csv.DictReader(text[1].splitlines())], expected)
                self.assertEqual([int(line.split('|')[0]) for line in text[2].splitlines()[2:]], expected)

    def test_text_zip_and_invalid_zip_options(self):
        self.cli('--redacted', '--input', self.source, '--format', 'zip', '--zip-formats', 'json,markdown',
                 '--result', 'error', '--pages', 'even', '-o', self.dest, code=2)
        with zipfile.ZipFile(self.dest) as z:
            self.assertEqual(z.namelist(), ['fbclid-redacted.json', 'fbclid-redacted.md'])
            rows = json.loads(z.read('fbclid-redacted.json'))
            self.assertEqual(len(rows), 40)
            self.assertTrue(all(r['error'] == 'Invalid input' and r['redacted'] for r in rows))
        original = self.dest.read_bytes()
        for lang in ('en', 'ru'):
            for args in (['zip'], ['json,'], ['pdf,pdf'], ['csv', '--format', 'json'],
                         ['json', '--redacted', '--fields', 'url'], ['json', '--pages', '2']):
                error = self.cli('--lang', lang, '--example', '--zip-formats', *args, '-o', self.dest, code=2)
                self.assertEqual(bool(re.search('[а-яА-Я]', error)), lang == 'ru')
                self.assertEqual(self.dest.read_bytes(), original)
        self.assertIn('-o', self.cli('--example', '--zip-formats', 'json,csv', code=2))

    def test_invalid_options_preserve_files(self):
        self.dest.write_bytes(b'original')
        for lang in ('ru', 'en'):
            for options in (['--pages', '1–2'], ['--pages', '0'], ['--pages', '3-1'],
                            ['--pages', 'even'], ['--result', 'error'], ['--redacted', '--fields', 'url,token']):
                error = self.cli('--lang', lang, '--example', '--format', 'png', '-o', self.dest,
                                 *options, code=2)
                self.assertRegex(error, '[А-Яа-я]' if lang == 'ru' else '[a-z]')
                self.assertEqual(self.dest.read_bytes(), b'original')
        self.assertIn('-o', self.cli('--example', '--format', 'pdf', code=2))
        self.assertIn('--pages', self.cli('--example', '--format', 'csv', '--pages', '1', code=2))
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_all_formats_share_filtered_redacted_rows(self):
        for lang in ('ru', 'en'):
            prefix = self.root / lang
            err = self.cli('--redacted', '--lang', lang, '--input', self.source, '--result', 'clean',
                           '--platform', 'Facebook', '--token-format', 'modern',
                           '--format', 'json,csv,markdown', '--format', 'png,pdf,zip',
                           '--fields', 'format,field_count', '--pages', 'even', '-o', prefix, code=2)
            self.assertEqual(err, '')
            records = json.loads(prefix.with_suffix('.json').read_text(encoding='utf-8'))
            self.assertEqual([r['row'] for r in records], list(range(2, 163, 2)))
            self.assertTrue(all(r['redacted'] and 'platform' not in r for r in records))
            csv_rows = list(csv.DictReader(prefix.with_suffix('.csv').read_text(encoding='utf-8').splitlines()))
            self.assertEqual([(int(r['row']), r['utc']) for r in csv_rows],
                             [(r['row'], r['utc']) for r in records])
            md = prefix.with_suffix('.md').read_text(encoding='utf-8')
            self.assertEqual(len(md.splitlines()), 83)
            labels = pdf_text(prefix.with_suffix('.pdf').read_bytes())
            self.assertEqual([s for s in labels if re.fullmatch(r'\d+ / 1', s)],
                             [f'{i} / 1' for i in [*range(42, 81, 2), *range(122, 161, 2)]])
            self.assertIn('Современный' if lang == 'ru' else 'Modern', labels)
            for text in (str(records), str(csv_rows), md, str(labels)):
                self.assertNotRegex(text, 'private-marker|secret-marker|https|IwY2|payload_hex')
            with zipfile.ZipFile(prefix.with_suffix('.zip')) as archive:
                self.assertEqual(archive.namelist(), [f'fbclid-redacted-{i}-of-5.png' for i in (2, 4)])
                self.assertEqual(archive.read(archive.namelist()[0]), prefix.with_suffix('.png').read_bytes())

    def test_multi_export_validates_before_replacing_files(self):
        existing = self.dest.with_suffix('.json')
        existing.write_bytes(b'original')
        for args in (['--format', 'json,pdf', '--pages', '3'],
                     ['--format', 'json,zip', '--result', 'error'],
                     ['--format', 'json,csv', '--redacted', '--fields', 'url'],
                     ['--format', 'json,png', '--redacted', '--fields', 'token'],
                     ['--format', 'json,json'], ['--format', 'json,,pdf']):
            self.assertTrue(self.cli('--example', *args, '-o', self.dest, code=2))
            self.assertEqual(existing.read_bytes(), b'original')
            self.assertEqual(set(self.root.iterdir()), {existing, self.source})
        self.assertIn('-o', self.cli('--example', '--format', 'json,csv', code=2))
        self.assertIn('префикс', self.cli('--example', '--lang', 'ru', '--format', 'pdf,csv', code=2))
        source = self.root / 'report.csv'
        source.write_text('url\n'+EXAMPLE+'\n', encoding='utf-8')
        self.cli('--input', source, '--format', 'json,csv', '--redacted', '-o', self.dest, code=2)
        self.assertEqual(existing.read_bytes(), b'original')
        self.assertIn(EXAMPLE, source.read_text(encoding='utf-8'))

    def test_multi_text_only_and_directory_naming(self):
        folder = self.root / 'reports'
        folder.mkdir()
        for lang, warning in [('en', 'Warning:'), ('ru', 'Предупреждение:')]:
            args = ['--lang', lang, '--example', '--formats', 'json, markdown', '-o', folder]
            self.assertIn(warning, self.cli(*args))
            self.assertEqual(json.loads((folder/'fbclid-report.json').read_text())[0]['url'], EXAMPLE)
            self.assertEqual(self.cli(*args, '--redacted'), '')
            for ext in ('json', 'md'):
                self.assertNotIn('https', (folder/('fbclid-report.'+ext)).read_text(encoding='utf-8'))

    def test_all_field_combinations_and_formats(self):
        art = Artwork()
        legacy = 'PA'+base64.urlsafe_b64encode(bytes([1, 166])+bytes(42)).decode().rstrip('=')
        urls = [EXAMPLE+'!', 'invalid', 'https://example.com/?fbclid=PAAQ',
                'https://example.com/?fbclid='+legacy]
        for ru in (True, False):
            keys = SUMMARY[::-1]
            rows, _ = analysis(urls, keys, True)
            page = report_page(art, rows[:1], 1, keys, ru, False)
            labels = [item[0] for item in page.labels]
            self.assertLess(labels.index('Число предупреждений' if ru else 'Warning count'),
                            labels.index('Платформа' if ru else 'Platform'))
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
