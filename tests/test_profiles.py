"""Cross-check the standalone CLI and the actual web profile reader/writer."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from fbclid_decoder_en import EXAMPLE


class Profiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.profile = self.root / 'profile.json'

    def cli(self, *options, code=0):
        run = subprocess.run([sys.executable, '-IS', 'fbclid_decoder_en.py', *options],
                             text=True, input='', capture_output=True, timeout=20)
        self.assertEqual(run.returncode, code, run.stderr)
        self.assertNotIn('Traceback', run.stderr)
        return run

    def web(self):
        data = subprocess.check_output(['node', 'tests/ui.cjs', 'fbclid_decoder_en.html', '--profile-roundtrip'],
                                       input=self.profile.read_bytes(), timeout=15)
        self.profile.write_bytes(data)
        return json.loads(data)

    def test_round_trip_redacted_fields_and_filters(self):
        for lang in ('ru', 'en'):
            run = self.cli('--lang', lang, '--save-profile', self.profile, '--redacted',
                           '--format', 'markdown', '--zip-formats', 'json,markdown,pdf,png',
                           '--fields', 'field_count', '--report-fields', 'format',
                           '--result', 'clean', '--platform', 'facebook', '--token-format', 'modern')
            self.assertEqual(run.stdout + run.stderr, '')
            original = json.loads(self.profile.read_bytes())
            profile = self.web()
            self.assertEqual(profile, original)
            self.assertEqual(profile['format'], 'md')
            self.assertEqual(profile['filters']['filterPlatform'], 'Facebook')
            output = self.root / lang
            args = ['--lang', lang, '--profile', self.profile, '--example']
            self.assertIn('field_count', self.cli(*args).stdout)
            self.cli(*args, '--format', 'json,zip', '-o', output)
            row = json.loads(output.with_suffix('.json').read_bytes())[0]
            self.assertTrue(row['redacted'])
            self.assertNotIn('format', row)
            self.assertIn('field_count', row)
            with zipfile.ZipFile(output.with_suffix('.zip')) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(z.namelist(), ['fbclid-redacted.' + ext for ext in ('json', 'md', 'pdf', 'png')])
                visual = json.loads(z.read('fbclid-redacted.json'))[0]
                self.assertEqual(visual['format'], 'modern')
                self.assertNotIn('field_count', visual)
                self.assertNotIn('token', visual)

    def test_full_selected_and_overrides(self):
        for lang in ('en', 'ru'):
            url = EXAMPLE + '&note=private-marker'
            run = self.cli(url, '--lang', lang, '--format', 'json', '--save-profile', self.profile)
            self.assertEqual(json.loads(run.stdout)[0]['url'], url)
            self.assertNotIn('private-marker', self.profile.read_text())
            self.assertFalse(self.web()['redacted'])
            args = ['--load-profile', self.profile, '--lang', lang, url]
            self.assertIn('private-marker', self.cli(*args).stdout)
            self.assertNotIn('private-marker', self.cli(*args, '--redacted').stdout)
            self.cli('--save-profile', self.profile, '--fields', 'platform,token',
                     '--result', 'error', '--token-format', 'partial')
            self.assertEqual(self.web()['filters']['filterFormat'], 'unknown/partial')
            self.assertEqual(json.loads(self.cli(*args).stdout), [])
            row = json.loads(self.cli(*args, '--reset-filters').stdout)[0]
            self.assertIn('token', row)
            self.assertNotIn('url', row)
            row = json.loads(self.cli(*args, '--reset-filters', '--redacted').stdout)[0]
            self.assertTrue(row['redacted'])
            self.assertNotIn('token', row)
            self.assertIn('platform', row)
            self.assertEqual(self.cli(*args, '--reset-filters', '--format', 'csv',
                                      '--fields', 'token').stdout.splitlines()[0].split(',')[-1], 'token')

    def test_legacy_and_disabled_outputs(self):
        self.cli('--save-profile', self.profile, '--fields', 'platform,token')
        data = json.loads(self.profile.read_bytes())
        del data['redacted']
        data.update(schema='fbclid-export/v1', zipFormats=[], reportFields=[])
        self.profile.write_text(json.dumps(data))
        args = ['--profile', self.profile, '--example']
        self.assertNotIn('token', json.loads(self.cli(*args).stdout)[0])
        self.assertIn('token', json.loads(self.cli(*args, '--full').stdout)[0])
        for fmt in ('zip', 'pdf'):
            self.cli(*args, '--format', fmt, '-o', self.root/'out', code=2)
            self.assertFalse((self.root/'out').exists())
        self.cli(*args, '--redacted', '--full', code=2)

    def test_invalid_profiles_are_private_and_non_destructive(self):
        self.cli('--save-profile', self.profile)
        data = json.loads(self.profile.read_bytes())
        target = self.root/'existing.json'
        target.write_text('original')
        for lang in ('ru', 'en'):
            bad = ['{', ' '*16385, '[]', 'null']
            for changes in ({'schema': 'unknown'}, {'redacted': 1}, {'format': 'markdown'},
                            {'fields': ['url', 'url']}, {'zipFormats': ['zip']}, {'reportFields': ['token']},
                            {'input': 'private-marker'}, {'filters': {'filterResult': 'error'}},
                            {'filters': {**data['filters'], 'filterPlatform': 'private-marker'}}):
                bad.append(json.dumps({**data, **changes}))
            for text in bad:
                self.profile.write_text(text)
                run = self.cli('--lang', lang, '--profile', self.profile, '--example', '-o', target, code=2)
                self.assertEqual(run.stdout, '')
                self.assertIn('профиль' if lang == 'ru' else 'profile', run.stderr)
                self.assertNotIn('private-marker', run.stderr)
                self.assertEqual(target.read_text(), 'original')

    def test_save_path_protection_and_staging(self):
        self.profile.write_text('original')
        for options in (['--input', self.profile], ['--example', '-o', self.profile],
                        ['--example', '--format', 'json,csv', '-o', self.root/'profile'],
                        ['--example', '--format', 'pdf', '-o', self.root/'out', '--page', '99']):
            self.cli('--save-profile', self.profile, *options, code=2)
            self.assertEqual(self.profile.read_text(), 'original')
        self.cli('--save-profile', self.profile, '--redacted')
        self.cli('--profile', self.profile, '--example', '-o', self.profile, code=2)
        self.assertTrue(self.web()['redacted'])
