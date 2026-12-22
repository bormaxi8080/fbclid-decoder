"""Cross-check the standalone CLI and the actual web profile reader/writer."""
import json
import os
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
        self.store = self.root / 'fbclid-decoder' / 'profiles.json'

    def cli(self, *options, code=0):
        run = subprocess.run([sys.executable, '-IS', 'fbclid_decoder_en.py', *options],
                             text=True, input='', capture_output=True, timeout=20,
                             env=dict(os.environ, XDG_CONFIG_HOME=str(self.root)))
        self.assertEqual(run.returncode, code, run.stderr)
        self.assertNotIn('Traceback', run.stderr)
        return run

    def web(self):
        data = subprocess.check_output(['node', 'tests/ui.cjs', 'fbclid_decoder_en.html', '--profile-roundtrip'],
                                       input=self.profile.read_bytes(), timeout=15)
        self.profile.write_bytes(data)
        return json.loads(data)

    def test_collection_web_round_trip(self):
        backup = self.root/'backup.json'
        self.cli('--export-profiles', backup)
        self.assertEqual(json.loads(backup.read_bytes())['profiles'], [])
        self.cli('--save-named-profile', 'Сводка', '--redacted', '--format', 'csv', '--fields', 'platform',
                 '--report-fields', 'format', '--result', 'recognized', '--zip-formats', 'json,markdown,pdf')
        self.cli(EXAMPLE+'&note=private-marker', '--save-named-profile', 'Full', '--format', 'json')
        self.cli('--save-named-profile', 'Selected', '--fields', 'token,app_ids')
        self.cli('--lang', 'ru', '--export-profiles', backup)
        data = json.loads(backup.read_bytes())
        self.assertEqual(data['schema'], 'fbclid-profiles/v1')
        self.assertEqual(data['profiles'], json.loads(self.store.read_bytes()))
        self.assertNotIn('private-marker', backup.read_text())
        self.assertNotIn(EXAMPLE.split('=')[1], backup.read_text())
        web = subprocess.check_output(['node', 'tests/ui.cjs', 'fbclid_decoder_en.html', '--collection-roundtrip'],
                                      input=backup.read_bytes(), timeout=15)
        self.assertEqual(json.loads(web), data)
        backup.write_bytes(web)
        self.cli('--rename-profile', 'Сводка', 'Original')
        self.cli('--delete-profile', 'Selected', '--yes')
        self.cli('--save-named-profile', 'full', '--redacted', '--yes')
        old = self.store.read_bytes()
        self.assertIn('--yes', self.cli('--import-profiles', backup, code=2).stderr)
        self.assertEqual(self.store.read_bytes(), old)
        self.cli('--lang', 'ru', '--import-profiles', backup, '--yes')
        self.assertEqual(json.loads(self.cli('--list-profiles', '--json').stdout),
                         ['Full', 'Original', 'Selected', 'Сводка'])
        self.assertEqual(json.loads(self.cli('--use-profile', 'full', '--example').stdout)[0]['url'], EXAMPLE)
        self.assertTrue(self.cli('--use-profile', 'Сводка', '--example').stdout.splitlines()[0].endswith('platform'))
        self.assertNotIn('url', json.loads(self.cli('--use-profile', 'Selected', '--example').stdout)[0])

    def test_select_profiles_and_conflicts(self):
        for name in ('Обзор', 'Обзор (2)', 'Test, 1', 'Other'):
            self.cli('--save-named-profile', name, '--redacted')
        pick = ['--select-profile', 'ОБЗОР', '--select-profile', 'Test, 1', '--select-profile', 'обзор (2)']
        self.cli('--export-profiles', self.profile, *pick)
        data = json.loads(self.profile.read_bytes())
        self.assertEqual([e['name'] for e in data['profiles']], ['Обзор', 'Обзор (2)', 'Test, 1'])
        self.cli('--delete-profile', 'Test, 1', '--yes')
        self.cli('--delete-profile', 'Обзор (2)', '--yes')
        self.cli('--save-named-profile', 'Обзор', '--yes')
        original = self.store.read_bytes()
        cmd = ['--import-profiles', self.profile]
        for lang in ('ru', 'en'):
            for options in (['--on-conflict', 'error'], ['--on-conflict', 'replace'],
                            ['--select-profile', 'missing'], ['--on-conflict', 'unknown']):
                self.cli('--lang', lang, *cmd, *options, code=2)
                self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, '--on-conflict', 'skip', '--select-profile', 'обзор', '--select-profile', 'Test, 1')
        entries = json.loads(self.store.read_bytes())
        self.assertEqual([e['name'] for e in entries], ['Обзор', 'Other', 'Test, 1'])
        self.assertFalse(entries[0]['profile']['redacted'])
        self.cli(*cmd, '--on-conflict', 'rename', '--select-profile', 'Обзор', '--select-profile', 'Обзор (2)')
        named = {e['name']: e['profile'] for e in json.loads(self.store.read_bytes())}
        self.assertEqual(set(named), {'Обзор', 'Other', 'Test, 1', 'Обзор (2)', 'Обзор (3)'})
        self.assertTrue(named['Обзор (3)']['redacted'])
        self.assertFalse(named['Обзор']['redacted'])
        self.cli(*cmd, '--on-conflict', 'replace', '--yes', '--select-profile', 'обзор')
        self.assertTrue(json.loads(self.store.read_bytes())[0]['profile']['redacted'])

    def test_compare_and_override_conflicts(self):
        for name in ('Сводка', 'B', 'C'):
            self.cli('--save-named-profile', name, '--format', 'csv')
        self.cli('--export-profiles', self.profile)
        original = self.store.read_bytes()
        data = json.loads(self.profile.read_bytes())
        a, b, c = data['profiles']
        a['profile'].update(format='md', redacted=True)
        a['profile']['filters']['filterResult'] = 'clean'
        b['profile']['fields'] = []
        data['profiles'].append(dict(c, name='B (2)'))
        self.profile.write_text(json.dumps(data))
        cmd = ['--import-profiles', self.profile, '--on-conflict', 'skip']
        actions = ['--conflict', 'сводка', 'replace', '--conflict', 'b', 'rename']
        for lang in ('ru', 'en'):
            out = self.cli('--lang', lang, *cmd, *actions, '--compare').stdout
            for expected in ('csv → md', 'B (3)', 'Без предупреждений' if lang == 'ru' else 'Clean',
                             'Настройки совпадают' if lang == 'ru' else 'Identical settings'):
                self.assertIn(expected, out)
            self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, *actions, code=2)
        for extra in (['--conflict', 'C', 'error'], ['--conflict', 'B', 'skip'],
                      ['--conflict', 'B (2)', 'rename'], ['--conflict', 'C', 'invalid'],
                      ['--select-profile', 'B']):
            self.cli(*cmd, *actions, '--yes', *extra, code=2)
            self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, *actions, '--yes')
        result = {e['name']: e['profile'] for e in json.loads(self.store.read_bytes())}
        self.assertEqual(result['Сводка'], a['profile'])
        self.assertTrue(result['B']['fields'])
        self.assertEqual(result['B (3)'], b['profile'])
        self.assertEqual(len(result), 5)
        self.cli('--compare', code=2)
        self.cli('--conflict', 'B', 'replace', '--export-profiles', self.profile, code=2)

    def test_reset_export_order(self):
        self.cli('--save-named-profile', 'Example', '--redacted', '--fields', 'warning_count,platform',
                 '--report-fields', 'field_count,format', '--zip-formats', 'png,markdown,json')
        original = self.store.read_bytes()
        saved = json.loads(original)[0]['profile']
        args = ['--use-profile', 'Example']
        for lang in ('ru', 'en'):
            self.cli('--lang', lang, *args, '--reset-order', 'fields', '--save-profile', self.profile)
            self.assertEqual(json.loads(self.profile.read_bytes()), dict(saved, fields=['platform', 'warning_count']))
            prefix = self.root / lang
            self.cli('--lang', lang, *args, '--reset-order', 'all', '--format', 'csv,zip', '--example',
                     '-o', prefix, '--save-profile', self.profile)
            self.assertTrue(prefix.with_suffix('.csv').read_text().splitlines()[0].endswith('platform,warning_count'))
            expected = dict(saved, fields=['platform', 'warning_count'], reportFields=['format', 'field_count'],
                            zipFormats=['json', 'md', 'png'], format='csv')
            self.assertEqual(json.loads(self.profile.read_bytes()), expected)
            self.assertEqual(self.web(), expected)
            with zipfile.ZipFile(prefix.with_suffix('.zip')) as z:
                self.assertEqual(z.namelist(), ['fbclid-redacted.'+ext for ext in ('json', 'md', 'png')])
                self.assertEqual(list(json.loads(z.read(z.namelist()[0]))[0])[-2:], expected['reportFields'])
            for flags in (['--reset-order', 'fields', '--order', 'fields', 'platform,warning_count'],
                          ['--reset-order', 'all', '--reset-order', 'zipFormats'],
                          ['--reset-order', 'invalid']):
                run = self.cli('--lang', lang, *args, *flags, '--save-profile', self.profile, code=2)
                self.assertIn('ошибка' if lang == 'ru' else 'error', run.stderr)
                self.assertEqual(json.loads(self.profile.read_bytes()), expected)
        self.assertEqual(original, self.store.read_bytes())
        self.cli('--fields', 'format,token,platform', '--save-named-profile', 'Private')
        run = self.cli('--use-profile', 'Private', '--redacted', '--reset-order', 'fields',
                       '--reset-order', 'reportFields', '--example', '--save-profile', self.profile)
        self.assertEqual(list(json.loads(run.stdout)[0])[-2:], ['platform', 'format'])
        self.assertNotIn('token', json.loads(run.stdout)[0])
        self.assertEqual(json.loads(self.profile.read_bytes())['fields'], ['platform', 'token', 'format'])

    def test_reset_merge_order(self):
        self.cli('--save-named-profile', 'A', '--fields', 'token,platform', '--zip-formats', 'png,csv')
        self.cli('--export-profiles', self.profile)
        original = self.store.read_bytes()
        args = ['--import-profiles', self.profile, '--on-conflict', 'merge',
                '--merge-order', 'A', 'fields', 'default', '--merge-order', 'A', 'zipFormats', 'default']
        self.assertIn('platform, token', self.cli(*args, '--compare').stdout)
        self.assertEqual(original, self.store.read_bytes())
        self.cli(*args, '--yes')
        self.assertEqual(json.loads(self.store.read_bytes())[0]['profile'],
                         dict(json.loads(original)[0]['profile'], fields=['platform', 'token'], zipFormats=['csv', 'png']))

    def test_export_order_from_profile(self):
        self.cli('--save-named-profile', 'Review', '--redacted', '--fields', 'platform,format',
                 '--report-fields', 'format,warning_count', '--zip-formats', 'json,csv,markdown')
        original = self.store.read_bytes()
        order = ['--order', 'fields', 'format,platform', '--order', 'reportFields', 'warning_count,format',
                 '--order', 'zipFormats', 'markdown, csv, JSON']
        for lang in ('en', 'ru'):
            args = ['--lang', lang, '--use-profile', 'Review']
            prefix = self.root / lang
            run = self.cli(*args, '--example', *order, '--format', 'csv,zip', '-o', prefix,
                           '--save-profile', self.profile)
            self.assertEqual(run.stdout + run.stderr, '')
            self.assertTrue(prefix.with_suffix('.csv').read_text().splitlines()[0].endswith('format,platform'))
            profile = json.loads(self.profile.read_bytes())
            self.assertEqual(profile['fields'], ['format', 'platform'])
            self.assertEqual(profile['reportFields'], ['warning_count', 'format'])
            self.assertEqual(profile['zipFormats'], ['md', 'csv', 'json'])
            self.assertEqual(self.web(), profile)
            with zipfile.ZipFile(prefix.with_suffix('.zip')) as z:
                self.assertEqual(z.namelist(), ['fbclid-redacted.' + ext for ext in ('md', 'csv', 'json')])
                row = json.loads(z.read('fbclid-redacted.json'))[0]
                self.assertEqual(list(row)[-2:], ['warning_count', 'format'])
                self.assertNotIn('token', row)
        self.assertEqual(original, self.store.read_bytes())
        archive = self.root/'report.zip'
        self.cli('--example', '--profile', self.profile, '--order', 'zipFormats', 'json,md,csv', '-o', archive)
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(z.namelist(), ['fbclid-redacted.' + ext for ext in ('json', 'md', 'csv')])

    def test_export_order_overrides_and_redaction(self):
        args = ['--example', '--fields', 'platform,token,format']
        old = json.loads(self.cli(*args).stdout)[0]
        new = json.loads(self.cli('--order', 'fields', 'format,token,platform', *args).stdout)[0]
        self.assertEqual(list(old)[-3:], ['platform', 'token', 'format'])
        self.assertEqual(list(new)[-3:], ['format', 'token', 'platform'])
        self.assertEqual(list(old)[:-3], list(new)[:-3])
        self.assertEqual({k: old[k] for k in new if k != 'utc'}, {k: v for k, v in new.items() if k != 'utc'})
        self.cli('--fields', 'platform,token,format', '--save-named-profile', 'Full')
        safe = self.cli('--use-profile', 'Full', '--redacted', '--order', 'fields', 'format,platform',
                        '--example', '--save-profile', self.profile)
        self.assertNotIn('token', json.loads(safe.stdout)[0])
        self.assertEqual(json.loads(self.profile.read_bytes())['fields'], ['format', 'token', 'platform'])
        summary = 'warning_count,platform,format,structure_valid,field_count'
        result = self.cli('--redacted', '--example', '--order', 'fields', summary)
        self.assertEqual(list(json.loads(result.stdout)[0])[-5:], summary.split(','))

    def test_export_order_validation(self):
        target = self.root/'report.csv'
        target.write_text('original')
        for lang in ('ru', 'en'):
            help_text = self.cli('--lang', lang, '--help').stdout
            self.assertIn('--order ' + ('СПИСОК' if lang == 'ru' else 'LIST'), help_text)
            for extra in (['--order', 'fields', 'format'], ['--order', 'fields', 'format,format'],
                          ['--order', 'fields', 'platform,token'], ['--order', 'fields', 'platform,private-marker'],
                          ['--order', 'fields', 'format,platform']*2, ['--order', 'bad', 'private-marker'],
                          ['--order', 'zipFormats', 'png'], ['--order', 'reportFields', 'token,platform']):
                result = self.cli('--lang', lang, '--example', '--redacted', '--fields', 'platform,format',
                                  '--format', 'csv', '-o', target, '--save-profile', self.profile, *extra, code=2)
                self.assertIn('ошибка' if lang == 'ru' else 'error', result.stderr)
                self.assertNotIn('private-marker', result.stderr)
                self.assertEqual(result.stdout, '')
        self.cli('--example', '--zip-formats', 'csv,markdown', '--order', 'zipFormats', 'markdown,md',
                 '-o', target, code=2)
        self.cli('--example', '--order', 'reportFields', 'platform', code=2)
        self.cli('--order', 'fields', 'format', '--list-profiles', code=2)
        self.assertEqual(target.read_text(), 'original')
        self.assertFalse(self.profile.exists())

    def test_merge_order_and_actual_exports(self):
        self.cli('--save-named-profile', 'A', '--fields', 'platform,format', '--redacted',
                 '--report-fields', 'platform,format', '--zip-formats', 'json,csv')
        original = self.store.read_bytes()
        other = json.loads(original)[0]
        other['profile']['zipFormats'] = ['csv', 'md']
        self.profile.write_text(json.dumps(dict(schema='fbclid-profiles/v1', profiles=[other])))
        cmd = ['--import-profiles', self.profile, '--on-conflict', 'merge']
        order = ['--merge-order', 'a', 'fields', 'format,platform',
                 '--merge-order', 'A', 'reportFields', 'format,platform',
                 '--merge-order', 'A', 'zipFormats', 'md,json,csv',
                 '--merge-setting', 'A', 'zipFormats', 'csv,md,json']
        for lang in ('ru', 'en'):
            preview = self.cli('--lang', lang, *cmd, *order, '--compare')
            self.assertIn('md, json, csv', preview.stdout)
            self.assertIn('format, platform', preview.stdout)
        for key, value in [('fields', 'platform'), ('fields', 'platform,platform'),
                           ('reportFields', 'token,format'), ('zipFormats', 'csv,json,pdf'),
                           ('format', 'json')]:
            self.cli(*cmd, '--merge-order', 'A', key, value, '--yes', code=2)
        self.cli(*cmd, *order, '--merge-order', 'A', 'fields', 'platform,format', '--yes', code=2)
        self.cli(*cmd, '--conflict', 'A', 'skip', *order[:4], code=2)
        self.cli(*order[:4], code=2)
        self.cli(*cmd, *order, code=2)
        self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, *order, '--yes')
        self.cli('--use-profile', 'A', '--save-profile', self.profile)
        self.assertEqual(self.web(), json.loads(self.profile.read_bytes()))
        output = self.root / 'ordered'
        self.cli('--use-profile', 'A', '--example', '--format', 'csv,zip', '-o', output)
        self.assertTrue(output.with_suffix('.csv').read_text().splitlines()[0].endswith('format,platform'))
        with zipfile.ZipFile(output.with_suffix('.zip')) as z:
            self.assertEqual(z.namelist(), ['fbclid-redacted.' + ext for ext in ('md', 'json', 'csv')])
            self.assertEqual(list(json.loads(z.read('fbclid-redacted.json'))[0])[-2:], ['format', 'platform'])

    def test_merge_list_items(self):
        self.cli('--save-named-profile', 'A', '--fields', 'platform,token', '--zip-formats', 'png,csv')
        saved = json.loads(self.store.read_bytes())
        saved[0]['profile'].update(fields=['platform', 'token'], reportFields=['format', 'platform'],
                                   zipFormats=['png', 'csv'])
        self.store.write_text(json.dumps(saved))
        original = self.store.read_bytes()
        other = dict(saved[0]['profile'], fields=['url', 'platform'], reportFields=['field_count', 'format'],
                     zipFormats=['pdf', 'csv'])
        self.profile.write_text(json.dumps(dict(schema='fbclid-profiles/v1', profiles=[dict(name='a', profile=other)])))
        cmd = ['--import-profiles', self.profile, '--conflict', 'A', 'merge']
        items = ['--merge-setting', 'a', 'fields', 'url,token',
                 '--merge-setting', 'A', 'reportFields', 'none',
                 '--merge-setting', 'A', 'zipFormats', 'pdf,csv,png']
        for lang in ('en', 'ru'):
            out = self.cli('--lang', lang, *cmd, *items, '--compare').stdout
            self.assertIn('token, url', out)
            self.assertIn('png, csv, pdf', out)
            self.assertIn('Итог' if lang == 'ru' else 'Final', out)
            for key, value in [('fields', 'url,url'), ('reportFields', 'token'), ('zipFormats', 'json'),
                               ('fields', 'token,'), ('format', 'none')]:
                self.cli('--lang', lang, *cmd, '--merge-setting', 'A', key, value, '--yes', code=2)
        self.cli(*cmd, *items, code=2)
        self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, *items, '--yes')
        result = json.loads(self.store.read_bytes())[0]['profile']
        self.assertEqual(result, dict(saved[0]['profile'], fields=['token', 'url'], reportFields=[],
                                      zipFormats=['png', 'csv', 'pdf']))

    def test_merge_settings_by_name(self):
        for name in ('Сводка', 'B'):
            self.cli('--save-named-profile', name, '--redacted', '--format', 'csv')
        original = self.store.read_bytes()
        saved = json.loads(original)[0]['profile']
        other = dict(saved, redacted=False, format='md', fields=['token'], layout='custom',
                     reportFields=[], zipFormats=['pdf'], filters=dict(filterResult='warning',
                     filterFormat='modern', filterPlatform='Facebook'))
        self.profile.write_text(json.dumps(dict(schema='fbclid-profiles/v1', profiles=[
            dict(name='сводка', profile=other), dict(name='B', profile=other)])))
        cmd = ['--import-profiles', self.profile, '--on-conflict', 'merge']
        self.cli(*cmd)
        self.assertEqual(self.store.read_bytes(), original)
        settings = ['--merge-setting', 'СВОДКА', 'redacted', 'saved',
                    '--merge-setting', 'сводка', 'filterResult', 'incoming',
                    '--merge-setting', 'Сводка', 'format', 'incoming']
        for key in ('redacted', 'layout', 'fields', 'reportFields', 'zipFormats', 'filterPlatform', 'filterFormat'):
            settings.extend(['--merge-setting', 'B', key, 'incoming'])
        for lang in ('ru', 'en'):
            preview = self.cli('--lang', lang, *cmd, *settings, '--compare')
            self.assertIn('format = ' + ('из файла' if lang == 'ru' else 'incoming'), preview.stdout)
            self.assertIn('redacted = ' + ('сохранено' if lang == 'ru' else 'saved'), preview.stdout)
        self.cli(*cmd, *settings, code=2)
        for args in (['--conflict', 'B', 'skip'], ['--select-profile', 'B'],
                     ['--merge-setting', 'B', 'redacted', 'saved'],
                     ['--merge-setting', 'B', 'format', 'wrong'],
                     ['--merge-setting', 'B', 'schema', 'incoming']):
            self.cli(*cmd, *settings, *args, '--yes', code=2)
        self.assertEqual(self.store.read_bytes(), original)
        self.cli(*cmd, *settings, '--yes')
        a, b = json.loads(self.store.read_bytes())
        self.assertEqual(a, dict(name='Сводка', profile=dict(saved, format='md',
                         filters=dict(saved['filters'], filterResult='warning'))))
        self.assertEqual(b['profile'], dict(other, format='csv', filters=dict(other['filters'], filterResult='')))
        self.cli('--merge-setting', 'B', 'format', 'incoming', code=2)

    def test_transfer_options_and_long_names(self):
        name = 'x'*75 + '😀abc'
        self.cli('--save-named-profile', name)
        self.cli('--export-profiles', self.profile)
        backup = self.profile.read_bytes()
        for options in (['--export-profiles', self.profile, '--select-profile', 'not found'],
                        ['--select-profile', name], ['--on-conflict', 'skip', '--export-profiles', self.profile]):
            self.cli(*options, code=2)
            self.assertEqual(self.profile.read_bytes(), backup)
        self.cli('--import-profiles', self.profile, '--on-conflict', 'rename')
        self.assertEqual(json.loads(self.store.read_bytes())[1]['name'], 'x'*75+' (2)')

    def test_collection_validation_and_storage_protection(self):
        self.cli('--save-named-profile', 'Original')
        old = self.store.read_bytes()
        entry = json.loads(old)[0]
        other = dict(entry, name='Other')
        base = dict(schema='fbclid-profiles/v1', profiles=[other])
        for lang in ('en', 'ru'):
            for obj in [None, entry, dict(base, schema='bad'), dict(base, extra='private-marker'),
                        dict(base, profiles=[other, dict(other, name=' other ')]),
                        dict(base, profiles=[other, dict(entry, name=' ')]),
                        dict(base, profiles=[other, dict(entry, profile=dict(entry['profile'], url='private-marker'))])]:
                self.profile.write_text(json.dumps(obj))
                err = self.cli('--lang', lang, '--import-profiles', self.profile, '--yes', code=2).stderr
                self.assertIn('набор профилей' if lang == 'ru' else 'profile collection', err)
                self.assertNotIn('private-marker', err)
                self.assertEqual(self.store.read_bytes(), old)
        self.cli('--export-profiles', self.store, code=2)
        self.cli('--export-profiles', self.profile, '--list-profiles', code=2)
        self.cli('--import-profiles', self.profile, '--example', code=2)
        self.assertEqual(self.store.read_bytes(), old)

    def test_named_lifecycle(self):
        for lang in ('en', 'ru'):
            flags = ['--lang', lang]
            self.assertEqual(json.loads(self.cli(*flags, '--list-profiles', '--json').stdout), [])
            self.assertIn('--rename-profile', self.cli(*flags, '--help').stdout)
            self.cli(*flags, '--save-named-profile', '  Сводка  ', '--redacted', '--fields', 'platform',
                     '--report-fields', 'format', '--format', 'csv', '--zip-formats', 'json,markdown',
                     '--result', 'recognized')
            self.assertEqual(self.cli(*flags, '--list-profiles').stdout.strip(), 'Сводка')
            if os.name == 'posix':
                self.assertEqual(self.store.stat().st_mode & 0o777, 0o600)
            args = [*flags, '--use-profile', 'сводка', '--example']
            self.assertTrue(self.cli(*args).stdout.splitlines()[0].endswith(',platform'))
            original = self.store.read_bytes()
            row = json.loads(self.cli(*args, '--format', 'json', '--full', '--fields', 'token').stdout)[0]
            self.assertEqual(row['token'], EXAMPLE.split('=')[1])
            self.assertEqual(self.store.read_bytes(), original)
            out = self.root / 'report.zip'
            self.cli(*args, '--format', 'zip', '-o', out)
            with zipfile.ZipFile(out) as z:
                self.assertEqual(z.namelist(), ['fbclid-redacted.json', 'fbclid-redacted.md'])
                item = json.loads(z.read('fbclid-redacted.json'))[0]
                self.assertIn('format', item)
                self.assertNotIn('platform', item)
            self.cli(*flags, '--rename-profile', 'СВОДКА', 'Daily review')
            self.assertEqual(json.loads(self.cli(*flags, '--list-profiles', '--json').stdout), ['Daily review'])
            for action in ('--delete-profile', '--save-named-profile'):
                error = self.cli(*flags, action, 'daily review', code=2)
                self.assertIn('--yes', error.stderr)
            self.cli(*flags, '--save-named-profile', 'daily review', '--yes', '--fields', 'token')
            self.assertIn('token', json.loads(self.cli('--use-profile', 'Daily Review', '--example').stdout)[0])
            self.cli(*flags, '--delete-profile', 'daily review', '--yes')
            self.assertEqual(json.loads(self.cli(*flags, '--list-profiles', '--json').stdout), [])
            self.assertIn('Профиль' if lang == 'ru' else 'Profile',
                          self.cli(*flags, '--use-profile', 'Daily review', '--example', code=2).stderr)

    def test_named_web_transfer_and_private_input(self):
        self.cli(EXAMPLE+'&note=private-marker', '--format', 'json', '--save-named-profile', 'Original')
        self.assertNotIn('private-marker', self.store.read_text())
        self.assertNotIn(EXAMPLE.split('=')[1], self.store.read_text())
        self.cli('--use-profile', 'Original', '--save-profile', self.profile)
        self.assertFalse(self.web()['redacted'])
        self.cli('--profile', self.profile, '--save-named-profile', 'Copy', '--redacted')
        row = json.loads(self.cli('--use-profile', 'Copy', '--example').stdout)[0]
        self.assertTrue(row['redacted'])
        self.assertNotIn('token', row)
        self.assertEqual(json.loads(self.cli('--list-profiles', '--json').stdout), ['Copy', 'Original'])

    def test_named_failures_preserve_store(self):
        for name in ('Alpha', 'Beta'):
            self.cli('--save-named-profile', name)
        original = self.store.read_bytes()
        for options in (['--rename-profile', 'Alpha', 'BETA'], ['--delete-profile', 'Beta', '--yes', '--example'],
                        ['--list-profiles', '--delete-profile', 'Alpha', '--yes'],
                        ['--use-profile', 'Alpha', '--profile', self.profile],
                        ['--save-named-profile', ' '], ['--save-named-profile', 'X'*81],
                        ['--rename-profile', 'Alpha', 'bad\nname'],
                        ['--example', '--format', 'csv', '-o', self.store],
                        ['--save-profile', self.store],
                        ['--example', '--save-named-profile', 'Alpha', '--yes', '--format', 'pdf',
                         '--pages', '99', '-o', self.root/'bad.pdf']):
            self.cli(*options, code=2)
            self.assertEqual(self.store.read_bytes(), original)
        self.store.write_text('[{"name":"private-marker","profile":{}}]')
        bad = self.store.read_bytes()
        for options in (['--list-profiles'], ['--save-named-profile', 'New'], ['--delete-profile', 'Alpha', '--yes']):
            self.assertNotIn('private-marker', self.cli(*options, code=2).stderr)
            self.assertEqual(self.store.read_bytes(), bad)
        self.assertIn('Facebook', self.cli('--example', '--redacted').stdout)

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
