"""CLI contracts: stdin, output channels, partial reports and filesystem errors."""
import base64
import csv
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fbclid_decoder_en import EXAMPLE, decode_url


class CliTests(unittest.TestCase):
    def test_diagnostic_output(self):
        url = 'https://example.org/?fbclid=IwAQI'
        for lang, phrase in [('ru', 'Неизвестная версия'), ('en', 'Unrecognized trailer version')]:
            args = ['--lang', lang, url]
            self.assertIn(phrase, self.run_cli(*args, '--diagnostics').stdout)
            for mode in [[], ['--redacted']]:
                baseline = self.run_cli(*args, '--json', *mode)
                extra = self.run_cli(*args, '--json', '--diagnostics', *mode)
                self.assertEqual(baseline.returncode, extra.returncode)
                report = json.loads(extra.stdout)
                self.assertEqual(report['results'][0].pop('diagnostic_codes'), ['unknown_version'])
                self.assertEqual(report, json.loads(baseline.stdout))
                if mode:
                    self.assertNotIn('IwAQI', extra.stdout + extra.stderr)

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
        self.assertIn('Warning:', result.stderr)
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


    def test_localized_help_and_plain_output(self):
        for args in [('--lang', 'ru', '--help'), ('-h', '--lang=ru')]:
            help_text = self.run_cli(*args)
            self.assertEqual(help_text.returncode, 0)
            self.assertIn('Использование:', help_text.stdout)
            self.assertIn('Параметры:', help_text.stdout)
            self.assertIn('обезличенную', help_text.stdout)
            self.assertNotIn('usage:', help_text.stdout)
            self.assertEqual(help_text.stderr, '')
        self.assertIn('Interface language', self.run_cli('--lang=en', '-h').stdout)
        english = self.run_cli('--example')
        self.assertEqual(english.stdout, self.run_cli('--lang', 'en', '--example').stdout)
        ru = self.run_cli('--lang', 'ru', stdin=EXAMPLE + '\n')
        self.assertEqual(ru.returncode, 0)
        self.assertTrue(ru.stdout.startswith('Полная ссылка: '))
        self.assertIn('Платформа: "Facebook"', ru.stdout)
        self.assertIn('предполагаемое время перехода', ru.stdout)
        self.assertIn('Подлинность подтверждена: нет', ru.stdout)
        self.assertEqual(self.run_cli('--lang=ru', '--license').stdout,
                         self.run_cli('--license').stdout)

    def test_localized_diagnostics(self):
        for args, expected in [
                (['--example', EXAMPLE], 'источник данных'),
                (['--format', 'xml'], 'выберите json'),
                (['--json', '--format', 'csv'], 'Несовместимые'),
                (['--redacted', '--fields', 'token'], 'Недопустимое поле'),
                (['--missing'], 'аргумент'),
                (['--input'], 'Укажите значение'),
                (['invalid'], 'полную ссылку'),
                (['https://example.com/'], 'нет параметра fbclid'),
                ([], 'Ввод завершён')]:
            with self.subTest(args=args):
                result = self.run_cli('--lang', 'ru', *args)
                self.assertEqual(result.returncode, 2)
                self.assertIn(expected, result.stderr)
                self.assertNotIn('Traceback', result.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'records.csv'
            path.write_text('name\ninvalid\n', encoding='utf-8')
            self.assertIn('столбец url', self.run_cli('--lang=ru', '--input', str(path)).stderr)
            failure = self.run_cli('--lang=ru', '--example', '-o', tmp)
            self.assertEqual(failure.returncode, 2)
            self.assertIn('Предупреждение:', failure.stderr)
            self.assertNotIn('Traceback', failure.stderr)
            hidden = self.run_cli('--lang=ru', '--redacted', '--input', str(path))
            self.assertEqual(hidden.stderr.strip(), 'Ошибка ввода или вывода')
            self.assertNotIn(tmp, hidden.stderr)

    def test_decoder_diagnostics_and_json(self):
        url = EXAMPLE + '!&fbclid=invalid'
        human = self.run_cli('--lang=ru', url)
        self.assertEqual(human.returncode, 2)
        self.assertIn('Предупреждения: AEM: Некорректная', human.stdout)
        self.assertIn('Ошибка: Неизвестный заголовок', human.stdout)
        for mode in ('--json', '--redacted'):
            expected = self.run_cli(mode, url)
            for lang in ('ru', 'en'):
                run = self.run_cli('--lang', lang, mode, stdin=url + '\n')
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, expected.stdout)
                if mode == '--json':
                    self.assertIn('Warning:' if lang == 'en' else 'Предупреждение:', run.stderr)
                else:
                    self.assertEqual(run.stderr, '')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'data.json'
            run = self.run_cli('--lang=ru', url, '--json', '-o', str(path))
            self.assertEqual(run.stdout, '')
            self.assertIn('Предупреждение:', run.stderr)
            self.assertEqual(json.loads(path.read_text(encoding='utf-8')), decode_url(url))

    def test_filters_match_web_results_and_keep_positions(self):
        legacy = 'PA' + base64.urlsafe_b64encode(bytes([1, 166]) + bytes(42)).decode().rstrip('=')
        inputs = ['invalid', EXAMPLE + '!', EXAMPLE + '&fbclid=bad',
                  'https://example.com/?fbclid=' + legacy, 'https://example.com/?fbclid=PAAQ']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'urls.txt'
            path.write_text('\n'.join(inputs), encoding='utf-8')
            for options, positions in [
                    ('--result error', [(1, 1), (3, 2)]),
                    ('--result warning', [(2, 1), (5, 1)]),
                    ('--result recognized', [(2, 1), (3, 1), (4, 1)]),
                    ('--result clean', [(3, 1), (4, 1)]),
                    ('--platform Instagram', [(4, 1), (5, 1)]),
                    ('--result warning --platform instagram --token-format partial', [(5, 1)]),
                    ('--token-format unknown/partial', [(5, 1)]),
                    ('--result recognized --platform instagram --token-format legacy', [(4, 1)]),
                    ('--result clean --platform facebook --token-format modern', [(3, 1)]),
                    ('--result error --platform facebook', [])]:
                with self.subTest(options=options):
                    run = self.run_cli('--input', str(path), '--redacted', '--fields', 'field_count',
                                       *options.split())
                    self.assertEqual(run.returncode, 2)
                    self.assertEqual(run.stderr, '')
                    rows = json.loads(run.stdout)
                    self.assertEqual([(r['row'], r['token_index']) for r in rows], positions)
                    self.assertTrue(all(r['redacted'] and 'platform' not in r for r in rows))
                    self.assertNotRegex(run.stdout, 'https:|IwY2|PAAQ|payload_hex')

    def test_filters_preserve_single_schema_and_hide_excluded_tokens(self):
        mixed = EXAMPLE + '&fbclid=bad'
        for lang in ('ru', 'en'):
            run = self.run_cli('--lang', lang, '--json', '--result', 'clean', mixed)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(run.stdout), {**decode_url(EXAMPLE), 'url': ''})
            self.assertIn('Warning:' if lang == 'en' else 'Предупреждение:', run.stderr)
            safe = self.run_cli('--lang', lang, '--result', 'error', '--redacted', mixed)
            self.assertEqual(json.loads(safe.stdout),
                             {'redacted': True, 'results': [{'error': 'Invalid input'}]})
            self.assertEqual(safe.stderr, '')
        run = self.run_cli('--json', '--platform', 'facebook', stdin=EXAMPLE+'\n')
        self.assertEqual(json.loads(run.stdout), decode_url(EXAMPLE))
        full = self.run_cli(mixed, '--result', 'clean', '--fields', 'url,token')
        self.assertEqual(json.loads(full.stdout)[0]['url'], '')
        self.assertNotIn('fbclid=bad', full.stdout)

    def test_filter_help_errors_and_empty_reports(self):
        for lang, title, empty, diagnostic in [
                ('ru', 'Фильтры отчёта', 'Нет совпадений.', 'выберите'),
                ('en', 'Report filters', 'No matches.', 'choose')]:
            self.assertIn(title, self.run_cli('--help', '--lang', lang).stdout)
            for flag in ('--result', '--platform', '--token-format'):
                run = self.run_cli('--lang', lang, '--redacted', flag, 'private-marker')
                self.assertEqual((run.returncode, run.stdout), (2, ''))
                self.assertIn(diagnostic, run.stderr)
                self.assertNotIn('private-marker', run.stderr)
            args = ('--example', '--lang', lang, '--result', 'warning')
            self.assertEqual(self.run_cli(*args).stdout.strip(), empty)
            for fmt, lines in [('json', 1), ('csv', 1), ('markdown', 2)]:
                run = self.run_cli(*args, '--redacted', '--format', fmt, '--fields', 'platform')
                self.assertEqual((run.returncode, run.stderr), (0, ''))
                self.assertEqual(len(run.stdout.splitlines()), lines)
                if fmt == 'json':
                    self.assertEqual(json.loads(run.stdout), [])
                else:
                    self.assertTrue(run.stdout.splitlines()[0].endswith('platform'))
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'input.csv', Path(tmp)/'filtered.csv'
            src.write_text('url\ninvalid\n'+EXAMPLE+'\n', encoding='utf-8')
            run = self.run_cli('--input', str(src), '--result', 'clean', '--redacted',
                               '--format', 'csv', '-o', str(dst), '--lang', 'ru')
            self.assertEqual((run.returncode, run.stdout, run.stderr), (2, '', ''))
            rows = list(csv.DictReader(dst.read_text(encoding='utf-8').splitlines()))
            self.assertEqual([(r['row'], r['platform']) for r in rows], [('2', 'Facebook')])

    def test_batch_language_independence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'urls.txt'
            path.write_text(EXAMPLE + '\ninvalid\n', encoding='utf-8')
            for fmt in ('json', 'csv', 'markdown'):
                for flags in ([], ['--redacted']):
                    args = ['--input', str(path), '--format', fmt, *flags]
                    en, ru = [self.run_cli('--lang', lang, *args) for lang in ('en', 'ru')]
                    self.assertEqual((en.returncode, ru.returncode), (2, 2))
                    self.assertIn('Facebook', ru.stdout)
                    # The two processes may run on opposite sides of a UTC second.
                    def normalized(text):
                        return re.sub(r'\d{4}(?:-|&#45;)\d{2}(?:-|&#45;)\d{2}T\d{2}(?::|&#58;)\d{2}(?::|&#58;)\d{2}(?=\+|&#43;)',
                                      'TIME', text)
                    self.assertEqual(normalized(en.stdout), normalized(ru.stdout))
                    if flags:
                        self.assertEqual(ru.stderr, '')
                    else:
                        self.assertIn('Предупреждение:', ru.stderr)
                        self.assertIn('Warning:', en.stderr)


if __name__ == '__main__':
    unittest.main()
