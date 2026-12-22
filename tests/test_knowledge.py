"""The shared registry and both standalone artifacts must agree."""
from copy import deepcopy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_decoders import ROOT, js, token, trailer
from fbclid_decoder_en import KNOWLEDGE, TIMES, TYPES, APPS, decode_token
from tools.knowledge import sync, unique, validate, validate_snapshot


class KnowledgeTests(unittest.TestCase):
    def test_copies(self):
        sync()
        source = json.loads((ROOT / 'knowledge.json').read_text(encoding='utf-8'))
        self.assertEqual(KNOWLEDGE, source)
        self.assertEqual(js([{'kind': 'knowledge'}]), [source])
        self.assertEqual((len(TYPES), len(TIMES), len(APPS)), (24, 15, 22))

    def test_application_evidence(self):
        apps = KNOWLEDGE['applications']
        record = json.loads((ROOT / 'evidence' / f"meta-apps-{apps['reviewed']}.json").read_text())
        validate_snapshot(KNOWLEDGE, record)
        self.assertEqual(list(apps['introduced'].values()).count('1.0.0'), 17)
        self.assertEqual(list(apps['introduced'].values()).count('1.1.0'), 5)
        for key, bad in [('endpoint', 'https://example.org'), ('checked_at', '2020-01-01T00:00:00Z'),
                         ('results', record['results'][:-1]), ('results', record['results']*2)]:
            with self.assertRaises(ValueError):
                validate_snapshot(KNOWLEDGE, {**record, key: bad})
        record['results'][0]['name'] = 'Changed name'
        with self.assertRaises(ValueError):
            validate_snapshot(KNOWLEDGE, record)

    def test_app_does_not_override_platform(self):
        from tests.test_confidence import cli, URL
        self.assertEqual(APPS['1217981644879628'], APPS['936619743392459'])
        value = token(b'srtc\x06app_id\x101217981644879628\x06app_id\x03999\x00' + trailer())
        decoded = decode_token(value)
        self.assertEqual(decoded['platform'], 'Facebook')
        self.assertEqual(decoded['fields'][0]['value'], [
            {'key': 'app_id', 'value': '1217981644879628', 'app_name': 'Instagram Web'},
            {'key': 'app_id', 'value': '999', 'app_name': None}])
        self.assertEqual(js([{'kind': 'token', 'value': value}]), [decoded])
        for lang, phrase in [('ru', 'Платформа токена'), ('en', 'Token platform')]:
            args = ['--lang', lang, '--confidence', URL + value]
            full = cli(*args)
            self.assertIn(phrase + ' · Iw → Facebook', full.stdout)
            self.assertIn('1217981644879628 → Instagram Web', full.stdout)
            safe = cli(*args, '--redacted')
            self.assertNotIn('1217981644879628', safe.stdout + safe.stderr)
            self.assertNotIn('Instagram Web', safe.stdout + safe.stderr)

    def test_all_apps_and_trailers(self):
        values = []
        for app_id, app_name in APPS.items():
            entry = b'srtc\x06app_id' + bytes([len(app_id)]) + app_id.encode() + b'\0'
            value = token(entry + trailer())
            self.assertEqual(decode_token(value)['fields'][0]['value'][0]['app_name'], app_name)
            values.append(value)
        for prefix, platform in KNOWLEDGE['platforms'].items():
            for version, length in platform['trailers'].items():
                value = token(bytes([1, int(version)]) + bytes(length-2), prefix)
                item = decode_token(value)
                self.assertEqual(item['platform'], platform['name'])
                self.assertEqual(item['trailer']['version'], int(version))
                values.append(value)
        self.assertEqual(js([{'kind': 'token', 'value': v} for v in values]),
                         [decode_token(v) for v in values])

    def test_offline_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            script = shutil.copy(ROOT / 'fbclid_decoder_en.py', folder)
            for lang, title in [('ru', 'База знаний декодера'), ('en', 'Decoder knowledge base')]:
                cmd = [sys.executable, '-I', script, '--knowledge-base', '--lang', lang]
                text = subprocess.check_output(cmd, cwd=folder, text=True)
                self.assertIn(title, text)
                self.assertIn(KNOWLEDGE['version'], text)
                self.assertIn('6628568379', text)
                raw = subprocess.check_output(cmd + ['--json'], cwd=folder)
                self.assertEqual(json.loads(raw), KNOWLEDGE)
                self.assertEqual(subprocess.run(cmd + ['--example'], cwd=folder,
                                                capture_output=True).returncode, 2)

    def test_invalid_registry(self):
        with self.assertRaises(ValueError):
            json.loads('{"id":1,"id":2}', object_pairs_hook=unique)
        for path, value in [('schema', 99), ('version', 'next'), ('reviewed', '2024-02-31'),
                            ('confidence.click', ['English', '']), ('fields.adid.type', 'u16'),
                            ('fields.brid.definition', 'no-source'), ('fields.clck.sensitivity', ''),
                            ('platforms.PA.trailers.166', -1), ('applications.entries.xyz', 'App')]:
            kb = deepcopy(KNOWLEDGE)
            target = kb
            *parents, key = path.split('.')
            for parent in parents:
                target = target[parent]
            target[key] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate(kb)
