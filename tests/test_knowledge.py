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
from tools.knowledge import sync, unique, validate


class KnowledgeTests(unittest.TestCase):
    def test_copies(self):
        sync()
        source = json.loads((ROOT / 'knowledge.json').read_text(encoding='utf-8'))
        self.assertEqual(KNOWLEDGE, source)
        self.assertEqual(js([{'kind': 'knowledge'}]), [source])
        self.assertEqual((len(TYPES), len(TIMES), len(APPS)), (24, 15, 17))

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
