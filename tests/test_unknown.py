"""Experimental unknown byte comparison and privacy contracts."""
import json
from pathlib import Path
import tempfile
import unittest

from tests.test_confidence import cli, URL
from tests.test_corpus import CLICK, FULL, js, token
from fbclid_decoder_en import VERSION, repeated_blocks

A = b'zzzz' + b'ab'*5 + b'X1234'
B = b'zzzz' + b'ab'*5 + b'Y1234!'
URLS = [URL + token(CLICK + A) + '&fbclid=' + token(A),
        URL + token(B, 'PA'), URL + token(b'\xff\x00AB'),
        URL + token(FULL), URL + token(b'brid\x02x'), URL + token(b'\x01\xff')]


class UnknownTests(unittest.TestCase):
    def test_batch(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / 'batch.csv'
            src.write_text('url\n' + '\n'.join(URLS))
            args = ['--input', str(src), '--inspect-unknown']
            for safe in (False, True):
                result = cli(*args, '--json', *(['--redacted'] if safe else []))
                self.assertEqual(result.returncode, 2)  # Existing partial-input exit code
                data = json.loads(result.stdout)
                web = js([dict(kind='unknown', value=dict(urls=URLS, safe=safe, version=VERSION))])[0]
                self.assertEqual(data, web)
                self.assertEqual(data['summary'], dict(samples=4, tags=2, variants=3, duplicates=1))
                if safe:
                    self.assertEqual(set(data), {'schema', 'version', 'experimental', 'redacted', 'summary'})
                    self.assertEqual(result.stderr, '')
                    continue
                first, binary = data['groups']
                self.assertEqual(binary['tag_hex'], 'ff004142')
                self.assertEqual(first['shared_runs'], [
                    dict(relative_offset=4, hex=(b'ab'*5).hex()), dict(relative_offset=15, hex=b'1234'.hex())])
                ref, other = first['variants']
                self.assertEqual(ref['locations'], [dict(row=1, token_index=1, offset=8),
                                                    dict(row=1, token_index=2, offset=0)])
                self.assertEqual(ref['count'], 2)
                self.assertEqual(ref['repeats'], [dict(relative_offset=4, hex='6162', count=5)])
                self.assertEqual(other['different_bytes'], 2)
                self.assertEqual(other['first_difference'], 14)
                self.assertNotIn('example.org', result.stdout)
            out = Path(folder) / 'output.json'
            filtered = cli(*args, '--format', 'json', '--platform', 'instagram', '-o', str(out))
            self.assertEqual(filtered.stdout, '')
            report = json.loads(out.read_text())
            self.assertEqual(report['summary']['samples'], 1)
            self.assertEqual(report['groups'][0]['variants'][0]['locations'][0]['row'], 2)
            self.assertNotIn(A.hex(), out.read_text())

    def test_single(self):
        for lang, title in [('ru', 'Неизвестные поля'), ('en', 'Unknown fields')]:
            result = cli('--inspect-unknown', '--lang', lang, URLS[0])
            self.assertIn(title, result.stdout)
            self.assertIn('6162 × 5', result.stdout)
            self.assertNotIn('7a7a7a7a', cli('--inspect-unknown', '--redacted', URLS[0]).stdout)
        self.assertNotIn('experimental', json.loads(cli('--json', URLS[0]).stdout))
        self.assertEqual(json.loads(cli('--inspect-unknown', '--json', '--example').stdout)['groups'], [])
        self.assertEqual(cli('--inspect-unknown', '--format', 'csv', URLS[0]).stdout, '')

    def test_motif_limits(self):
        self.assertEqual(list(repeated_blocks(b'zzzz'+bytes(7))), [])
        for motif, count in [(b'a', 8), (b'ab', 4), (b'abc', 3), (b'abcd', 3)]:
            self.assertEqual(list(repeated_blocks(b'zzzz!'+motif*count)),
                             [dict(relative_offset=5, hex=motif.hex(), count=count)])
