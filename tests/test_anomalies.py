"""Rule coverage, ordering, fixed reference times and privacy of the anomaly report."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from tests.test_confidence import URL, cli
from tests.test_corpus import CASES, CLICK, FULL, js, token, trailer
from tests.test_timeline import field
from fbclid_decoder_en import (ANOMALIES, EPOCH, VERSION, anomaly_codes, anomaly_report,
                                decode_token, decode_url, select_results)

CONFLICT = (CLICK + field('CLCK', 0xffffffff) + field('clck', 0)
            + b'brid\x03abcbrid\x03defextn\x03aem\x010\0'
            + b'srtc\x06app_id\x011\x06app_id\x012\x06app_id\x01x\0')


class AnomalyTests(unittest.TestCase):
    def test_rules_and_parity(self):
        values = [value for _, value, *_ in CASES] + [
            'Iw'+'A'*65535, 'IwAR', token(FULL)+'_aem_', token(FULL)+'_aem_AR',
            token(FULL)+'_aem_A_aem_A', token(CONFLICT+FULL)]
        records = [decode_url(URL+value) for value in values]
        records.append({'results': [{'error': 'Invalid URL'}]})
        before = deepcopy(records)
        analyzed, collected = EPOCH+50, EPOCH+60
        for safe in (True, False):
            inputs = [(i, None, select_results(r, {})[0]) for i,r in enumerate(records, 1)]
            result = anomaly_report(inputs, analyzed, collected, safe)
            opts = dict(analyzed=analyzed, collected=collected, safe=safe, version=VERSION,
                        report={'records':[dict(row=i, **r) for i,r in enumerate(records, 1)]})
            self.assertEqual(js([dict(kind='anomalies', value=opts)])[0], result)
            if safe:
                self.assertEqual(set(result), {'schema','registry','version','checked','flagged','counts','redacted'})
                continue
            findings = result['findings']
            self.assertEqual({f['code'] for f in findings}, set(ANOMALIES['rules']))
            order = [f['priority'] for f in findings]
            self.assertEqual(order, sorted(order, key=['high','medium','low'].index))
            self.assertEqual(len(findings), sum(result['counts'].values()))
            self.assertEqual(len([f for f in findings if f['code']=='collection_future']), 1)
        self.assertEqual(records, before)

    def test_context_and_time(self):
        item = decode_token(token(CONFLICT+FULL))
        flags = anomaly_codes(item, EPOCH+1, EPOCH+1)
        self.assertEqual(flags, dict(duplicate_field=None, conflicting_timestamp=8, future=8,
                                     after_collection=8, boundary=8, conflicting_id=32,
                                     aem_marker_only=40, repeated_map_key=51,
                                     multiple_app_ids=51, nondecimal_app_id=51))
        self.assertTrue(item['structure_valid'])
        self.assertEqual(item['warnings'], [])
        clean = decode_token(token(CLICK+FULL))
        self.assertEqual(anomaly_codes(clean, EPOCH+1, EPOCH+1), {})
        self.assertEqual(anomaly_codes(decode_token(token(CLICK*2+FULL)), EPOCH+1, None),
                         {'duplicate_field': None})
        self.assertEqual(anomaly_codes(decode_token(token(trailer('PA'))), EPOCH, None),
                         {'platform_mismatch': None})

    def test_batch_filter_and_private_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'input.csv'
            path.write_text('url\ninvalid\n'+URL+token(CLICK+FULL)+'&fbclid='+token(CONFLICT+FULL,'PA'))
            args = ['--input',str(path),'--anomalies','--json','--collected-at','2024-01-01T00:00:00Z']
            report = cli(*args)
            self.assertEqual(report.returncode, 2)
            data = json.loads(report.stdout)
            self.assertEqual(data['checked'], 3)
            self.assertEqual(data['findings'][0]['code'], 'invalid_url')
            self.assertIsNone(data['findings'][0]['token_index'])
            filtered = json.loads(cli(*args,'--platform','instagram').stdout)
            self.assertTrue(filtered['findings'])
            self.assertEqual({(f['row'],f['token_index']) for f in filtered['findings']}, {(2,2)})
            private = cli(*args, '--redacted')
            self.assertEqual(json.loads(private.stdout)['counts'], data['counts'])
            self.assertEqual(private.stderr, '')
            for secret in ('2024-', 'platform_mismatch', 'token_index', 'abc', 'offset'):
                self.assertNotIn(secret, private.stdout)

    def test_languages_and_exit_codes(self):
        url = URL + token(CONFLICT+FULL)
        for lang, phrase in [('en','High'), ('ru','Высокий')]:
            normal = cli(url,'--lang',lang)
            result = cli(url,'--lang',lang,'--anomalies')
            self.assertEqual(result.returncode, normal.returncode)
            self.assertIn(phrase, result.stdout)
            self.assertIn('conflicting_id', result.stdout)
            self.assertNotIn('conflicting_id', normal.stdout)
        for option in (['--timeline'], ['--format','csv'], ['--collected-at','invalid'], ['--correlate']):
            result = cli(url,'--anomalies',*option)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
