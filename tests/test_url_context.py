"""Offline extraction and protection of URL context."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import quote

from tests.test_confidence import URL, cli
from tests.test_corpus import CLICK, FULL, js, token, trailer
from tests.test_decoders import ROOT
from fbclid_decoder_en import VERSION, context_report, extract_context

FB = token(CLICK+FULL)
IG = token(trailer('PA'), 'PA')
DEST = URL + FB + '&utm_source=a%26b&UTM_Source=два+слова&utm_term=#utm_content=fragment'


def encode(value):
    return quote(value, safe='')


def wrap(value):
    return 'https://example.net/?to=' + encode(value)


class ContextTests(unittest.TestCase):
    def compare(self, rows, safe=False, platform=None):
        links, state = extract_context(rows)
        report, ok = context_report(links, state, dict(platform=platform), safe)
        args = dict(rows=rows, safe=safe, platform=platform, version=VERSION)
        self.assertEqual(js([dict(kind='context', value=args)])[0], report)
        return report, ok

    def test_nested_html_and_duplicates(self):
        inner = wrap(DEST)
        outer = wrap(encode(inner)) + '&amp;utm_medium=shop&#38;utm_id=5'
        rows = ['intro', '<a href="'+outer+'">link</a> ('+URL+IG+').']
        report, ok = self.compare(rows)
        self.assertTrue(ok)
        self.assertEqual(report['summary'],dict(urls=4,nested=2,tokens=2,utm=6,invalid=0))
        a,b,c,d = report['links']
        self.assertEqual(a['original'],outer)
        self.assertEqual(a['steps'],['html'])
        self.assertEqual(b['original'],encode(encode(inner)))
        self.assertEqual(b['steps'],['percent','percent'])
        self.assertEqual(b['normalized'],inner)
        self.assertEqual((c['row'],c['parent'],c['parameter'],c['depth']), (2,2,'to',2))
        self.assertEqual(c['normalized'],DEST)
        self.assertEqual([u['value'] for u in c['utm']],['a&b','два слова','','fragment'])
        self.assertEqual(c['utm'][1]['key'],'UTM_Source')
        self.assertEqual(c['utm'][3]['source'],'fragment')
        self.assertEqual(c['results'][0]['token'],FB)
        self.assertEqual(d['results'][0]['token'],IG)

    def test_encoded_text_and_html_entities(self):
        encoded = encode(encode(DEST))
        full = ''.join(f'%{byte:02X}' for byte in DEST.encode())
        html = 'https&colon;&sol;&sol;example.org&sol;&quest;utm_term&equals;test'
        report, ok = self.compare([encoded, full, html])
        self.assertTrue(ok)
        a, b, c = report['links']
        self.assertEqual(a['original'], encoded)
        self.assertEqual(a['steps'], ['percent', 'percent'])
        self.assertEqual(a['normalized'], DEST)
        self.assertEqual(b['normalized'], DEST)
        self.assertEqual(c['utm'][0]['value'], 'test')
        self.assertTrue(self.compare(['https://example.org/' + 'x'*262144])[0]['truncated'])

    def test_original_and_masking(self):
        outer = URL+IG+'&target='+encode(wrap(DEST))+'&utm_source=private'
        selected,_ = self.compare([outer],platform='facebook')
        self.assertNotIn(IG,json.dumps(selected))
        self.assertNotIn('private',json.dumps(selected))
        self.assertTrue(selected['links'][0]['withheld'])
        self.assertEqual(selected['links'][-1]['results'][0]['token'],FB)
        selected,_ = self.compare([outer],platform='instagram')
        self.assertNotIn(FB,json.dumps(selected))
        self.assertEqual(len(selected['links']),1)
        safe,_ = self.compare([outer],safe=True)
        self.assertEqual(set(safe),{'schema','version','redacted','summary','truncated'})
        self.assertEqual(safe['summary']['tokens'],2)

    def test_limits_and_invalid_input(self):
        nested = DEST
        for _ in range(7):
            nested = wrap(nested)
        limited, ok = self.compare([nested])
        self.assertFalse(ok)
        self.assertTrue(limited['truncated'])
        self.assertEqual(len(limited['links']),6)
        invalid, ok = self.compare(['https://example.org:99999/','no URL','https://example.org/?utm_medium=cpc'])
        self.assertFalse(ok)
        self.assertEqual(invalid['summary']['invalid'],1)
        self.assertEqual(invalid['summary']['tokens'],0)
        self.assertEqual(invalid['summary']['utm'],1)
        self.assertFalse(self.compare(['javascript:void(0)'])[1])
        self.assertTrue(self.compare(['https://example.org/']*1001)[0]['truncated'])

    def test_cli_and_offline_inputs(self):
        html = '<a href="'+wrap(DEST)+'">Example</a>'
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            (folder/'input.html').write_text(html)
            with (folder/'input.csv').open('w',newline='') as f:
                csv.writer(f).writerows([['url'],[html]])
            for ext in ['html','csv']:
                out=folder/'context.json'
                result=cli('--url-context','--input',str(folder/('input.'+ext)),'--json','-o',str(out))
                self.assertEqual(result.returncode,0)
                self.assertEqual(json.loads(out.read_text()), self.compare([html])[0])
            for lang,title in [('ru','Контекст ссылок'),('en','URL context')]:
                self.assertIn(title,cli('--lang',lang,'--url-context',html).stdout)
            result=subprocess.run([sys.executable,str(ROOT/'fbclid_decoder_en.py'),'--url-context','--redacted','--json'],
                                  text=True,input='intro\n'+html,capture_output=True)
            self.assertEqual(json.loads(result.stdout)['summary']['tokens'],1)
            self.assertEqual(result.stderr,'')
            self.assertNotIn('example.org',result.stdout)
            self.assertEqual(cli('--url-context','--anomalies',html).returncode,2)
            self.assertEqual(cli('--url-context','--format','csv',html).returncode,2)
            self.assertEqual(cli('--json',html).returncode,2)
