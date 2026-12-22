"""Link correlation groups, exact overlap counts, filters and privacy."""
import json
from pathlib import Path
import tempfile
import unittest

from tests.test_confidence import cli, URL
from tests.test_corpus import js, token, trailer
from tests.test_timeline import field
from fbclid_decoder_en import VERSION, PAIR_LIMIT, time_intersections

IDS = (b'brid\x06marker' + b'adid' + bytes([255])*8
       + b'srtc\x06app_id\x03123\x06app_id\x03123\x00')
FIRST = token(field('clck', 10) + field('tdcp', 2) + IDS + trailer())
SECOND = token(field('clck', 10) + IDS + trailer('PA'), 'PA')
LAST = token(field('tdsv', 11) + b'zzzz')
LINKS = [URL + FIRST, URL + FIRST, URL.replace('fbclid', 'fbcl%69d') + SECOND,
         URL + SECOND + '&fbclid=' + LAST, URL + LAST + '&x=2']


class CorrelationTests(unittest.TestCase):
    def batch(self, urls, *args, csv=False):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / ('batch.csv' if csv else 'urls.txt')
            src.write_text(('url\n' if csv else '') + '\n'.join(urls))
            path = Path(tmp) / 'result.json'
            result = cli('--correlate', '--input', str(src), '--json', '-o', str(path), *args)
            self.assertEqual(result.stdout, '')
            return json.loads(path.read_text()), result

    def compare(self, urls, safe=False):
        report, result = self.batch(urls, *(['--redacted'] if safe else []), csv=safe)
        web = js([dict(kind='correlate', value=dict(urls=urls, safe=safe, version=VERSION))])[0]
        self.assertEqual(web, report)
        return report, result

    def test_groups_and_boundaries(self):
        report, result = self.compare(LINKS)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report['summary'], dict(rows=5, tokens=6, partial=2, url=1,
                         destination=1, token=3, brid=1, adid=1, app_id=1, timed=6, overlaps=7))
        groups = {g['kind']: g for g in report['groups']}
        self.assertEqual(groups['url']['locations'], ['1','2'])
        self.assertEqual(groups['destination']['locations'], ['1','2','3','4'])
        self.assertEqual(groups['brid']['value'], 'marker')
        self.assertEqual(groups['app_id']['locations'], ['1/1','2/1','3/1','4/1'])
        self.assertEqual(groups['adid']['value'], str(2**64-1))
        pairs = {(p['left'], p['right']): p for p in report['overlaps']}
        self.assertIn(('4/2', '5/1'), pairs)
        self.assertNotIn(('1/1', '4/2'), pairs)
        point = pairs['1/1','3/1']
        self.assertEqual(point['start_utc'], point['end_utc'])
        self.assertFalse(report['truncated'])

    def test_privacy_and_filter(self):
        safe, result = self.compare(LINKS, True)
        self.assertEqual(set(safe), {'schema','version','redacted','summary'})
        self.assertEqual(safe['summary']['overlaps'], 7)
        self.assertEqual(result.stderr, '')
        filtered, _ = self.batch([URL + 'bad', *LINKS], '--platform', 'instagram')
        self.assertNotIn(FIRST, json.dumps(filtered))
        self.assertNotIn(LAST, json.dumps(filtered))
        self.assertEqual(filtered['summary']['url'], 0)
        self.assertEqual(filtered['summary']['destination'], 0)
        self.assertEqual(filtered['overlaps'][0]['right'], '5/1')
        self.assertEqual(filtered['summary']['tokens'], 2)

    def test_nonmatches(self):
        # Binary brid and an identical display string must not collide.
        blank = b'adid' + bytes(8) + b'srtc\x06app_id\x03000\x00'
        urls = [URL + token(b'brid\x01\xff'+blank+trailer()) + '#one',
                URL + token(b'brid\x040xff'+blank+trailer()) + '#two']
        report, result = self.compare(urls)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report['groups'], [])
        self.assertEqual(report['overlaps'], [])
        one, _ = self.compare([LINKS[0]])
        self.assertEqual(one['groups'], [])

    def test_dense_windows(self):
        report, _ = self.compare([LINKS[0]]*50)
        self.assertEqual(report['summary']['overlaps'], 1225)
        self.assertTrue(report['truncated'])
        self.assertEqual(len(report['overlaps']), PAIR_LIMIT)
        self.assertEqual(time_intersections([(1,1,str(i)) for i in range(10000)], True),
                         (49995000, []))

    def test_cli_languages(self):
        url = LINKS[0]+'&fbclid='+FIRST
        for lang, title in [('ru','Связи между ссылками'),('en','Link correlations')]:
            full = cli('--lang',lang,'--correlate',url)
            self.assertIn(title, full.stdout)
            self.assertIn('1/1 ↔ 1/2', full.stdout)
            redacted = cli('--lang',lang,'--correlate',url,'--redacted')
            for text in ('marker','1/1','123',FIRST,'example.org'):
                self.assertNotIn(text, redacted.stdout+redacted.stderr)
        for flag in (['--format','csv'], ['--inspect-unknown'], ['--confidence']):
            result = cli('--correlate',url,*flag)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
