"""Time ordering, plausibility checks, timezone conversion and output contracts."""
from datetime import datetime
import json
import unittest

from tests.test_confidence import cli, URL
from tests.test_corpus import CLICK, FULL, parse, token
from tests.test_decoders import js
from fbclid_decoder_en import EPOCH, ReportError, time_options, timeline


def field(name, raw):
    return name.encode('ascii') + raw.to_bytes(4, 'big')


class TimelineTests(unittest.TestCase):
    def compare(self, data, analyzed=EPOCH+10, collected=None, zone='UTC'):
        value = token(data)
        params = dict(token=value, analyzed=analyzed, collected=collected, zone=zone)
        actual = js([dict(kind='timeline', value=params)])[0]
        item = parse(value)
        before = json.dumps(item)
        result = timeline(item, analyzed, *time_options(collected, zone))
        self.assertEqual(actual, result)
        self.assertEqual(json.dumps(item), before)
        return result

    def test_partial_repeated_unknown_and_boundaries(self):
        data = (field('ClCK', 11) + field('tdcp', 0) + field('clck', 11)
                + field('tsaf', 2) + field('ioex', 0xffffffff) + b'zzzz')
        result = self.compare(data, collected='2024-01-01T21:29:47+01:00')
        events = result['events']
        self.assertEqual([e['offset'] for e in events], [8, 0, 16, 32])
        self.assertEqual([e['interval_seconds'] for e in events], [None, 11, 0, 0xffffffff-11])
        self.assertEqual(result['span_seconds'], 0xffffffff)
        self.assertEqual(result['flags'], ['collection_future'])
        self.assertEqual(events[0]['kind'], 'event')
        self.assertEqual(events[0]['flags'], ['boundary'])
        self.assertEqual(events[1]['kind'], 'click')
        self.assertEqual(events[1]['collection_delta_seconds'], 0)
        self.assertEqual(events[1]['flags'], ['future'])
        self.assertEqual(events[-1]['flags'], ['future', 'after_collection', 'boundary'])

    def test_dst_and_equal_analysis_time(self):
        at = int(datetime.fromisoformat('2024-03-31T01:00:00+00:00').timestamp())
        data = field('clck', at-EPOCH) + field('tdsv', at-EPOCH-1) + FULL
        result = self.compare(data, at, '2024-03-31T00:59:59Z', 'Europe/Paris')
        first, second = result['events']
        self.assertEqual(first['local'], '2024-03-31T01:59:59+01:00')
        self.assertEqual(second['local'], '2024-03-31T03:00:00+02:00')
        self.assertEqual(second['flags'], ['after_collection'])
        self.assertEqual(result['span_seconds'], 1)

    def test_empty_and_missing_collection(self):
        self.assertIsNone(self.compare(FULL)['span_seconds'])
        result = self.compare(CLICK + FULL)
        self.assertIsNone(result['events'][0]['collection_delta_seconds'])
        self.assertIsNone(result['collected_at'])
        self.assertEqual(result['span_seconds'], 0)
        self.assertEqual(timeline(parse('bad'), EPOCH, *time_options(None, 'UTC'))['events'], [])

    def test_invalid_options(self):
        for date, zone in [('2025-02-29T11:00:00Z', 'UTC'), ('2024-01-01T00:00:00', 'UTC'),
                           ('2024-01-01T00:00:00+01:60', 'UTC'), (None, 'Invalid/Zone')]:
            with self.assertRaises(ReportError):
                time_options(date, zone)
            params = dict(token=token(FULL), analyzed=EPOCH, collected=date, zone=zone)
            self.assertEqual(js([dict(kind='timeline', value=params)])[0],
                             {'error': 'badDate' if date else 'badZone'})

    def test_cli(self):
        url = URL + token(CLICK + FULL)
        common = ['--confidence', '--diagnostics', url]
        baseline = cli(*common, '--json')
        for lang, heading in [('en', 'Event timeline'), ('ru', 'Хронология событий')]:
            args = [*common, '--lang', lang, '--timeline', '--collected-at', '2024-01-01T00:00:00Z']
            self.assertIn(heading, cli(*args).stdout)
            full = cli(*args, '--json')
            self.assertEqual(full.returncode, baseline.returncode)
            report = json.loads(full.stdout)
            data = report['results'][0].pop('timeline')
            self.assertEqual(data['events'][0]['flags'], ['after_collection'])
            self.assertEqual(report, json.loads(baseline.stdout))
            safe = cli(*args, '--redacted', '--timezone', 'Europe/Paris')
            self.assertEqual(json.loads(safe.stdout)['results'][0]['timeline'],
                             {'event_count': 1, 'flagged_event_count': 1})
            for text in ['2024-', 'clck', 'Europe/Paris', 'example.org']:
                self.assertNotIn(text, safe.stdout+safe.stderr)
            error = cli(*args, '--timezone', '../etc')
            self.assertEqual(error.returncode, 2)
            self.assertIn('часовой пояс' if lang == 'ru' else 'time zone', error.stderr)
        self.assertEqual(cli(url, '--timezone', 'UTC').returncode, 2)
        self.assertEqual(cli(url, '--format', 'csv', '--timeline').returncode, 2)
