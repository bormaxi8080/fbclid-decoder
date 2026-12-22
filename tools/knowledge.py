"""Validate and embed the offline registry. Run with --write after editing knowledge.json."""
import argparse
from datetime import date, datetime
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate registry key: {key}')
        result[key] = value
    return result


def validate(kb):
    def require(condition, key):
        if not condition:
            raise ValueError(f'Invalid knowledge entry: {key}')

    require(kb['schema'] == 1 and re.fullmatch(r'\d+\.\d+\.\d+', kb['version']), 'version')
    date.fromisoformat(kb['reviewed'])
    rules = kb['anomalies']['rules']
    for code, rule in rules.items():
        require(re.fullmatch('[a-z0-9_]+', code) and rule['priority'] in ('high', 'medium', 'low'), code)
        require(rule['group'] in ('diagnostic', 'time', 'context'), code)
    for section in (kb['labels'], kb['confidence'], kb['anomalies']['labels'],
                    {code: rule['message'] for code, rule in rules.items()}):
        for key, pair in section.items():
            require(isinstance(pair, list) and len(pair) == 2 and
                    all(isinstance(v, str) and v.strip() for v in pair), key)
    for name, url in kb['sources'].items():
        require(url.startswith('https://'), name)
    for item in [*kb['platforms'].values(), *kb['formats'].values(), kb['time'], kb['aem'],
                 kb['applications'], *kb['fields'].values()]:
        require(item['sensitivity'] in ('technical', 'potential', 'sensitive'), 'sensitivity')
        require(item.get('definition', item['source']) in kb['sources'], 'source')
    for code, field in kb['fields'].items():
        require(re.fullmatch('[a-z0-9]{4}', code), code)
        require(field['type'] in ('timestamp', 'string', 'map', 'u8', 'u32', 'u64'), code)
        require(field['level'] in ('confirmed', 'high', 'medium', 'low', 'unknown'), code)
        require(all(field[k] in kb['confidence'] for k in ('level', 'evidence', 'source')), code)
        if field['type'] == 'timestamp':
            require(field['evidence'] in ('click', 'event'), code)
    for prefix, platform in kb['platforms'].items():
        require(re.fullmatch('[A-Za-z0-9_-]{2}', prefix) and platform['trailers'], prefix)
        for version, length in platform['trailers'].items():
            require(str(int(version)) == version and 0 <= int(version) <= 255 and
                    type(length) is int and length >= 2, prefix)
    require(set(kb['formats']) == {'modern', 'legacy', 'unknown/partial'}, 'formats')
    for name, fmt in kb['formats'].items():
        for pair in (fmt['description'], fmt['label']):
            require(isinstance(pair, list) and len(pair) == 2 and
                    all(isinstance(v, str) and v.strip() for v in pair), name)
    apps = kb['applications']
    require(apps['introduced'].keys() == apps['entries'].keys(), 'application coverage')
    for app_id, name in apps['entries'].items():
        version = apps['introduced'][app_id]
        require(re.fullmatch(r'\d+\.\d+\.\d+', version) and
                tuple(map(int, version.split('.'))) <= tuple(map(int, kb['version'].split('.'))), app_id)
        require(re.fullmatch('[0-9]+', app_id) and isinstance(name, str) and name.strip(), app_id)
    require(type(kb['time']['epoch']) is int, 'epoch')
    require(kb['aem']['delimiter'] and kb['aem']['lengths'] and
            all(type(n) is int and n > 0 for n in kb['aem']['lengths']), 'aem')


def validate_snapshot(kb, snapshot):
    apps = kb['applications']
    checked = datetime.fromisoformat(snapshot['checked_at'])
    if checked.tzinfo is None or checked.date().isoformat() != apps['reviewed']:
        raise ValueError('Application review date differs from the snapshot')
    if snapshot['endpoint'] != kb['sources'][apps['source']]:
        raise ValueError('Application source differs from the snapshot')
    entries = unique((row['id'], row['name']) for row in snapshot['results'])
    if entries != apps['entries']:
        raise ValueError('Application IDs or names differ from the reviewed snapshot')


def sync(write=False):
    kb = json.loads((ROOT / 'knowledge.json').read_text(encoding='utf-8'), object_pairs_hook=unique)
    validate(kb)
    day = date.fromisoformat(kb['applications']['reviewed'])
    evidence = ROOT / 'evidence' / f'meta-apps-{day.isoformat()}.json'
    validate_snapshot(kb, json.loads(evidence.read_text(encoding='utf-8'), object_pairs_hook=unique))
    payload = json.dumps(kb, ensure_ascii=False, separators=(',', ':')).replace('<', r'\u003c')
    for ext, prefix, line in [
        ('py', 'KNOWLEDGE = ', f'KNOWLEDGE = json.loads({payload!r})'),
        ('html', 'const KNOWLEDGE=', f'const KNOWLEDGE={payload};'),
    ]:
        file = ROOT / ('fbclid_decoder_en.' + ext)
        text = file.read_text(encoding='utf-8')
        old, = [row for row in text.splitlines() if row.startswith(prefix)]
        if old != line:
            if not write:
                raise SystemExit(f'{file.name} registry differs. Run python3 -B tools/knowledge.py --write')
            file.write_text(text.replace(old, line), encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    sync(parser.parse_args().write)
