#!/usr/bin/env python3
# Copyright 2026 bormaxi8080
# SPDX-License-Identifier: Apache-2.0
"""Offline FBCLID inspector. Python 3.10+. Format research: Ryan Benson,
https://hindsig.ht/blog/decoding-facebook-fbclid/ (2026-10-08).
Field registry cross-checked against RyanDFIR/unfurl (Apache-2.0).
No network requests or authenticity verification.

Use this offline tool for research, education or authorized digital forensics. Analyze only your own data or material you lawfully obtained and have permission to examine. Stay within the scope of your authorization and follow applicable law and platform terms.

Decoded fields cannot establish a person’s identity, account ownership or who clicked a link. This independent project has no affiliation with or endorsement from Meta, Facebook or Instagram.
"""
import argparse
from contextlib import ExitStack, contextmanager
import csv
import io
import os
import tempfile
import unicodedata
import struct
import zipfile
import zlib
import base64
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs

VERSION = '2.37.0'
EPOCH = 1704140976
TIMES = set('clck tdcp tdex tdsv tdsh omcp omex ftsh igrd aoex aosb sscp bocl igdl ioex'.split())
TYPES = {**dict.fromkeys(TIMES, 'timestamp'), 'tsaf':'u32', 'adid':'u64', 'usrm':'u64', 'pdof':'u8', **dict.fromkeys(('brid','afdk','fdid'),'string'), **dict.fromkeys(('extn','srtc'),'map')}
APPS = dict(zip('2220391788200892 256281040558 350685531728 6628568379 124024574287414 567067343352427 905593853150754 936619743392459 275254692598279 409962623085609 173847642670370 437626316973788 514771569228061 119211728144504 412378670482 436761779744620 2094176354154603'.split(), ['WWW (Comet)','WWW','Facebook for Android','Facebook for iPhone','Instagram','Instagram for Android (Analytics Only)','Instagram Carbon','Instagram Web','Facebook Lite','Facebook Lite for Web (WebLite)','Facebook for iPad','Messenger for iOS','BizWeb','Power editor','Msite','Business Manager','Ads Events Manager']))
EXAMPLE = 'https://example.com/?fbclid=IwY2xjawABUYBleHRuA2FlbQIwMABzcnRjBmFwcF9pZBAwMDAwMDAwMDAwMDAwMDAwAAEeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_aem_AAAAAAAAAAAAAAAAAAAAAA'

def b64(s):
    if not re.fullmatch(r'[A-Za-z0-9_-]+', s) or len(s)%4 == 1:
        raise ValueError('Invalid unpadded Base64URL')
    return base64.b64decode(s+'='*(-len(s)%4), altchars=b'-_', validate=True)

def display(b):
    return b.decode('ascii') if all(32<=x<127 for x in b) else '0x'+b.hex()

TRAILERS = {'Iw': {29: 44, 30: 46}, 'PA': {166: 44, 167: 46}}
DIAGNOSTICS = {
    'too_long': ('Token exceeds the length limit', 'Токен превышает допустимую длину'),
    'unknown_header': ('Unrecognized token prefix', 'Неизвестный префикс токена'),
    'invalid_base64url': ('Invalid Base64URL payload', 'Некорректная нагрузка Base64URL'),
    'noncanonical_base64url': ('Nonzero unused Base64URL bits', 'Неиспользуемые биты Base64URL не равны нулю'),
    'duplicate_field': ('Repeated field, all values retained', 'Поле повторяется, сохранены все значения'),
    'unknown_field': ('Unrecognized field, remaining bytes retained', 'Неизвестное поле, остаток данных сохранён'),
    'truncated_field': ('Incomplete field', 'Неполное поле'),
    'missing_trailer': ('Missing trailer', 'Отсутствует завершающий блок'),
    'truncated_trailer': ('Incomplete trailer', 'Неполный завершающий блок'),
    'extra_bytes': ('Extra bytes after trailer', 'Лишние байты после завершающего блока'),
    'platform_mismatch': ('Trailer version belongs to the other platform', 'Версия завершающего блока относится к другой платформе'),
    'unknown_version': ('Unrecognized trailer version', 'Неизвестная версия завершающего блока'),
    'invalid_aem': ('Invalid AEM encoding', 'Некорректное кодирование AEM'),
    'noncanonical_aem': ('Nonzero unused AEM bits', 'Неиспользуемые биты AEM не равны нулю'),
    'unusual_aem_length': ('Unexpected AEM length', 'Необычная длина AEM'),
}


def noncanonical(encoded):
    # Only called after alphabet and length validation.
    mask = {2: 15, 3: 3}.get(len(encoded) % 4, 0)
    return bool('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.index(encoded[-1]) & mask)


def diagnostic_codes(item):
    token = item['token']
    if 'error' in item:
        if len(token) > 65536:
            return ['too_long']
        return ['invalid_base64url' if token[:2] in TRAILERS else 'unknown_header']
    codes = []
    if noncanonical(token[2:].partition('_aem_')[0]):
        codes.append('noncanonical_base64url')
    names = [f['name'].lower() for f in item['fields']]
    if len(set(names)) != len(names):
        codes.append('duplicate_field')
    tail = bytes.fromhex(item['trailer']['hex'])
    if not tail:
        codes.append('missing_trailer')
    elif tail[0] != 1:
        codes.append('truncated_field' if item['warnings'][0] == 'Truncated field' else 'unknown_field')
    elif len(tail) == 1:
        codes.append('truncated_trailer')
    else:
        size = TRAILERS[item['header']].get(tail[1])
        if size is None:
            known = any(tail[1] in versions for versions in TRAILERS.values())
            codes.append('platform_mismatch' if known else 'unknown_version')
        elif len(tail) != size:
            codes.append('truncated_trailer' if len(tail) < size else 'extra_bytes')
    aem = item['aem']
    if aem is not None:
        if 'length' not in aem:
            codes.append('invalid_aem')
        else:
            if noncanonical(aem['token']):
                codes.append('noncanonical_aem')
            if aem['length'] not in (16, 66):
                codes.append('unusual_aem_length')
    return codes


CONFIDENCE_TEXT = {
    'title': ('Interpretation confidence', 'Достоверность интерпретации'),
    'coverage': ('Parsing coverage', 'Разбор данных'),
    'legacy_block': ('Opaque legacy block', 'Непрозрачный блок старого формата'),
    'complete': ('Complete', 'Полный'),
    'partial': ('Partial', 'Частичный'),
    'unavailable': ('Unavailable', 'Недоступен'),
    'limit': ('Levels describe individual claims. They do not verify authenticity, identity or device.', 'Уровни относятся к отдельным выводам. Они не подтверждают подлинность, личность или устройство.'),
    'confirmed': ('Confirmed', 'Подтверждено'),
    'high': ('High', 'Высокая'),
    'medium': ('Medium', 'Средняя'),
    'low': ('Low', 'Низкая'),
    'unknown': ('Unknown', 'Неизвестно'),
    'bytes': ('Decoded bytes', 'Декодированные байты'),
    'registry': ('Local app registry', 'Локальный справочник приложений'),
    'benson': ('Ryan Benson, Decoding Facebook’s fbclid', 'Райан Бенсон, Decoding Facebook’s fbclid'),
    'format': ('Local format rules (Unfurl)', 'Правила формата в декодере (Unfurl)'),
    'platform': ('Platform', 'Платформа'),
    'matched': ('Prefix and trailer version agree.', 'Префикс и версия завершающего блока согласуются.'),
    'conflict': ('Prefix and trailer version disagree.', 'Префикс и версия завершающего блока противоречат друг другу.'),
    'prefix': ('Only the prefix supports the platform inference.', 'Вывод о платформе основан только на префиксе.'),
    'utc': ('UTC is calculated from the stored number using the assumed epoch.', 'UTC рассчитано из записанного числа по принятой в декодере эпохе.'),
    'click': ('The clck field suggests a click time. The event is unverified.', 'Поле clck указывает на возможное время перехода. Само событие не подтверждено.'),
    'event': ('A timestamp is readable, but the event type is unknown.', 'Временная метка прочитана, тип события неизвестен.'),
    'ad': ('The field may refer to an ad. There is no independent match.', 'Возможна связь с рекламой. Независимого подтверждения нет.'),
    'guide': ('Project field guide', 'Справочник полей проекта'),
    'browser': ('Possible browser association. Scope and lifetime are unknown.', 'Возможна связь с браузером. Область действия и срок жизни неизвестны.'),
    'map': ('Key/value pairs are directly readable.', 'Пары ключей и значений прочитаны из данных.'),
    'app': ('Exact app_id match in the bundled registry.', 'Значение app_id точно совпадает с записью в справочнике.'),
    'no_app': ('No matching app_id in the bundled registry.', 'В справочнике нет такого app_id.'),
    'opaque': ('The value is readable, but its purpose is unknown.', 'Значение прочитано, его назначение неизвестно.'),
    'remainder': ('Remaining bytes have no reliable interpretation.', 'Для оставшихся байтов нет надёжной интерпретации.'),
    'legacy': ('The legacy block is opaque.', 'Содержимое блока старого формата неизвестно.'),
    'aem': ('Suffix length alone cannot establish its meaning.', 'По одной длине суффикса нельзя определить его смысл.'),
    'duplicate': ('Multiple values. No single occurrence takes precedence.', 'Несколько значений. Ни одно не имеет приоритета.'),
}


TIME_TEXT = {
    'heading': ('Event timeline', 'Хронология событий'),
    'empty': ('No readable timestamps', 'Нет читаемых временных меток'),
    'analysis': ('Analysis time', 'Время анализа'),
    'collection': ('Collection time', 'Время сбора'),
    'noCollection': ('Collection time not supplied', 'Время сбора не указано'),
    'gap': ('Since previous event, s', 'От предыдущего события, с'),
    'span': ('Total span, s', 'Общий интервал, с'),
    'delta': ('Event minus collection, s', 'Событие минус время сбора, с'),
    'click': ('Estimated click time', 'Предполагаемое время перехода'),
    'event': ('Unknown event', 'Неизвестное событие'),
    'future': ('Later than analysis', 'Позже анализа'),
    'after_collection': ('Later than collection', 'Позже сбора'),
    'collection_future': ('Collection time is later than analysis', 'Время сбора позже анализа'),
    'boundary': ('Boundary value (zero or maximum), check the source', 'Граничное значение (ноль или максимум), проверьте источник'),
    'badZone': ('Unknown or unavailable time zone. Use UTC or an IANA name such as Europe/Paris.', 'Неизвестный или недоступный часовой пояс. Укажите UTC или имя IANA, например Europe/Paris.'),
    'badDate': ('Provide a valid collection time with seconds and Z or ±HH:MM.', 'Укажите корректное время сбора с секундами и Z или ±ЧЧ:ММ.'),
}


def time_options(collected_at, zone_name, ru=False):
    from zoneinfo import ZoneInfo
    collected = None
    if collected_at is not None:
        try:
            if not re.fullmatch(r'[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])', collected_at):
                raise ValueError
            collected = int(datetime.fromisoformat(collected_at.replace('Z', '+00:00')).timestamp())
        except ValueError:
            raise ReportError(TIME_TEXT['badDate'][ru]) from None
    try:
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*', zone_name):
            raise ValueError
        zone = timezone.utc if zone_name == 'UTC' else ZoneInfo(zone_name)
    except (ValueError, KeyError, OSError):
        raise ReportError(TIME_TEXT['badZone'][ru]) from None
    return collected, zone


def timeline(item, analyzed, collected, zone):
    def utc(stamp):
        return datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    events = []
    fields = (f for f in item.get('fields', []) if f['type'] == 'timestamp')
    previous = None
    for field in sorted(fields, key=lambda f: f['value']['unix']):
        value = field['value']
        stamp = value['unix']
        flags = []
        if stamp > analyzed:
            flags.append('future')
        if collected is not None and stamp > collected:
            flags.append('after_collection')
        if value['raw'] in (0, 0xffffffff):
            flags.append('boundary')
        events.append(dict(field=field['name'], offset=field['offset'],
                           kind='click' if field['name'].lower() == 'clck' else 'event',
                           utc=value['utc'], local=datetime.fromtimestamp(stamp, zone).isoformat(),
                           interval_seconds=None if previous is None else stamp - previous,
                           collection_delta_seconds=None if collected is None else stamp - collected,
                           flags=flags))
        previous = stamp
    return dict(analyzed_at=utc(analyzed), collected_at=None if collected is None else utc(collected),
                timezone=str(zone), flags=['collection_future'] if collected is not None and collected > analyzed else [],
                span_seconds=sum(e['interval_seconds'] or 0 for e in events) if events else None, events=events)


def timeline_lines(data, ru):
    def tr(key):
        return TIME_TEXT[key][ru]

    yield tr('heading') + ' · ' + data['timezone']
    yield tr('analysis') + ': ' + data['analyzed_at']
    yield tr('collection') + ': ' + data['collected_at'] if data['collected_at'] else tr('noCollection')
    for code in data['flags']:
        yield tr(code)
    if not data['events']:
        yield tr('empty')
        return
    for event in data['events']:
        parts = [event['field'] + ' @' + str(event['offset']), tr(event['kind']), event['utc']]
        if data['timezone'] != 'UTC':
            parts.append(event['local'])
        for key, label in [('interval_seconds', 'gap'), ('collection_delta_seconds', 'delta')]:
            if event[key] is not None:
                parts.append(tr(label) + ': ' + str(event[key]))
        parts.extend(tr(code) for code in event['flags'])
        yield '  ' + ' · '.join(parts)
    yield tr('span') + ': ' + str(data['span_seconds'])


def assess_confidence(item):
    if 'error' in item:
        return {'completeness': 'unavailable', 'claims': []}
    claims = []

    def add(subject, level, evidence, source='format', offset=None):
        claim = dict(subject=subject, level=level, evidence=evidence, source=source)
        if offset is not None:
            claim['offset'] = offset
        claims.append(claim)

    valid = item['structure_valid']
    if valid:
        add('platform', 'high', 'matched')
    elif 'platform_mismatch' in diagnostic_codes(item):
        add('platform', 'low', 'conflict')
    else:
        add('platform', 'medium', 'prefix')
    seen = set()
    for field in item['fields']:
        name, offset = field['name'], field['offset']
        key = name.lower()
        if key in seen:
            add(name, 'unknown', 'duplicate', 'bytes', offset)
        seen.add(key)
        if field['type'] == 'timestamp':
            add(name, 'confirmed', 'utc', 'bytes', offset)
            click = key == 'clck'
            add(name, 'medium' if click else 'unknown', 'click' if click else 'event', 'benson', offset)
        elif field['type'] == 'map':
            add(name, 'confirmed', 'map', 'bytes', offset)
            for index, entry in enumerate(field['value']):
                if entry['key'] == 'app_id':
                    known = entry['app_name'] is not None
                    add(f'{name}[{index}].app_id', 'high' if known else 'unknown',
                        'app' if known else 'no_app', 'registry', offset)
        elif key in ('adid', 'brid'):
            add(name, 'low', 'ad' if key == 'adid' else 'browser', 'guide', offset)
        else:
            add(name, 'unknown', 'opaque', 'format', offset)
    if item['format'] == 'legacy':
        add('trailer', 'unknown', 'legacy', 'bytes', 0)
    elif not valid and item['trailer']['length']:
        add('trailer', 'unknown', 'remainder', 'bytes', item['trailer']['offset'])
    if item['aem'] is not None:
        add('AEM', 'unknown', 'aem', 'bytes')
    coverage = 'legacy_block' if item['format'] == 'legacy' else 'complete'
    if not valid or (item['aem'] is not None and 'length' not in item['aem']):
        coverage = 'partial'
    return {'completeness': coverage, 'claims': claims}


def confidence_lines(value, ru):
    def tr(key):
        return CONFIDENCE_TEXT[key][ru]

    yield tr('title')
    yield tr('coverage') + ': ' + tr(value['completeness'])
    yield tr('limit')
    for claim in value['claims']:
        subject = claim['subject']
        if subject == 'platform':
            subject = tr(subject)
        elif subject == 'trailer':
            subject = 'Остаток' if ru else 'Remainder'
        if 'offset' in claim:
            subject += ' @' + str(claim['offset'])
        yield f"  {subject} — {tr(claim['level'])}. {tr(claim['evidence'])} [{tr(claim['source'])}]"


def decode_token(token):
    if len(token)>65536: raise ValueError('Token too long')
    header=token[:2]
    if header not in ('Iw','PA'): raise ValueError('Unknown header; Base64 is case-sensitive')
    payload, sep, suffix=token[2:].partition('_aem_')
    data=b64(payload); pos=0; fields=[]; warnings=[]; aem=None
    def take(n):
        nonlocal pos
        if pos+n>len(data): raise ValueError('Truncated field')
        b=data[pos:pos+n]; pos+=n; return b
    def lp(): return display(take(take(1)[0]))
    while pos<len(data) and data[pos]!=1:
        start=pos
        try:
            raw = take(4)
            name = display(raw)
            kind=TYPES.get(name.lower()) if name.lower() in TIMES else TYPES.get(name)
            if kind is None:
                label = repr(name) if len(name) == 4 and name.isalnum() else '0x' + raw.hex()
                raise ValueError('Unknown field: ' + label)
            if kind=='map':
                value=[]
                while True:
                    n=take(1)[0]
                    if not n: break
                    key=display(take(n)); val=lp(); entry={'key':key,'value':val}
                    if key=='app_id': entry['app_name']=APPS.get(val)
                    value.append(entry)
            elif kind=='string': value=lp()
            else:
                value=int.from_bytes(take({'timestamp':4,'u32':4,'u64':8,'u8':1}[kind]),'big')
                if kind=='u64': value=str(value)
                if kind=='timestamp':
                    value={'raw':value,'unix':EPOCH+value,'utc':datetime.fromtimestamp(EPOCH+value,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'meaning':'estimated click time' if name.lower()=='clck' else 'event meaning unknown'}
            fields.append({'name':name,'type':kind,'offset':start,'value':value,'hex':data[start:pos].hex()})
        except (ValueError, UnicodeError) as exc:
            pos=start; warnings.append(str(exc)); break
    tail=data[pos:]; versions=TRAILERS[header]
    valid=len(tail)>=2 and tail[0]==1 and versions.get(tail[1])==len(tail) and not warnings
    if not valid: warnings.append('Unknown or truncated trailer; partial results only')
    if sep:
        try:
            b=b64(suffix); aem={'token':suffix,'length':len(b),'hex':b.hex()}
            if len(b) not in (16,66): warnings.append('Unusual AEM length')
        except ValueError as exc: warnings.append('AEM: '+str(exc)); aem={'token':suffix}
    return {'token':token,'platform':'Facebook' if header=='Iw' else 'Instagram','header':header,'format':('modern' if fields else 'legacy') if valid else 'unknown/partial','epoch':EPOCH,'fields':fields,'payload_hex':data.hex(),'trailer':{'offset':pos,'length':len(tail),'hex':tail.hex(),'version':tail[1] if valid else None},'aem':aem,'structure_valid':valid,'authenticity_verified':False,'warnings':warnings}

def decode_url(url):
    try:
        p = urlsplit(url.strip())
        _ = p.port  # urlsplit validates the range on access.
    except ValueError:
        raise ValueError('Expected a full HTTP(S) URL') from None
    if re.search(r'[\s\\]', p.netloc):
        raise ValueError('Expected a full HTTP(S) URL')
    if p.scheme not in ('http','https') or not p.hostname: raise ValueError('Expected a full HTTP(S) URL')
    tokens=parse_qs(p.query,keep_blank_values=True).get('fbclid',[])
    if not tokens: raise ValueError('No fbclid query parameter')
    results=[]
    for t in tokens:
        try: results.append(decode_token(t))
        except ValueError as exc: results.append({'token':t,'error':str(exc)})
    return {'url':url.strip(),'results':results}

BUNDLED_LICENSE = """FBCLID Decoder
Copyright 2026 bormaxi8080

The decoding approach, field registry and application ID mappings are based
on research by Ryan Benson and the Unfurl Facebook parser:
https://hindsig.ht/blog/decoding-facebook-fbclid/
https://github.com/RyanDFIR/unfurl/blob/9e819815ab624aacd5e592cc5862c3cf48ab2d53/unfurl/parsers/parse_facebook.py

Upstream parser: Copyright 2026 Ryan Benson, licensed under Apache-2.0.
These standalone implementations are independent of and are not endorsed by
Meta or the Unfurl project.

Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
"""


def redact(report):
    def summary(item):
        if 'error' in item:
            return {'error': 'Invalid input'}
        return {**{k: item[k] for k in ('platform', 'format', 'structure_valid')},
                'field_count': len(item['fields']), 'warning_count': len(item['warnings'])}
    return {'redacted': True, 'results': [summary(item) for item in report['results']]}


@contextmanager
def report_file(path):
    # Replace the directory entry, never follow an existing output symlink.
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)),
                                     mode='wb', delete=False) as temp:
        try:
            yield temp
            temp.close()
            os.replace(temp.name, path)
        finally:
            if os.path.exists(temp.name):
                os.unlink(temp.name)


def save_report(path, text):
    with report_file(path) as output:
        output.write((text + '\n').encode('utf-8'))


SUMMARY = ('platform', 'format', 'structure_valid', 'field_count', 'warning_count')
FULL = SUMMARY + ('url', 'token', 'fields', 'warnings', 'trailer', 'aem', 'header', 'epoch',
                  'payload_hex', 'authenticity_verified', 'app_ids', 'timestamps', 'diagnostic')
BASIS = ('Parsed: fields and offsets. Derived: UTC = 1704140976 + raw seconds. '
         'Inferred: platform from header, app from static registry, clck as possible click. '
         'Authenticity and identity are unverified.')


def batch_urls(path):
    with open(path, encoding='utf-8-sig', newline='') as source:
        if path.lower().endswith('.csv'):
            reader = csv.DictReader(source)
            if 'url' not in (reader.fieldnames or []):
                raise ValueError('CSV requires a url column')
            for row in reader:
                yield row['url'] or ''
        else:
            for line in source:
                yield line.strip()


ROW_METADATA = ('row', 'token_index', 'status', 'error', 'version', 'utc', 'redacted', 'basis')


def matches_result(item, result=None, platform=None, token_format=None):
    # Match the web filters before redaction or column selection.
    if platform and item.get('platform', '').lower() != platform:
        return False
    if token_format and item.get('format') != token_format:
        return False
    if result == 'error':
        return 'error' in item
    if result == 'warning':
        return bool(item.get('warnings'))
    if result == 'recognized':
        return bool(item.get('structure_valid'))
    if result == 'clean':
        return bool(item.get('structure_valid')) and not item.get('warnings')
    return result is None


def select_results(report, filters):
    # Retain input positions and compute the exit status over the entire input.
    selected = []
    ok = True
    for index, item in enumerate(report['results'], 1):
        if not item.get('structure_valid') or item.get('warnings'):
            ok = False
        if matches_result(item, **filters):
            selected.append((index, item))
    return selected, ok


def analysis(urls, columns, redacted, *, filters=None):
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    rows = []
    ok = True
    number = 0
    for number, url in enumerate(urls, 1):
        try:
            report = decode_url(url)
        except ValueError:
            report = {'results': [{'error': 'Invalid URL'}]}
        selected, valid = select_results(report, filters or {})
        ok &= valid
        if not selected:
            continue
        # A URL with several fbclid parameters could disclose excluded tokens.
        source_url = url if len(selected) == len(report['results']) else ''
        safe = redact(report)['results']
        for index, item in selected:
            summary = safe[index - 1]
            status = 'error' if 'error' in item else 'partial' if item['warnings'] else 'ok'
            source = summary
            if not redacted:
                fields = item.get('fields', [])
                source = {**item, **summary, 'url': source_url, 'diagnostic': item.get('error'),
                          'app_ids': [entry for f in fields if f['type'] == 'map'
                                      for entry in f['value'] if entry['key'] == 'app_id'],
                          'timestamps': [f for f in fields if f['type'] == 'timestamp']}
            rows.append(dict(row=number, token_index=index, status=status,
                             error=summary.get('error'), version=VERSION, utc=stamp,
                             redacted=redacted, basis=BASIS,
                             **{key: source.get(key) for key in columns}))
    if not number:
        raise ValueError('Empty input')
    return rows, ok


def serialize(rows, fmt, columns=()):
    if fmt == 'json':
        return json.dumps(rows, ensure_ascii=False, indent=2)
    keys = list(rows[0]) if rows else list(dict.fromkeys((*ROW_METADATA, *columns)))
    def cell(value):
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if fmt == 'csv':
        out = io.StringIO(newline='')
        writer = csv.writer(out, lineterminator='\r\n')
        writer.writerow(keys)
        for row in rows:
            values = [cell(row[k]) for k in keys]
            writer.writerow(["'" + v if v.lstrip().startswith(('=', '+', '-', '@')) else v
                             for v in values])
        return out.getvalue().removesuffix('\r\n')

    def markdown(value):
        return ''.join(c if c.isalnum() or c in ' .,' else f'&#{ord(c)};' for c in cell(value))
    lines = [' | '.join(keys), ' | '.join(['---'] * len(keys))]
    lines.extend(' | '.join(markdown(row[k]) for k in keys) for row in rows)
    return '\n'.join(lines)


RU_DESCRIPTION = """Автономный анализ FBCLID для Python 3.10 и новее. Основан на исследовании
Райана Бенсона и справочнике RyanDFIR/Unfurl (Apache-2.0). Сетевые запросы не выполняются.
Используйте только свои данные или материалы, которые вы вправе исследовать.
Разбор не подтверждает подлинность токена, личность или факт перехода.
Проект не связан с Meta, Facebook и Instagram."""

RU_ERRORS = {
    'Expected a full HTTP(S) URL': 'Введите полную ссылку HTTP или HTTPS',
    'No fbclid query parameter': 'В ссылке нет параметра fbclid',
    'Invalid unpadded Base64URL': 'Некорректная строка Base64URL без дополнения',
    'Token too long': 'Токен слишком длинный',
    'Unknown header; Base64 is case-sensitive': 'Неизвестный заголовок. Проверьте регистр символов Base64',
    'Truncated field': 'Неполное поле',
    'Unknown or truncated trailer; partial results only':
        'Неизвестный или неполный завершающий блок. Результат частичный',
    'Unusual AEM length': 'Необычная длина AEM',
    'CSV requires a url column': 'В CSV нужен столбец url',
    'Empty input': 'Во входном файле нет записей',
}

RU_LABELS = {
    'token': 'Токен', 'platform': 'Платформа', 'header': 'Заголовок',
    'format': 'Формат', 'epoch': 'Начало отсчёта', 'payload_hex': 'Данные HEX',
    'trailer': 'Завершающий блок', 'aem': 'AEM', 'structure_valid': 'Структура распознана',
    'authenticity_verified': 'Подлинность подтверждена', 'warnings': 'Предупреждения',
    'error': 'Ошибка', 'raw': 'Исходное значение', 'unix': 'Unix', 'utc': 'UTC',
    'meaning': 'Интерпретация', 'key': 'Ключ', 'value': 'Значение', 'app_name': 'Приложение',
    'offset': 'Смещение', 'length': 'Длина', 'hex': 'HEX', 'version': 'Версия',
    'timestamp': 'Время', 'map': 'Пары ключей и значений', 'string': 'Строка',
}


def ru_diagnostic(message):
    if message.startswith('AEM: '):
        return 'AEM: ' + ru_diagnostic(message[5:])
    if message.startswith('Unknown field: '):
        return 'Неизвестное поле: ' + message.removeprefix('Unknown field: ')
    if message.startswith("'ascii' codec"):
        return 'Имя поля содержит символы вне ASCII'
    return RU_ERRORS.get(message, 'Некорректные входные данные')


def ru_failure(exc):
    if isinstance(exc, EOFError):
        return 'Ввод завершён до получения ссылки'
    if isinstance(exc, UnicodeDecodeError):
        return 'Проверьте кодировку входных данных. Требуется UTF-8'
    if isinstance(exc, csv.Error):
        return 'Не удалось прочитать CSV. Проверьте формат и размер полей'
    if isinstance(exc, OSError):
        reason = {FileNotFoundError: 'Файл или каталог не найден',
                  PermissionError: 'Доступ к файлу запрещён',
                  IsADirectoryError: 'Вместо файла указан каталог',
                  NotADirectoryError: 'Неверный путь к каталогу'}
        return reason.get(type(exc), 'Ошибка чтения или записи файла') + f' ({exc.errno})'
    return ru_diagnostic(str(exc))


def ru_value(key, value):
    """Render only known metadata. Never translate user-supplied field values."""
    if key == 'error':
        return ru_diagnostic(value)
    if key == 'warnings':
        return ' • '.join(map(ru_diagnostic, value)) or 'нет'
    if key == 'format':
        return {'modern': 'современный', 'legacy': 'старый',
                'unknown/partial': 'неизвестный или неполный'}[value]
    if key == 'meaning':
        return 'предполагаемое время перехода' if value == 'estimated click time' else 'событие неизвестно'
    if isinstance(value, dict):
        return ', '.join(f'{RU_LABELS.get(k, k)}: {ru_value(k, v)}' for k, v in value.items())
    if isinstance(value, list):
        return ' • '.join(ru_value('', entry) for entry in value) or '—'
    if isinstance(value, bool):
        return 'да' if value else 'нет'
    if value is None:
        return '—'
    return json.dumps(value, ensure_ascii=False)


def human_report(result, ru):
    def display_value(key, value):
        return ru_value(key, value) if ru else json.dumps(value, ensure_ascii=False)

    labels = RU_LABELS if ru else {}
    if not result['results']:
        return 'Нет совпадений.' if ru else 'No matches.'
    lines = ['URL: ' + result['url']] if result['url'] else []
    for record in result['results']:
        lines.append('\n--- FBCLID ---')
        for key, value in record.items():
            if key == 'timeline':
                lines.extend(timeline_lines(value, ru))
            elif key == 'confidence':
                lines.extend(confidence_lines(value, ru))
            elif key == 'diagnostic_codes':
                lines.append(('Диагностика' if ru else 'Diagnostics') + ':')
                for code in value:
                    lines.append(f'  {code} — {DIAGNOSTICS[code][ru]}')
                if not value:
                    lines.append('  Нет замечаний' if ru else '  No issues detected')
            elif key == 'fields':
                for field in value:
                    kind = labels.get(field['type'], field['type'])
                    text = display_value('', field['value'])
                    lines.append(f"  @{field['offset']:04x} {field['name']} ({kind}): {text}")
            else:
                lines.append(f'{labels.get(key, key)}: {display_value(key, value)}')
    return '\n'.join(lines)


class RussianFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix='Использование: ')


class RussianParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse produces its own diagnostics before application validation.
        # Keep the option name, without echoing potentially sensitive arguments.
        if not re.match('[А-ЯЁ]', message):
            option = re.search(r'(?<!\S)(--?[a-zA-Z][\w-]*)', message)
            name = option[1] if option else ''
            if 'expected one argument' in message:
                message = f'Укажите значение параметра {name}'
            elif name == '--format':
                message = 'Для --format выберите json, csv, markdown, png, pdf или zip'
            elif name == '--order':
                message = 'Для --order укажите список и порядок элементов через запятую'
            elif name == '--on-conflict':
                message = 'Для --on-conflict выберите skip, rename, merge, replace или error'
            elif name == '--lang':
                message = 'Для --lang выберите en или ru'
            else:
                message = f'Неизвестный или неверный аргумент {name}'.rstrip()
        self.print_usage(sys.stderr)
        self.exit(2, f'{self.prog}: ошибка: {message}\n')


def language_hint(argv):
    # Select the help language even for "--help --lang ru" and syntax errors.
    language = 'en'
    for i, arg in enumerate(argv):
        if arg == '--':
            break
        if arg == '--lang' and i+1 < len(argv):
            language = argv[i+1]
        elif arg.startswith('--lang='):
            language = arg.partition('=')[2]
    return language


PAGE_ROWS = 20
WIDTH = 1440
BG, PANEL, BADGE = '101719', '172124', '23372D'
PAPER, LIME, MUTED, RULE, AMBER = 'F0F5F3', 'C1F583', 'B6C8C8', '36494B', 'FFBF82'
HEADINGS = {
    'platform': ('Platform', 'Платформа', 254),
    'format': ('Format', 'Формат', 278),
    'structure_valid': ('Recognized', 'Распознано', 226),
    'field_count': ('Fields', 'Поля', 130),
    'warning_count': ('Warnings', 'Предупр.', 166),
}


class ReportError(Exception):
    """Localized export diagnostic, never derived from source data."""


def page_selection(spec, total, ru):
    if spec in ('all', 'odd', 'even'):
        return range(2 if spec == 'even' else 1, total + 1, 1 if spec == 'all' else 2)
    chosen = set()
    for part in spec.split(','):
        match = re.fullmatch(r'([0-9]{1,10})(?:\s*[-–—−]\s*([0-9]{1,10}))?', part.strip())
        if match:
            first, last = int(match[1]), int(match[2] or match[1])
            if 1 <= first <= last <= total:
                chosen.update(range(first, last + 1))
                continue
        raise ReportError(f'Укажите страницы от 1 до {total} по возрастанию внутри диапазона.'
                          if ru else f'Use pages 1 to {total} and ascending ranges.')
    return sorted(chosen)


class Artwork:
    def __init__(self):
        data = zlib.decompress(base64.b85decode(REPORT_ART))
        offset = 288 * 60 * 3
        self.logo = data[:offset]
        self.glyphs = {}
        header = struct.Struct('>BHbbBBB')
        while offset < len(data):
            size, code, x, y, w, h, advance = header.unpack_from(data, offset)
            offset += header.size
            self.glyphs[size, chr(code)] = (x, y, w, h, advance, data[offset:offset+w*h])
            offset += w*h
        self.palette = {}

    def colors(self, fg, bg):
        if (fg, bg) not in self.palette:
            channels = zip(bytes.fromhex(fg), bytes.fromhex(bg))
            self.palette[fg, bg] = [bytes((a*i+b*(255-i)+127)//255 for i in range(256))
                                    for a, b in channels]
        return self.palette[fg, bg]


class ReportPage:
    """Opaque RGB canvas. The same text positions supply the PDF search layer."""
    def __init__(self, art, height):
        self.art = art
        self.height = height
        self.rgb = bytearray.fromhex(BG) * (WIDTH * height)
        self.labels = []
        self.blit(72, 50, 288, 60, art.logo)
        self.labels.append(('OSINTech', 135, 96, 44, 198))

    def blit(self, x, y, w, h, data):
        stride = w*3
        for i in range(h):
            start = ((y+i)*WIDTH+x)*3
            self.rgb[start:start+stride] = data[i*stride:(i+1)*stride]

    def box(self, x, y, w, h, color, radius=0):
        line = bytes.fromhex(color)*w
        for i in range(h):
            d = max(0, radius-min(i, h-1-i)-0.5)
            inset = round(radius-(radius**2-d**2)**0.5)
            start = ((y+i)*WIDTH+x+inset)*3
            size = (w-2*inset)*3
            self.rgb[start:start+size] = line[:size]

    def text(self, value, x, y, size, fg=PAPER, bg=BG, limit=1280, align='left'):
        label = str(value)
        glyphs = [self.art.glyphs[size, char] for char in label]
        width = sum(g[4] for g in glyphs)
        scale = min(1, limit/width)
        span = round(width*scale)
        x -= span if align == 'right' else span//2 if align == 'center' else 0
        self.labels.append((label, x, y, size, span))
        colors = self.art.colors(fg, bg)
        cursor = 0
        for left, top, w, h, advance, mask in glyphs:
            if h and w:
                if scale < 1:
                    new = max(1, round(w*scale))
                    mask = bytes(mask[j*w+i*w//new] for j in range(h) for i in range(new))
                    w = new
                pixels = bytearray(3*w*h)
                for channel, palette in enumerate(colors):
                    pixels[channel::3] = mask.translate(palette)
                self.blit(x+round((cursor+left)*scale), y+top, w, h, pixels)
            cursor += advance

    def png(self):
        def chunk(kind, data):
            return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind+data))
        header = struct.pack('>IIBBBBB', WIDTH, self.height, 8, 2, 0, 0, 0)
        stride = WIDTH*3
        scanlines = b''.join(b'\0'+self.rgb[i:i+stride] for i in range(0, len(self.rgb), stride))
        return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) +
                chunk(b'IDAT', zlib.compress(scanlines)) + chunk(b'IEND', b''))


def report_page(art, rows, number, keys, ru, filtered):
    start = (number-1)*PAGE_ROWS
    group = rows[start:start+PAGE_ROWS]
    single = len(rows) == 1 and not filtered
    height = 810 if single else 504+len(group)*76
    page = ReportPage(art, height)
    box, text = page.box, page.text
    box(1056, 48, 312, 62, BADGE, 31)
    box(1087, 64, 20, 24, LIME, 10)
    box(1090, 67, 14, 18, BADGE, 7)
    box(1084, 76, 26, 19, LIME, 4)
    text('ОБЕЗЛИЧЕНО' if ru else 'REDACTED', 1231, 87, 24, LIME, BADGE, 204, 'center')
    box(72, 152, 1296, 2, RULE)
    text('Разбор FBCLID' if ru else 'FBCLID Decoder', 72, 248, 60)
    error = 'Ошибка' if ru else 'Error'
    formats = {'modern': ('Modern', 'Современный'), 'legacy': ('Legacy', 'Старый'),
               'unknown/partial': ('Partial', 'Частичный')}

    def cell(row, key):
        value = row.get(key)
        if key == 'structure_valid':
            if row['error']:
                return error, AMBER
            return (('Нет', 'Да') if ru else ('No', 'Yes'))[value], LIME if value else AMBER
        if value is None:
            return '—', PAPER
        if key == 'format':
            return formats[value][ru], PAPER
        return value, AMBER if key == 'warning_count' and value else PAPER

    if single:
        row = group[0]
        box(72, 300, 1296, 350, PANEL, 28)
        if tuple(keys) == SUMMARY:
            box(112, 342, 6, 50, AMBER if row['error'] else LIME, 3)
            title = ('Ошибка входных данных' if ru else 'Invalid input') if row['error'] else row['platform']
            text(title, 146, 385, 44, PAPER, PANEL, 675)
            fmt = '—' if row['error'] else cell(row, 'format')[0]+(' формат' if ru else ' format')
            text(fmt, 1324, 380, 27, MUTED, PANEL, 490, 'right')
            box(112, 435, 1216, 2, RULE)
            for key, x, limit in zip(SUMMARY[2:], (112, 588, 958), (410, 320, 342)):
                if x > 112:
                    box(x-42, 478, 2, 128, RULE)
                name = {'structure_valid': ('Structure recognized', 'Структура распознана'),
                        'warning_count': ('Warnings', 'Предупреждения')}.get(key, HEADINGS[key])
                text(name[ru], x, 504, 27, MUTED, PANEL, limit)
                value, color = cell(row, key)
                text(value, x, 599, 60, color, PANEL, limit)
        else:
            if row['error']:
                text('Ошибка входных данных' if ru else 'Invalid input', 72, 285, 24, AMBER)
            across = 3 if len(keys) == 5 else 2
            width = 1296 // across
            for col in range(1, min(across, len(keys))):
                box(72+col*width, 332, 2, 142 if len(keys) > across and col >= len(keys)-across else 286, RULE)
            if len(keys) > 2:
                box(112, 474, 1216, 2, RULE)
            labels = [('Platform','Платформа'), ('Token format','Формат токена'),
                      ('Structure recognized','Структура распознана'), ('Field count','Число полей'),
                      ('Warning count','Число предупреждений')]
            for i, key in enumerate(keys):
                x, y = 112+i%across*width, 430 if len(keys)<=2 else 360+i//across*175
                text(labels[SUMMARY.index(key)][ru], x, y, 27, MUTED, PANEL, width-80)
                value, color = cell(row, key)
                text(value, x, y+72, 44, color, PANEL, width-80)
    else:
        text(('Результатов: ' if ru else 'Results: ')+str(len(rows)), 1368, 242, 27, MUTED, BG, 480, 'right')
        headings = [('Row / token', 'Запись / токен', 242)] + [HEADINGS[k] for k in keys]
        extra = (1296-sum(h[2] for h in headings))/len(headings)
        def cells(items, y, bg, size):
            x = 96
            for (value, color), heading in zip(items, headings):
                width = heading[2]+extra
                text(value, round(x), y, size, color, bg, round(width)-26)
                x += width
        box(72, 294, 1296, 70, BADGE, 12)
        cells([(h[ru], LIME) for h in headings], 338, BADGE, 24)
        for i, row in enumerate(group):
            y = 370+76*i
            bg = BG if i%2 else PANEL
            box(72, y, 1296, 76, bg, 8)
            index = f"{row['row']} / {row['token_index']}"
            show_error = row['error'] and 'structure_valid' not in keys
            first = (index+' · '+error, AMBER) if show_error else (index, MUTED)
            cells([first]+[cell(row, key) for key in keys], y+49, bg, 27)
    box(72, height-98, 1296, 2, RULE)
    text('Подлинность токенов не проверялась' if ru else 'Token authenticity has not been verified',
         72, height-42, 27, MUTED, BG, 700)
    total = (len(rows)+PAGE_ROWS-1)//PAGE_ROWS
    part = f'   ·   {number} / {total}' if total>1 else ''
    text('FBCLID Decoder   v'+VERSION+part, 1368, height-42, 27, MUTED, BG, 550, 'right')
    return page


def write_pdf(output, pages, render, art, ru):
    """Write each image immediately; retain only offsets and the shared character map."""
    offsets = [0]
    glyphs = {' ': 32}
    # ZIP member streams do not implement tell(). Count PDF bytes as we write.
    position = 0

    def write(value):
        nonlocal position
        position += output.write(value.encode('ascii') if isinstance(value, str) else value)

    def obj(dictionary, stream=None):
        offsets.append(position)
        write(f'{len(offsets)-1} 0 obj\n<< {dictionary}')
        if stream is not None:
            write(f' /Length {len(stream)} >>\nstream\n')
            write(stream)
            write('\nendstream')
        else:
            write(' >>')
        write('\nendobj\n')

    def advance(char):
        return round(art.glyphs[27, char][4]*1000/27)

    write(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    lang = 'ru-RU' if ru else 'en-US'
    obj(f'/Type /Catalog /Pages 2 0 R /Lang ({lang})')
    kids = ' '.join(f'{3+i*3} 0 R' for i in range(len(pages)))
    obj(f'/Type /Pages /Count {len(pages)} /Kids [{kids}]')
    font = 3+len(pages)*3
    for number in pages:
        page = render(number)
        scale = 595/WIDTH
        height = f'{page.height*scale:.3f}'
        index = len(offsets)
        obj(f'/Type /Page /Parent 2 0 R /MediaBox [0 0 595 {height}] /Contents {index+1} 0 R '
            f'/Resources << /Font << /F1 {font} 0 R >> /XObject << /Im0 {index+2} 0 R >> >>')
        commands = [f'q 595 0 0 {height} 0 0 cm /Im0 Do Q',
                    f'q {scale:.8f} 0 0 {scale:.8f} 0 0 cm BT 3 Tr /F1 1 Tf']
        for label, x, y, size, width in page.labels:
            codes = bytes(glyphs.setdefault(c, len(glyphs)+32) for c in label)
            stretch = width*1000/sum(map(advance, label))
            commands.append(f'{stretch:.5f} 0 0 {size} {x} {page.height-y} Tm <{codes.hex()}> Tj')
        commands.append('ET Q')
        obj('', '\n'.join(commands).encode('ascii'))
        obj(f'/Type /XObject /Subtype /Image /Width {WIDTH} /Height {page.height} '
            '/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode', zlib.compress(page.rgb))

    # Like the web PDF, the canvas supplies the visible text. Empty Type 3
    # glyphs provide selection widths and ToUnicode provides copy/search text.
    widths = ' '.join(str(advance(c)) for c in glyphs)
    names = ' '.join(f'/g{n}' for n in glyphs.values())
    procs = ' '.join(f'/g{n} {font+2+i} 0 R' for i, n in enumerate(glyphs.values()))
    obj('/Type /Font /Subtype /Type3 /FontBBox [0 -200 1200 800] '
        f'/FontMatrix [0.001 0 0 0.001 0 0] /FirstChar 32 /LastChar {31+len(glyphs)} '
        f'/Widths [{widths}] /CharProcs << {procs} >> /Encoding << /Type /Encoding '
        f'/Differences [32 {names}] >> /ToUnicode {font+1} 0 R')
    cmap = ['/CIDInit /ProcSet findresource begin', '12 dict begin', 'begincmap',
            '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
            '/CMapName /ReportText def', '/CMapType 2 def', '1 begincodespacerange',
            '<00> <ff>', 'endcodespacerange']
    mapping = [f'<{n:02x}> <{ord(c):04x}>' for c, n in glyphs.items()]
    for start in range(0, len(mapping), 100):
        block = mapping[start:start+100]
        cmap.extend([f'{len(block)} beginbfchar', *block, 'endbfchar'])
    cmap.extend(['endcmap', 'CMapName currentdict /CMap defineresource pop', 'end', 'end'])
    obj('', '\n'.join(cmap).encode('ascii'))
    for char in glyphs:
        obj('', f'{advance(char)} 0 d0\n'.encode('ascii'))
    xref = position
    write(f'xref\n0 {len(offsets)}\n0000000000 65535 f \n')
    for offset in offsets[1:]:
        write(f'{offset:010d} 00000 n \n')
    write(f'trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n')


VISUAL_FORMATS = ('png', 'pdf', 'zip')
REPORT_FORMATS = ('json', 'csv', 'markdown') + VISUAL_FORMATS


DETAIL_LABELS = {
    'url': ('Source URL', 'Исходная ссылка'), 'token': ('Token', 'Токен'),
    'fields': ('Decoded fields', 'Значения полей'), 'warnings': ('Warnings', 'Предупреждения'),
    'trailer': ('Trailer', 'Завершающий блок'), 'aem': ('AEM', 'AEM'),
    'header': ('Header', 'Заголовок'), 'epoch': ('Epoch', 'Начало отсчёта'),
    'payload_hex': ('Payload HEX', 'Данные HEX'), 'authenticity_verified': ('Verified', 'Подлинность проверена'),
    'app_ids': ('App IDs', 'Идентификаторы приложений'), 'timestamps': ('Timestamps', 'Метки времени'),
    'diagnostic': ('Diagnostic', 'Диагностика')
}


def detail_pages(rows, keys, ru):
    """One token per card, continued on as many sheets as necessary."""
    pages = []
    for index, row in enumerate(rows):
        lines = []
        for key in keys:
            value = row[key]
            label = (HEADINGS.get(key) or DETAIL_LABELS[key])[ru]
            raw = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(',', ':'))
            # Use reversible escapes for controls and characters outside the offline font.
            raw = re.sub(r'[^ -~А-Яа-яЁё]', lambda m: json.dumps(m[0])[1:-1], raw)
            line = label + ': ' + (raw or '""')
            lines.extend(line[i:i+78] for i in range(0, len(line), 78))
        pages.extend((index, lines[i:i+44]) for i in range(0, len(lines), 44))
    return pages


def detail_page(art, rows, details, number, ru):
    index, lines = details[number-1]
    row = rows[index]
    height = max(810, 440+len(lines)*38)
    page = ReportPage(art, height)
    page.box(72, 152, 1296, 2, RULE)
    page.text('КОНФИДЕНЦИАЛЬНО' if ru else 'CONFIDENTIAL', 1368, 89, 24, AMBER, BG, 600, 'right')
    title = 'Запись / токен' if ru else 'Record / token'
    status = {'ok': 'Готово', 'error': 'Ошибка', 'partial': 'Частично'}[row['status']] if ru else row['status']
    page.text(f"{title}   {row['row']} / {row['token_index']}   ·   {status}", 72, 224, 24, LIME)
    page.box(72, 258, 1296, 38*len(lines)+40, PANEL, 16)
    for i, line in enumerate(lines):
        page.text(line, 96, 304+i*38, 27, PAPER, PANEL, 1248)
    page.text('Подлинность токенов не проверялась' if ru else 'Token authenticity has not been verified',
              72, height-42, 27, MUTED, BG, 700)
    page.text(f'FBCLID Decoder   v{VERSION}   ·   {number} / {len(details)}',
              1368, height-42, 27, MUTED, BG, 550, 'right')
    return page


def write_archive(output, formats, rows, keys, pages, total, render, art, ru, details):
    prefix = 'fbclid-confidential' if details else 'fbclid-redacted'
    table = None
    with zipfile.ZipFile(output, 'w') as archive:
        for fmt in formats:
            if fmt == 'png':
                for number in pages:
                    suffix = f'-{number}-of-{total}' if total > 1 else ''
                    info = zipfile.ZipInfo(prefix+suffix+'.png')
                    archive.writestr(info, render(number).png())
            elif fmt == 'pdf':
                with archive.open(zipfile.ZipInfo(prefix+'.pdf'), 'w', force_zip64=True) as pdf:
                    write_pdf(pdf, pages, render, art, ru)
            else:
                if table is None:
                    # Match the web archive. Exclude analysis time and free-form metadata.
                    fields = ('row', 'token_index', 'status', 'error', 'version', 'redacted', *keys)
                    if details:
                        indices = dict.fromkeys(details[number-1][0] for number in pages)
                        selected = (rows[i] for i in indices)
                    else:
                        selected = (row for number in pages for row in rows[(number-1)*PAGE_ROWS:number*PAGE_ROWS])
                    table = [{key: row[key] for key in fields} for row in selected]
                extension = 'md' if fmt == 'markdown' else fmt
                info = zipfile.ZipInfo(prefix+'.'+extension)
                archive.writestr(info, serialize(table, fmt)+'\n', compress_type=zipfile.ZIP_DEFLATED)


def visual_report(output, rows, keys, fmt, spec, ru, filtered, *, first_png=False, zip_formats=('png',)):
    if not rows:
        raise ReportError('Нет совпадений. Файл не создан.' if ru else 'No matches. No file created.')
    details = None if rows[0]['redacted'] else detail_pages(rows, keys, ru)
    total = len(details) if details else (len(rows)+PAGE_ROWS-1)//PAGE_ROWS
    pages = page_selection(spec, total, ru)
    if not pages:
        raise ReportError('Нет выбранных страниц.' if ru else 'No pages selected.')
    if fmt == 'png' and len(pages) != 1 and not first_png:
        raise ReportError('Для PNG выберите одну страницу.' if ru else 'Select one page for PNG.')
    art = Artwork() if fmt != 'zip' or {'png', 'pdf'}.intersection(zip_formats) else None

    def render(number):
        if details:
            return detail_page(art, rows, details, number, ru)
        return report_page(art, rows, number, keys, ru, filtered)

    if fmt == 'png':
        output.write(render(pages[0]).png())
    elif fmt == 'zip':
        write_archive(output, zip_formats, rows, keys, pages, total, render, art, ru, details)
    else:
        write_pdf(output, pages, render, art, ru)


def output_paths(args):
    if not args.output:
        return {}
    if len(args.format) <= 1:
        return {args.format[0] if args.format else 'json': args.output}
    prefix = args.output
    if os.path.isdir(prefix):
        prefix = os.path.join(prefix, 'fbclid-report')
    return {fmt: prefix + ('.md' if fmt == 'markdown' else '.'+fmt) for fmt in args.format}


def export_formats(args, rows, columns, filtered, ru):
    # Redacted web profiles may specify different text and visual columns.
    multiple = len(args.format) > 1
    allowed = SUMMARY if args.redacted else FULL
    keys = [key for key in args.visual_columns if key in allowed]
    with ExitStack() as staged:
        for fmt, path in output_paths(args).items():
            if (multiple or fmt == 'zip') and args.input and os.path.exists(path) and os.path.samefile(path, args.input):
                raise ReportError('Выходной файл совпадает с входным. Измените путь вывода.'
                                  if ru else 'Output matches the input file. Choose a different output path.')
            if os.path.isdir(path):
                raise ReportError('Вместо выходного файла указан каталог.'
                                  if ru else 'An output file would replace a directory.')
            # Do not publish any temporary file until all formats have rendered.
            output = staged.enter_context(report_file(path))
            if fmt in VISUAL_FORMATS:
                spec = args.pages if args.pages is not None else ('1' if fmt == 'png' else 'all')
                visual_report(output, rows, keys, fmt, spec.strip().lower(), ru, filtered,
                              first_png=multiple, zip_formats=args.zip_formats)
            else:
                output.write((serialize(text_rows(rows, columns), fmt, columns) + '\n').encode('utf-8'))
            output.flush()


def text_rows(rows, columns):
    keys = (*ROW_METADATA, *columns)
    return [{key: row[key] for key in keys} for row in rows]


PROFILE_FILTERS = {
    'filterResult': ('', 'error', 'warning', 'recognized', 'clean'),
    'filterPlatform': ('', 'Facebook', 'Instagram'),
    'filterFormat': ('', 'modern', 'legacy', 'unknown/partial'),
}
TEXT_FORMATS = {'json': 'json', 'csv': 'csv', 'markdown': 'md'}
ZIP_FORMATS = {**TEXT_FORMATS, 'pdf': 'pdf', 'png': 'png'}


def validate_profile(profile):
    def selection(values, allowed):
        return (isinstance(values, list) and all(isinstance(v, str) and v in allowed for v in values)
                and len(values) == len(set(values)))

    if not isinstance(profile, dict):
        raise ValueError
    keys = {'schema', 'format', 'layout', 'fields', 'reportFields', 'zipFormats', 'filters'}
    legacy = profile.get('schema') == 'fbclid-export/v1'
    if not legacy:
        keys.add('redacted')
        if profile.get('schema') != 'fbclid-export/v2' or not isinstance(profile.get('redacted'), bool):
            raise ValueError
    filters = profile.get('filters')
    if (profile.keys() != keys or profile['format'] not in TEXT_FORMATS.values()
            or profile['layout'] not in ('standard', 'custom')
            or not selection(profile['fields'], FULL) or not selection(profile['reportFields'], SUMMARY)
            or not selection(profile['zipFormats'], ZIP_FORMATS.values())
            or not isinstance(filters, dict) or filters.keys() != PROFILE_FILTERS.keys()
            or any(filters[k] not in values for k, values in PROFILE_FILTERS.items())):
        raise ValueError
    if legacy:
        profile.update(schema='fbclid-export/v2', redacted=True)
    return profile


def load_profile(path, ru):
    """Accept only web settings. Neither input nor output paths can come from a profile."""
    try:
        with open(path, 'rb') as source:
            data = source.read(16385)
        if len(data) > 16384:
            raise ValueError
        profile = json.loads(data.decode('utf-8-sig'))
        return validate_profile(profile)
    except (OSError, ValueError, RecursionError):
        raise ReportError('Не удалось загрузить профиль. Нужен JSON-профиль FBCLID до 16 КБ.'
                          if ru else 'Cannot load profile. Use an FBCLID JSON profile up to 16 KB.') from None


def profile_store():
    base = os.environ.get('XDG_CONFIG_HOME') or (os.environ.get('APPDATA') if os.name == 'nt' else None)
    return os.path.join(base or os.path.expanduser('~/.config'), 'fbclid-decoder', 'profiles.json')


def profile_name(value, ru):
    name = unicodedata.normalize('NFC', value.strip())
    if (not name or len(name.encode('utf-16-le')) > 160 or
            re.search(r'[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]', name)):
        raise ReportError('Укажите имя профиля длиной до 80 символов.' if ru else
                          'Enter a profile name of up to 80 characters.')
    return name


COLLECTION_SCHEMA = 'fbclid-profiles/v1'


def validate_profiles(entries, ru):
    if not isinstance(entries, list):
        raise ValueError
    profiles = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {'name', 'profile'} or not isinstance(entry['name'], str):
            raise ValueError
        name = profile_name(entry['name'], ru)
        if name.lower() in profiles:
            raise ValueError
        profiles[name.lower()] = dict(name=name, profile=validate_profile(entry['profile']))
    return profiles


def read_profiles(ru):
    try:
        with open(profile_store(), encoding='utf-8') as source:
            entries = json.load(source)
        return validate_profiles(entries, ru)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError):
        raise ReportError('Не удалось прочитать список профилей. Проверьте файл profiles.json.'
                          if ru else 'Cannot read saved profiles. Check profiles.json.') from None


def load_collection(path, ru):
    try:
        with open(path, encoding='utf-8-sig') as source:
            data = json.load(source)
        if (not isinstance(data, dict) or data.keys() != {'schema', 'profiles'}
                or data['schema'] != COLLECTION_SCHEMA):
            raise ValueError
        return validate_profiles(data['profiles'], ru)
    except (OSError, ValueError, RecursionError, ReportError):
        raise ReportError('Не удалось загрузить набор профилей. Проверьте JSON и уникальность имён.'
                          if ru else 'Cannot load profile collection. Check JSON and unique names.') from None


def find_profile(profiles, name, ru):
    entry = profiles.get(profile_name(name, ru).lower())
    if not entry:
        raise ReportError('Профиль не найден. Проверьте --list-profiles.' if ru else
                          'Profile not found. Check --list-profiles.')
    return entry


def select_profiles(profiles, names, ru):
    if not names:
        return profiles
    selected = {profile_name(name, ru).lower() for name in names}
    if not selected.issubset(profiles):
        raise ReportError('Не все выбранные профили найдены.' if ru else 'Some selected profiles were not found.')
    return {key: entry for key, entry in profiles.items() if key in selected}


def copy_name(name, reserved):
    # Match the browser's 80 UTF-16 code units without splitting a surrogate pair.
    number = 2
    while True:
        suffix = f' ({number})'
        limit = 2 * (80 - len(suffix))
        base = name.encode('utf-16-le')[:limit].decode('utf-16-le', errors='ignore').rstrip()
        candidate = unicodedata.normalize('NFC', base + suffix)
        if candidate.lower() not in reserved:
            return candidate
        number += 1


CONFLICT_ACTIONS = {
    'skip': ('Skip', 'Пропустить'), 'rename': ('Keep both', 'Сохранить обе версии'),
    'merge': ('Merge', 'Объединить'),
    'replace': ('Replace', 'Заменить'), 'error': ('Cancel import', 'Отменить импорт'),
}


MERGE_SETTINGS = {
    'redacted': ('Redaction', 'Обезличивание'), 'format': ('Format', 'Формат'),
    'layout': ('Layout', 'Состав отчёта'), 'fields': ('Fields', 'Поля'),
    'reportFields': ('Redacted report fields', 'Поля обезличенного отчёта'),
    'zipFormats': ('ZIP formats', 'Форматы ZIP'), 'filterResult': ('Result', 'Результат'),
    'filterPlatform': ('Platform', 'Платформа'), 'filterFormat': ('Token format', 'Формат токена'),
}


def profile_changes(saved, incoming, ru):
    values = {
        True: ('On', 'Вкл.'), False: ('Off', 'Выкл.'), '': ('Any', 'Любой'),
        'standard': ('Standard', 'Стандартный'), 'custom': ('Custom', 'Выбранные поля'),
        'error': ('Errors', 'Ошибки'), 'warning': ('Warnings', 'Предупреждения'),
        'recognized': ('Recognized', 'Распознано'), 'clean': ('Clean', 'Без предупреждений'),
        'modern': ('Modern', 'Современный'), 'legacy': ('Legacy', 'Старый'),
        'unknown/partial': ('Unknown/partial', 'Неизвестный/частичный'),
    }

    def display(value):
        if isinstance(value, list):
            return ', '.join(value) or '—'
        return values.get(value, (value, value))[ru]

    before = {**saved, **saved['filters']}
    after = {**incoming, **incoming['filters']}
    return {key: f'{label[ru]}: {display(before[key])} → {display(after[key])}'
            for key, label in MERGE_SETTINGS.items() if before[key] != after[key]}


PROFILE_LISTS = {'fields': FULL, 'reportFields': SUMMARY, 'zipFormats': tuple(ZIP_FORMATS.values())}


def default_order(key, selected):
    return [item for item in PROFILE_LISTS[key] if item in selected]


def merge_selection(source, saved, incoming, ru):
    # Follow the browser order, including items present in both profiles only once.
    available = dict.fromkeys(saved + incoming)
    items = [] if source == 'none' else [item.strip() for item in source.split(',')]
    selected = set(items)
    if len(items) != len(selected) or not selected.issubset(available):
        raise ReportError('Для --merge-setting укажите уникальные элементы из этих двух списков или none.'
                          if ru else 'For --merge-setting choose unique items from the two lists or none.')
    return [item for item in available if item in selected]


def merge_settings(saved, incoming, sources):
    result = dict(saved, filters=saved['filters'].copy())
    for key, source in sources.items():
        if isinstance(source, list):
            result[key] = source
        elif source == 'incoming':
            if key in PROFILE_FILTERS:
                result['filters'][key] = incoming['filters'][key]
            else:
                result[key] = incoming[key]
    return result


def plan_import(profiles, incoming, args, ru):
    conflicts = profiles.keys() & incoming.keys()
    overrides = {}
    for name, action in args.conflict or ():
        key = profile_name(name, ru).lower()
        if action not in CONFLICT_ACTIONS:
            raise ReportError('Для --conflict выберите skip, rename, merge, replace или error' if ru else
                              'Choose skip, rename, merge, replace or error for --conflict')
        if key not in conflicts or key in overrides:
            raise ReportError('Укажите --conflict один раз для каждого выбранного совпадения.' if ru else
                              'Use --conflict only once per selected matching name.')
        overrides[key] = action

    default = args.on_conflict or 'replace'
    choices = {}
    for name, setting, source in args.merge_setting or ():
        key = profile_name(name, ru).lower()
        if key not in conflicts or overrides.get(key, default) != 'merge':
            raise ReportError('Для --merge-setting выберите совпадение с действием merge.' if ru else
                              '--merge-setting requires a selected matching profile with action merge.')
        sources = choices.setdefault(key, {})
        if setting not in MERGE_SETTINGS or setting in sources:
            raise ReportError('Для --merge-setting укажите допустимый параметр один раз для каждого профиля.'
                              if ru else 'Use each valid --merge-setting key once per profile.')
        if setting in PROFILE_LISTS and source not in ('saved', 'incoming'):
            source = merge_selection(source, profiles[key]['profile'][setting],
                                     incoming[key]['profile'][setting], ru)
        elif source not in ('saved', 'incoming'):
            raise ReportError('Для --merge-setting укажите параметр один раз и выберите saved или incoming.'
                              if ru else 'Use each valid --merge-setting key once per profile with saved or incoming.')
        sources[setting] = source

    ordered = set()
    for name, setting, order in args.merge_order or ():
        key = profile_name(name, ru).lower()
        if key not in conflicts or overrides.get(key, default) != 'merge' or setting not in PROFILE_LISTS:
            raise ReportError('Для --merge-order выберите список профиля с действием merge.' if ru else
                              '--merge-order requires a list in a selected matching profile with action merge.')
        sources = choices.setdefault(key, {})
        selection = sources.get(setting, 'saved')
        if not isinstance(selection, list):
            selection = (incoming if selection == 'incoming' else profiles)[key]['profile'][setting]
        items = (default_order(setting, selection) if order == 'default'
                 else [item.strip() for item in order.split(',')])
        if (key, setting) in ordered or len(items) != len(selection) or set(items) != set(selection):
            raise ReportError('Для --merge-order перечислите все выбранные элементы ровно один раз. '
                              'Укажите порядок списка один раз.' if ru else
                              'Use --merge-order once per list and include each selected item exactly once.')
        ordered.add((key, setting))
        sources[setting] = items

    reserved = profiles.keys() | incoming.keys()
    additions = {}
    replacements = 0
    blocked = False
    output = sys.stdout if args.compare else sys.stderr
    for key, entry in incoming.items():
        if key not in conflicts:
            if args.compare:
                print(entry['name'], '—', 'Добавить' if ru else 'Add', file=output)
        else:
            action = overrides.get(key, default)
            sources = choices.get(key, {})
            changes = profile_changes(profiles[key]['profile'], entry['profile'], ru)
            title = 'Сохранено → из файла' if ru else 'Saved → incoming'
            print(entry['name'], '—', CONFLICT_ACTIONS[action][ru], file=output)
            if changes:
                print('  ' + title, file=output)
                for setting, change in changes.items():
                    if action == 'merge' and not isinstance(sources.get(setting), list):
                        take = sources.get(setting) == 'incoming'
                        origin = ('из файла' if ru else 'incoming') if take else ('сохранено' if ru else 'saved')
                        change = f'{change} [{setting} = {origin}]'
                    print('  ' + change, file=output)
            else:
                print('  Настройки совпадают' if ru else '  Identical settings', file=output)
            for setting, selection in sources.items():
                if isinstance(selection, list):
                    label = MERGE_SETTINGS[setting][ru]
                    target = ', '.join(selection) or '—'
                    print(f'  Итог ({label}): {target}' if ru else f'  Final ({label}): {target}', file=output)
            if action == 'error':
                blocked = True
                continue
            if action == 'skip':
                continue
            if action == 'merge':
                saved = profiles[key]
                result = merge_settings(saved['profile'], entry['profile'], sources)
                if result == saved['profile']:
                    print('  Без изменений' if ru else '  No changes', file=output)
                    continue
                entry = dict(saved, profile=result)
            if action == 'rename':
                name = copy_name(entry['name'], reserved)
                print('  → ' + name, file=output)
                entry = dict(entry, name=name)
                key = name.lower()
                reserved.add(key)
            else:
                replacements += 1
        additions[key] = entry
    if blocked:
        if args.compare:
            print('Импорт будет отменён целиком.' if ru else 'The entire import would be cancelled.')
            return {}
        raise ReportError('Совпадение имён. Импорт отменён.' if ru else 'Name conflict. Import cancelled.')
    if replacements and not args.compare:
        confirm_profile(args, replacements, ru)
    return additions


def confirm_profile(args, target, ru):
    if args.yes:
        return
    if not sys.stdin.isatty():
        raise ReportError('Для подтверждения добавьте --yes.' if ru else 'Add --yes to confirm.')
    if args.import_profiles is not None:
        prompt = f'Обновить сохранённые профили ({target})?' if ru else f'Update saved profiles ({target})?'
    else:
        if args.delete_profile is not None:
            action = 'Удалить профиль' if ru else 'Delete profile'
        else:
            action = 'Заменить профиль' if ru else 'Replace profile'
        prompt = f'{action} “{target}”?'
    print(prompt + (' [д/Н] ' if ru else ' [y/N] '), end='', file=sys.stderr, flush=True)
    if sys.stdin.readline().strip().lower() not in ('y', 'yes', 'д', 'да'):
        raise ReportError('Отменено.' if ru else 'Cancelled.')


@contextmanager
def update_profiles(args, profile, ru, *, incoming=None):
    """Stage settings alongside reports. A failed export leaves the original store intact."""
    path = profile_store()
    with ExitStack() as files:
        try:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            # Lock a stable sibling because publishing replaces the data file.
            lock = files.enter_context(open(path+'.lock', 'a+b'))
            if os.name == 'nt':
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            profiles = read_profiles(ru)
            if incoming is not None:
                additions = plan_import(profiles, incoming, args, ru)
                if not additions:
                    yield
                    return
                profiles.update(additions)
            elif args.rename_profile:
                old, new = args.rename_profile
                entry = find_profile(profiles, old, ru)
                name = profile_name(new, ru)
                del profiles[entry['name'].lower()]
                if name.lower() in profiles:
                    raise ReportError('Это имя уже занято.' if ru else 'That name is already in use.')
                profiles[name.lower()] = dict(name=name, profile=entry['profile'])
            elif args.delete_profile is not None:
                entry = find_profile(profiles, args.delete_profile, ru)
                confirm_profile(args, entry['name'], ru)
                del profiles[entry['name'].lower()]
            else:
                name = profile_name(args.save_named_profile, ru)
                if name.lower() in profiles:
                    confirm_profile(args, profiles[name.lower()]['name'], ru)
                profiles[name.lower()] = dict(name=name, profile=profile)
            output = files.enter_context(report_file(path))
            output.write((json.dumps(list(profiles.values()), indent=2, ensure_ascii=False)+'\n').encode('utf-8'))
            output.flush()
        except OSError:
            raise ReportError('Не удалось изменить профили. Проверьте права доступа и повторите попытку.'
                              if ru else 'Cannot update profiles. Check permissions and retry.') from None
        yield


def manage_profiles(args, parser, ru):
    commands = sum((args.list_profiles, bool(args.rename_profile), args.delete_profile is not None,
                    args.export_profiles is not None, args.import_profiles is not None))
    if args.yes and args.delete_profile is None and args.save_named_profile is None and args.import_profiles is None:
        parser.error('Флаг --yes подтверждает удаление или замену профилей' if ru else
                     'Use --yes to confirm profile deletion or replacement')
    if args.select_profile and args.import_profiles is None and args.export_profiles is None:
        parser.error('Для --select-profile укажите --export-profiles или --import-profiles' if ru else
                     '--select-profile requires --export-profiles or --import-profiles')
    if (args.compare or args.conflict or args.merge_setting or args.merge_order) and args.import_profiles is None:
        parser.error('Для --compare, --conflict, --merge-setting и --merge-order укажите --import-profiles' if ru else
                     '--compare, --conflict, --merge-setting and --merge-order require --import-profiles')
    if args.on_conflict is not None and args.import_profiles is None:
        parser.error('Для --on-conflict укажите --import-profiles' if ru else
                     '--on-conflict requires --import-profiles')
    if not commands:
        return False
    permitted = {'lang', 'list_profiles', 'rename_profile', 'delete_profile', 'yes',
                 'export_profiles', 'import_profiles', 'select_profile', 'on_conflict', 'compare', 'conflict', 'merge_setting', 'merge_order'}
    if args.list_profiles:
        permitted.add('json')
    if commands > 1 or any(v is not None and v is not False for k, v in vars(args).items() if k not in permitted):
        parser.error('Выполните команду управления профилями отдельно' if ru else
                     'Run the profile management command separately')
    if args.list_profiles:
        names = sorted((item['name'] for item in read_profiles(ru).values()), key=str.lower)
        if args.json:
            print(json.dumps(names, ensure_ascii=False))
        elif names:
            print('\n'.join(names))
        else:
            print('Нет сохранённых профилей.' if ru else 'No saved profiles.')
    elif args.export_profiles is not None:
        check_profile_paths(args, ru)
        selected = select_profiles(read_profiles(ru), args.select_profile, ru)
        collection = dict(schema=COLLECTION_SCHEMA, profiles=list(selected.values()))
        save_report(args.export_profiles, json.dumps(collection, ensure_ascii=False, indent=2))
    else:
        incoming = None
        if args.import_profiles is not None:
            incoming = select_profiles(load_collection(args.import_profiles, ru), args.select_profile, ru)
            if args.compare or not incoming:
                plan_import(read_profiles(ru), incoming, args, ru)
                return True
        with update_profiles(args, None, ru, incoming=incoming):
            pass
    return True


def apply_export_order(profile, orders, allowed, parser, ru):
    # A reset sorts the existing selection, including empty and inactive lists.
    for key, value in orders.items():
        if value is not None and key == 'reportFields' and not profile['redacted']:
            parser.error('Для --order reportFields включите обезличивание. Для полного отчёта используйте --order fields.'
                         if ru else 'Use --order reportFields with redaction. For full reports use --order fields.')
        if value is not None and key == 'fields' and profile['layout'] == 'standard':
            profile['layout'] = 'custom'
            profile[key] = list(allowed)
        selected = profile[key]
        if key == 'fields':
            selected = [field for field in selected if field in allowed]
        if value is None:
            items = default_order(key, selected)
        else:
            items = [item.strip() for item in value.split(',')]
            if key == 'zipFormats':
                items = [ZIP_FORMATS.get(item.lower(), item.lower()) for item in items]
        if len(items) != len(selected) or set(items) != set(selected):
            parser.error(f'Для --order {key} перечислите все выбранные элементы ровно один раз.'
                         if ru else f'For --order {key} include each selected item exactly once.')
        # Preserve the positions of private fields deferred by a redacted profile.
        ordered = iter(items)
        profile[key] = [next(ordered) if item in selected else item for item in profile[key]]


def profile_settings(args, parser, ru):
    if args.use_profile is not None and args.profile is not None:
        parser.error('Выберите --profile или --use-profile' if ru else 'Choose --profile or --use-profile')
    profile = load_profile(args.profile, ru) if args.profile else {
        'schema': 'fbclid-export/v2', 'redacted': False, 'format': 'json', 'layout': 'standard',
        'fields': list(SUMMARY), 'reportFields': list(SUMMARY), 'zipFormats': ['png'],
        'filters': {key: '' for key in PROFILE_FILTERS},
    }
    if args.use_profile is not None:
        profile = find_profile(read_profiles(ru), args.use_profile, ru)['profile']
    if args.full and args.redacted:
        parser.error('Нельзя сочетать --full и --redacted' if ru else 'Cannot combine --full and --redacted')
    args.redacted = args.redacted or (profile['redacted'] and not args.full)
    profile['redacted'] = args.redacted
    filters = profile['filters']
    if args.reset_filters:
        filters = dict.fromkeys(PROFILE_FILTERS, '')
    profile['filters'] = {
        'filterResult': args.result or filters['filterResult'],
        'filterPlatform': args.platform.capitalize() if args.platform else filters['filterPlatform'],
        'filterFormat': ('unknown/partial' if args.token_format == 'partial' else args.token_format)
                        or filters['filterFormat'],
    }

    def parse_fields(value, allowed):
        selected = [key.strip() for key in value.split(',')]
        if not set(selected).issubset(allowed):
            parser.error('Недопустимое поле для этого режима экспорта' if ru else
                         'Unsupported field for this export mode')
        return list(dict.fromkeys(selected))

    allowed = SUMMARY if args.redacted else FULL
    if args.fields is not None:
        profile['layout'] = 'custom'
        profile['fields'] = parse_fields(args.fields, allowed)
        if args.redacted:
            profile['reportFields'] = profile['fields']
    if args.report_fields is not None:
        profile['reportFields'] = parse_fields(args.report_fields, SUMMARY)
    if args.json:
        profile['format'] = 'json'
    if args.zip_formats:
        profile['zipFormats'] = [ZIP_FORMATS[fmt] for fmt in args.zip_formats]
    apply_export_order(profile, args.order, allowed, parser, ru)
    args.zip_formats = ['markdown' if fmt == 'md' else fmt for fmt in profile['zipFormats']]
    if (args.profile or args.use_profile) and not args.format:
        args.format = ['markdown' if profile['format'] == 'md' else profile['format']]
    profile['format'] = next((TEXT_FORMATS[f] for f in args.format if f in TEXT_FORMATS), profile['format'])
    columns = [k for k in profile['fields'] if k in allowed] if profile['layout'] == 'custom' else list(allowed)
    args.visual_columns = profile['reportFields'] if args.redacted else columns
    return profile, columns


def check_profile_paths(args, ru):
    if args.save_profile and os.path.isdir(args.save_profile):
        raise ReportError('Укажите файл для профиля, а не каталог.' if ru else 'Expected a profile file, got a directory.')

    def same(a, b):
        return (os.path.realpath(a).casefold() == os.path.realpath(b).casefold() or
                (os.path.exists(a) and os.path.exists(b) and os.path.samefile(a, b)))

    reports = [args.export_profiles] if args.export_profiles else output_paths(args).values()
    reserved = profile_store()
    if any(same(path, db) for path in (*reports, args.save_profile, args.input, args.profile) if path
           for db in (reserved, reserved+'.lock')):
        raise ReportError('Файлы хранилища профилей нельзя использовать для ввода или вывода.'
                          if ru else 'Profile storage files cannot be used as input or output.')
    if ((args.save_profile and args.input and same(args.save_profile, args.input)) or
            any(same(path, report) for path in (args.profile, args.save_profile) if path for report in reports)):
        raise ReportError('Для профиля и данных укажите разные файлы.' if ru else
                          'Use separate files for profiles and data.')


def cli_parser(ru):
    if ru:
        parser = RussianParser(description=RU_DESCRIPTION, add_help=False,
                               formatter_class=RussianFormatter)
    else:
        parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    positional = parser.add_argument_group('Позиционные аргументы' if ru else 'positional arguments')
    options = parser.add_argument_group('Параметры' if ru else 'options')
    positional.add_argument('url', nargs='?', metavar='URL',
                            help='Полная ссылка с fbclid' if ru else 'Full URL containing fbclid')
    options.add_argument('-h', '--help', action='help',
                         help='Показать справку и выйти' if ru else 'Show this help message and exit')
    options.add_argument('--lang', choices=('en', 'ru'),
                         help='Язык интерфейса (по умолчанию en). Форматы данных не меняются'
                         if ru else 'Interface language (default: en). Data formats stay unchanged')
    options.add_argument('--example', action='store_true',
                         help='Использовать учебный пример' if ru else 'Use a synthetic example URL')
    options.add_argument('--timeline', action='store_true',
                         help='Хронология для одной ссылки (текст или --json)' if ru else
                              'Event timeline for one URL (text or --json)')
    options.add_argument('--collected-at', metavar='ISO8601',
                         help='Время сбора для --timeline, например 2026-01-01T12:00:00Z' if ru else
                              'Collection time for --timeline, e.g. 2026-01-01T12:00:00Z')
    options.add_argument('--timezone', metavar='IANA',
                         help='Часовой пояс для --timeline (по умолчанию UTC)' if ru else
                              'Time zone for --timeline (default UTC)')
    options.add_argument('--confidence', action='store_true',
                         help='Оценить достоверность интерпретаций для одной ссылки (текст или --json)' if ru else
                              'Assess interpretation confidence for one URL (text or --json)')
    options.add_argument('--diagnostics', action='store_true',
                         help='Показать коды диагностики для одной ссылки (текст или --json)' if ru else
                              'Show diagnostic codes for one URL (text or --json)')
    options.add_argument('--json', action='store_true',
                         help='Вывести машиночитаемый JSON' if ru else 'Machine-readable JSON')
    options.add_argument('--output', '-o', metavar='ФАЙЛ' if ru else 'FILE',
                         help='Файл для одного формата, префикс или каталог для нескольких'
                         if ru else 'File for one format, prefix or existing directory for multiple formats')
    options.add_argument('--license', action='store_true',
                         help='Показать оригинал уведомления и лицензии Apache 2.0 на английском'
                         if ru else 'Show attribution and Apache 2.0 terms offline')
    options.add_argument('--redacted', action='store_true',
                         help='Вывести только обезличенную сводку' if ru else 'Export structural summaries only')
    options.add_argument('--profile', '--load-profile', metavar='ФАЙЛ' if ru else 'FILE',
                         help='Загрузить веб-профиль JSON. Явные параметры имеют приоритет'
                         if ru else 'Load a web JSON profile. Explicit options take priority')
    options.add_argument('--save-profile', metavar='ФАЙЛ' if ru else 'FILE',
                         help='Сохранить настройки для сайта и CLI. Без ввода и -o сохранить только профиль'
                         if ru else 'Save settings for web and CLI. Without input or -o, save only the profile')
    manager = parser.add_argument_group('Именованные профили' if ru else 'Named profiles')
    name = 'ИМЯ' if ru else 'NAME'
    manager.add_argument('--save-named-profile', metavar=name,
                         help='Сохранить настройки под именем' if ru else 'Save settings under a local name')
    manager.add_argument('--use-profile', metavar=name,
                         help='Применить именованный профиль' if ru else 'Use a saved profile by name')
    manager.add_argument('--list-profiles', action='store_true',
                         help='Показать имена профилей. С --json вывести массив' if ru else
                              'List profile names. Add --json for an array')
    manager.add_argument('--export-profiles', metavar='ФАЙЛ' if ru else 'FILE',
                         help='Сохранить именованные профили в одном JSON-файле'
                         if ru else 'Export named profiles to one JSON file')
    manager.add_argument('--import-profiles', metavar='ФАЙЛ' if ru else 'FILE',
                         help='Добавить профили из JSON. Для замены совпадений в скриптах укажите --yes'
                         if ru else 'Merge profiles from JSON. Use --yes in scripts to replace matching names')
    manager.add_argument('--select-profile', action='append', metavar=name,
                         help='Выбрать профиль для переноса. Повторите для нескольких. По умолчанию все'
                         if ru else 'Select one profile to transfer. Repeat for more. Default: all')
    manager.add_argument('--compare', action='store_true',
                         help='Сравнить настройки и показать план импорта без записи'
                         if ru else 'Compare settings and preview the import without writing')
    manager.add_argument('--conflict', action='append', nargs=2, metavar=(name, 'ДЕЙСТВИЕ' if ru else 'ACTION'),
                         help='Переопределить --on-conflict для одного имени (skip, rename, merge, replace, error). Можно повторять'
                         if ru else 'Override --on-conflict for one name (skip, rename, merge, replace, error). Repeatable')
    manager.add_argument('--merge-order', action='append', nargs=3,
                         metavar=(name, 'СПИСОК', 'ПОРЯДОК') if ru else (name, 'LIST', 'ORDER'),
                         help='Для merge задайте порядок fields, reportFields или zipFormats. Перечислите все '
                              'выбранные элементы через запятую или укажите default для сброса порядка.' if ru else
                              'For merge, order fields, reportFields or zipFormats. List every selected item '
                              'separated by commas or use default to reset the order.')
    manager.add_argument('--merge-setting', action='append', nargs=3,
                         metavar=(name, 'ПАРАМЕТР', 'ИСТОЧНИК') if ru else (name, 'KEY', 'SOURCE'),
                         help=(('Для merge выберите saved (сохранённое, по умолчанию) или incoming (из файла). '
                                'Для fields, reportFields, zipFormats также доступны элементы через запятую '
                                'из обоих списков или none для очистки. Повторите для других параметров. ' if ru else
                                'For merge choose saved (default) or incoming. For fields, reportFields and '
                                'zipFormats also accept comma-separated items from either list or none to clear. '
                                'Repeat for other settings. ')
                               + ', '.join(MERGE_SETTINGS)))
    manager.add_argument('--on-conflict', choices=tuple(CONFLICT_ACTIONS),
                         help='При совпадении имён пропустить, создать копию, объединить, заменить с подтверждением '
                              '(по умолчанию) или отменить импорт'
                         if ru else 'On matching names skip, keep both, merge, replace with confirmation '
                                    '(default), or abort import')
    manager.add_argument('--rename-profile', nargs=2, metavar=('СТАРОЕ', 'НОВОЕ') if ru else ('OLD', 'NEW'),
                         help='Переименовать профиль' if ru else 'Rename a saved profile')
    manager.add_argument('--delete-profile', metavar=name,
                         help='Удалить профиль' if ru else 'Delete a saved profile')
    manager.add_argument('--yes', action='store_true',
                         help='Подтвердить удаление или перезапись профиля' if ru else
                              'Confirm deletion or replacement of a named profile')
    options.add_argument('--full', action='store_true',
                         help='Отключить обезличивание профиля' if ru else 'Override profile redaction')
    options.add_argument('--reset-filters', action='store_true',
                         help='Сбросить фильтры профиля' if ru else 'Clear profile filters')
    options.add_argument('--reset-order', action='append', metavar='СПИСОК' if ru else 'LIST',
                         help='Вернуть стандартный порядок без изменения выбора. Укажите fields, reportFields, '
                              'zipFormats или all. Можно повторять для разных списков.'
                         if ru else 'Restore default order without changing selection. Choose fields, reportFields, '
                                    'zipFormats or all. Repeat for different lists.')
    options.add_argument('--order', action='append', nargs=2,
                         metavar=('СПИСОК', 'ПОРЯДОК') if ru else ('LIST', 'ORDER'),
                         help='Изменить порядок fields, reportFields (обезличенные PNG, PDF и ZIP) или zipFormats. '
                              'Укажите все выбранные элементы через запятую один раз. Повторите для других списков.'
                         if ru else 'Reorder fields, reportFields (redacted PNG, PDF and ZIP), or zipFormats. '
                                    'List each selected item once, separated by commas. Repeat for other lists.')
    options.add_argument('--report-fields', metavar='ПОЛЯ' if ru else 'FIELDS',
                         help='Поля обезличенных PNG, PDF и ZIP через запятую'
                         if ru else 'Comma-separated fields for redacted PNG, PDF and ZIP')
    options.add_argument('--input', metavar='ФАЙЛ' if ru else 'FILE',
                         help='TXT с одной ссылкой на строку или CSV со столбцом url'
                         if ru else 'TXT with one URL per line or CSV with a url column')
    options.add_argument('--format', '--formats', action='append', metavar='ФОРМАТ' if ru else 'FORMAT',
                         help=('Перечислите через запятую или повторите параметр. Для нескольких форматов '
                               'нужен -o. По умолчанию полный отчёт. Для обезличивания добавьте --redacted. ' if ru else
                               'Separate with commas or repeat. Multiple formats require -o. '
                               'Full reports by default. Add --redacted for summaries. ') + ', '.join(REPORT_FORMATS))
    options.add_argument('--zip-formats', action='append', metavar='ФОРМАТЫ' if ru else 'FORMATS',
                         help=('Один ZIP. Перечислите через запятую или повторите параметр. '
                               'По умолчанию только png. ' if ru else
                               'One ZIP. Separate with commas or repeat. Default: png only. ')
                         + 'json, csv, markdown, pdf, png')
    options.add_argument('--pages', '--page', metavar='СТРАНИЦЫ' if ru else 'PAGES',
                         help='PNG — одна страница (по умолчанию 1). PDF/ZIP — диапазоны 1–3,5, нечётные (odd), чётные (even) или все (all)'
                         if ru else 'PNG: one page (default 1). PDF/ZIP: 1–3,5, odd, even or all')
    options.add_argument('--fields', metavar='ПОЛЯ' if ru else 'FIELDS',
                         help=('Столбцы отчёта через запятую: ' if ru else 'Comma-separated report columns: ')
                         + ', '.join(FULL))
    filters = parser.add_argument_group('Фильтры отчёта' if ru else 'Report filters',
        'Все условия применяются вместе. Код завершения учитывает весь ввод.'
        if ru else 'All conditions must match. Exit status covers the entire input.')

    def add_filter(flag, values, help_text):
        # Keep invalid values out of diagnostics, including in redacted mode.
        def validate(value):
            if value.lower() not in values:
                choices = ', '.join(values)
                parser.error(f'Для {flag} выберите {choices}' if ru else
                             f'For {flag} choose {choices}')
            return value.lower()
        filters.add_argument(flag, type=validate, metavar='{'+','.join(values)+'}', help=help_text)

    add_filter('--result', ('error', 'warning', 'recognized', 'clean'),
               'Ошибка, предупреждения, распознанная структура или распознано без предупреждений'
               if ru else 'Error, warnings, recognized structure or recognized without warnings')
    add_filter('--platform', ('facebook', 'instagram'),
               'Предполагаемая платформа' if ru else 'Inferred platform')
    add_filter('--token-format', ('modern', 'legacy', 'partial', 'unknown/partial'),
               'Современный, старый или частичный формат (partial и unknown/partial равнозначны)'
               if ru else 'Modern, legacy or partial token (partial also accepts unknown/partial)')
    return parser


def main():
    ru = language_hint(sys.argv[1:]) == 'ru'
    p = cli_parser(ru)
    args = p.parse_args()
    if '' in (args.profile, args.save_profile, args.export_profiles, args.import_profiles):
        p.error('Укажите файл профиля' if ru else 'Specify a profile file')
    try:
        if manage_profiles(args, p, ru):
            return 0
    except ReportError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print('Не удалось записать профили.' if ru else 'Cannot write profiles.', file=sys.stderr)
        return 2
    save_only = bool((args.save_profile or args.save_named_profile is not None)
                     and not (args.input or args.url or args.example or args.output))
    if sum(map(bool, (args.input, args.example, args.url))) > 1:
        p.error('Выберите один источник данных' if ru else 'Choose one input source')
    def parse_formats(groups):
        return [fmt.strip().lower() for group in groups for fmt in group.split(',')]

    orders = {}
    for key, value in args.order or ():
        if key not in PROFILE_LISTS or key in orders:
            p.error('Для --order выберите fields, reportFields или zipFormats. Укажите каждый список один раз.'
                    if ru else 'For --order choose fields, reportFields or zipFormats. Use each list only once.')
        orders[key] = value
    for target in args.reset_order or ():
        if target not in PROFILE_LISTS and target != 'all':
            p.error('Для --reset-order выберите fields, reportFields, zipFormats или all.' if ru else
                    'For --reset-order choose fields, reportFields, zipFormats or all.')
        for key in PROFILE_LISTS if target == 'all' else (target,):
            if key in orders:
                p.error('Для каждого списка укажите --order или --reset-order только один раз.' if ru else
                        'Use --order or --reset-order only once per list.')
            orders[key] = None
    args.order = orders
    args.format = parse_formats(args.format or [])
    args.zip_formats = parse_formats(args.zip_formats or [])
    if args.zip_formats or orders.get('zipFormats') is not None:
        if any(fmt not in REPORT_FORMATS or fmt == 'zip' for fmt in args.zip_formats):
            p.error('Для --zip-formats выберите json, csv, markdown, pdf или png' if ru else
                    'For --zip-formats choose json, csv, markdown, pdf or png')
        if len(set(args.zip_formats)) != len(args.zip_formats):
            p.error('Не повторяйте форматы в --zip-formats' if ru else 'Do not repeat formats in --zip-formats')
        if not args.format:
            args.format = ['zip']
        elif 'zip' not in args.format and not save_only:
            option = '--zip-formats' if args.zip_formats else '--order zipFormats'
            p.error(f'Параметр {option} требует zip в --format' if ru else
                    f'Include zip in --format when using {option}')
    if any(fmt not in REPORT_FORMATS for fmt in args.format):
        p.error('Для --format выберите json, csv, markdown, png, pdf или zip' if ru else
                'For --format choose json, csv, markdown, png, pdf or zip')
    if len(set(args.format)) != len(args.format):
        p.error('Форматы не должны повторяться' if ru else 'Do not repeat a format')
    if args.json and args.format and args.format != ['json']:
        p.error('Несовместимые форматы вывода' if ru else 'Conflicting formats')
    try:
        profile, columns = profile_settings(args, p, ru)
        check_profile_paths(args, ru)
    except ReportError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print('Не удалось проверить пути профиля.' if ru else 'Cannot check profile paths.', file=sys.stderr)
        return 2
    settings = profile['filters']
    filters = dict(result=settings['filterResult'] or None, platform=settings['filterPlatform'].lower() or None,
                   token_format=settings['filterFormat'] or None)
    multiple = len(args.format) > 1
    if multiple and not args.output and not save_only:
        p.error('Для нескольких форматов укажите префикс или каталог через -o' if ru else
                'Specify a prefix or directory with -o for multiple formats')
    visual = any(fmt in VISUAL_FORMATS for fmt in args.format)
    missing = (('zip' in args.format and not args.zip_formats) or (visual and not args.visual_columns)
               or (not columns and any(fmt in TEXT_FORMATS for fmt in args.format)))
    if missing and not save_only:
        p.error('Выберите поля и форматы для экспорта' if ru else 'Select fields and formats for export')
    if visual:
        if not args.output and not save_only:
            p.error('Для PNG, PDF и ZIP укажите файл через -o' if ru else
                    'Specify an output file with -o for PNG, PDF and ZIP')
    elif args.pages is not None:
        p.error('Параметр --pages доступен только для PNG, PDF и ZIP'
                if ru else '--pages requires PNG, PDF or ZIP')
    if args.license:
        print(BUNDLED_LICENSE, end='')
        return 0
    try:
        with ExitStack() as staged:
            if args.save_named_profile is not None:
                staged.enter_context(update_profiles(args, profile, ru))
            if args.save_profile:
                try:
                    output = staged.enter_context(report_file(args.save_profile))
                    output.write((json.dumps(profile, indent=2)+'\n').encode('utf-8'))
                    output.flush()
                except OSError:
                    raise ReportError('Не удалось сохранить профиль.' if ru else 'Cannot save profile.') from None
            if save_only:
                return 0
            return run_export(args, columns, filters, visual, multiple, ru)
    except ReportError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (ValueError, OSError, EOFError, csv.Error) as exc:
        if args.redacted:
            message = 'Ошибка ввода или вывода' if ru else 'Invalid input or output'
        else:
            message = ru_failure(exc) if ru else str(exc)
        print(message, file=sys.stderr)
        return 2


def run_export(args, columns, filters, visual, multiple, ru):
    detailed = args.input or args.format or args.fields or args.order.get('fields') is not None
    if args.timeline:
        if detailed:
            raise ReportError('Для хронологии укажите одну ссылку без параметров табличного экспорта.' if ru else
                              'Timeline requires one URL without tabular export options.')
        collected, zone = time_options(args.collected_at, 'UTC' if args.timezone is None else args.timezone, ru)
    elif args.collected_at is not None or args.timezone is not None:
        raise ReportError('Для --collected-at и --timezone нужен --timeline.' if ru else
                          '--collected-at and --timezone require --timeline.')
    if args.confidence and detailed:
        raise ReportError('Для оценки достоверности укажите одну ссылку без параметров табличного экспорта.' if ru else
                          'Confidence requires one URL without tabular export options.')
    if args.diagnostics and detailed:
        raise ReportError('Для диагностики укажите одну ссылку без параметров табличного экспорта.' if ru else
                          'Diagnostics require one URL without tabular export options.')
    if not args.redacted and (detailed or args.output or args.json):
        print('Предупреждение: отчёт может содержать конфиденциальные ссылки и токены.'
              if ru else 'Warning: reports may contain confidential URLs and tokens.', file=sys.stderr)
    if detailed:
        urls = batch_urls(args.input) if args.input else [
            EXAMPLE if args.example else args.url or input()]
        needed = list(dict.fromkeys([*columns, *args.visual_columns])) if visual else columns
        rows, ok = analysis(urls, needed, args.redacted, filters=filters)
        if visual or multiple:
            export_formats(args, rows, columns, any(filters.values()), ru)
            return 0 if ok else 2
        text = serialize(rows, args.format[0] if args.format else 'json', columns)
    else:
        prompt = 'Полная ссылка: ' if ru else 'Full URL: '
        if (args.timeline or args.confidence or args.diagnostics or args.lang or any(filters.values())) and (args.json or args.redacted) and not (args.example or args.url):
            # Keep stdout clean in explicit language modes, preserving legacy prompts otherwise.
            if sys.stdin.isatty():
                print(prompt, end='', file=sys.stderr, flush=True)
            prompt = ''
        url = EXAMPLE if args.example else args.url or input(prompt)
        result = decode_url(url)
        selected, ok = select_results(result, filters)
        if len(selected) != len(result['results']):
            result = {'url': '', 'results': [item for _, item in selected]}
        report = redact(result) if args.redacted else result
        if args.timeline:
            analyzed = int(datetime.now(timezone.utc).timestamp())
        for row, original in zip(report['results'], result['results']):
            if args.timeline:
                data = timeline(original, analyzed, collected, zone)
                if args.redacted:
                    data = {'event_count': len(data['events']),
                            'flagged_event_count': sum(bool(e['flags']) for e in data['events'])}
                row['timeline'] = data
            if args.diagnostics:
                row['diagnostic_codes'] = diagnostic_codes(original)
            if args.confidence:
                assessment = assess_confidence(original)
                if args.redacted:
                    counts = {}
                    for claim in assessment.pop('claims'):
                        level = claim['level']
                        counts[level] = counts.get(level, 0) + 1
                    assessment['counts'] = counts
                row['confidence'] = assessment
        if args.redacted:
            text=json.dumps(report, indent=2)
        elif args.json: text=json.dumps(result,ensure_ascii=False,indent=2)
        else:
            text = human_report(result, ru)
    if args.output:
        save_report(args.output, text)
    else: print(text)
    return 0 if ok else 2


# Raster subset of DejaVu Sans and OSINTech lockup. Generated by tools/build_report_art.py.
# Fonts are (c) Bitstream (see below). DejaVu changes are in public domain. Glyphs imported from Arev fonts
# are (c) Tavmjong Bah (see below)
#
# ### Bitstream Vera Fonts Copyright
#
# Copyright (c) 2003 by Bitstream, Inc. All Rights Reserved. Bitstream Vera is a trademark of Bitstream,
# Inc.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy of the fonts accompanying this
# license ("Fonts") and associated documentation files (the "Font Software"), to reproduce and distribute the
# Font Software, including without limitation the rights to use, copy, merge, publish, distribute, and/or sell
# copies of the Font Software, and to permit persons to whom the Font Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright and trademark notices and this permission notice shall be included in all copies of one
# or more of the Font Software typefaces.
#
# The Font Software may be modified, altered, or added to, and in particular the designs of glyphs or
# characters in the Fonts may be modified and additional glyphs or characters may be added to the Fonts, only if
# the fonts are renamed to names not containing either the words "Bitstream" or the word "Vera".
#
# This License becomes null and void to the extent applicable to Fonts or Font Software that has been modified
# and is distributed under the "Bitstream Vera" names.
#
# The Font Software may be sold as part of a larger software package but no copy of one or more of the Font
# Software typefaces may be sold by itself.
#
# THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
# LIMITED TO ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
# COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL BITSTREAM OR THE GNOME FOUNDATION BE LIABLE FOR
# ANY CLAIM, DAMAGES OR OTHER LIABILITY, INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
# DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF THE USE OR INABILITY TO USE
# THE FONT SOFTWARE OR FROM OTHER DEALINGS IN THE FONT SOFTWARE.
#
# Except as contained in this notice, the names of Gnome, the Gnome Foundation, and Bitstream Inc., shall not
# be used in advertising or otherwise to promote the sale, use or other dealings in this Font Software without
# prior written authorization from the Gnome Foundation or Bitstream Inc., respectively. For further information,
# contact: fonts at gnome dot org.
#
# ### Arev Fonts Copyright
#
# Copyright (c) 2006 by Tavmjong Bah. All Rights Reserved.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy of the fonts accompanying this
# license ("Fonts") and associated documentation files (the "Font Software"), to reproduce and distribute the
# modifications to the Bitstream Vera Font Software, including without limitation the rights to use, copy, merge,
# publish, distribute, and/or sell copies of the Font Software, and to permit persons to whom the Font Software
# is furnished to do so, subject to the following conditions:
#
# The above copyright and trademark notices and this permission notice shall be included in all copies of one
# or more of the Font Software typefaces.
#
# The Font Software may be modified, altered, or added to, and in particular the designs of glyphs or
# characters in the Fonts may be modified and additional glyphs or characters may be added to the Fonts, only if
# the fonts are renamed to names not containing either the words "Tavmjong Bah" or the word "Arev".
#
# This License becomes null and void to the extent applicable to Fonts or Font Software that has been modified
# and is distributed under the "Tavmjong Bah Arev" names.
#
# The Font Software may be sold as part of a larger software package but no copy of one or more of the Font
# Software typefaces may be sold by itself.
#
# THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
# LIMITED TO ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
# COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL TAVMJONG BAH BE LIABLE FOR ANY CLAIM, DAMAGES
# OR OTHER LIABILITY, INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, WHETHER IN
# AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR
# FROM OTHER DEALINGS IN THE FONT SOFTWARE.
#
# Except as contained in this notice, the name of Tavmjong Bah shall not be used in advertising or otherwise
# to promote the sale, use or other dealings in this Font Software without prior written authorization from
# Tavmjong Bah. For further information, contact: tavmjong @ free . fr.
#
REPORT_ART = (
    b'c-rh;2YeJo7oSTmz4wC)5D2~Z-kVfuqJRo0h=SMv6%<fDQBgra5kaLXDkzFnMd`f@NbfBPklyRv`=;*B?p;Cx2}N&z`%8BJy'
    b'Ei*K`{vD?*Tz4rl)qzl?2g^BJ9fwJ*d4oLckGVcu{(Ch?${l>V|VP1-LX4%$L`o2yJL6kjy<1!Tl#x!cQl1#ckIQu_ZiuCYu'
    b'f*m{<ZSL_+~xoJDSC@JN7%?hfVILbf|*&h?<d(=5p+gy{K|vk@lItkGPL@Zq=bv36)&7QsqW1S~;k~vETjv$*N(t9Vfr}SKT'
    b'%>ZEvnrzw$k(XUzr;lhRWQ-dC<$b7zIm{pOq77G7`(1^>kMQm_7x7ruH06n@)k7ioVG2-3DzpUwO7-!W_zUcXVleJ#7c#Rs!'
    b'DJYT$(T=?C$B}XSW6XJ?ga)7CHvGlJZRnpPF9`??4XZpkT{Tthr8^?V1Sjn|^A@>18hLlj@HxuKFrGFKko*n(`U)j0tY!Liv'
    b'*XaA+xp+s2k1e^vi=}_9`hC5lfBpOVm(myB`R>UFt+y5z{j)tGHMxWeuU5DI-S@9TlC-0LJ&c{}m6?4@NcVUTI@d32RzER#@'
    b'XRm1xb2-i`{{+%ja#?ock`8)DEZDg^XC_m8t=G&6^5!E{p+FYTq`e5DBc1W?tfW1esxyg66#!Uz5DJR{Hl<57PU&1YSb#0{&'
    b'g!U;ck?ZCGkT?|9TMoo#f6{jO7<EpD*fIV|Nb?FMBr{!V*>fJNnnd)wzB-|7KzCwC!AY53dw)mtCwRRBiIlBPv(5z54TSzuh'
    b'IR-ev!~gVD1@`&YfDO^d5zo;Z72SI(CU7Tit$dj0K*4<^T8WdCQ}JNezvYebtu&ZO*iu3{O&?2<&2)@|>ygab$aW>;T(^G(~'
    b'UQ$GCgzW1*J=;U7Zui~1f-H5w&XU4<=`q#l@M;_S8W8u3D+lRl~{kC^5KJZEbH+;Ua$cARzl6T*9XD?kSppZ^IdX~i3DVF{f'
    b'S*^x>>|dRGK3aH9NR>Ku^D75WON-ai!TQ$&uAeEmf5|<oOqKG5Dd*e6uNM0(&u*hF|Mk~<K<)2-@WFlWU-?nUJ?LM*tXW-DW'
    b'#fp^b_|`by#D%K>MiZ|ucIeVJm4zO0tmiFv+9NH5ryeocwcpSLNWHQdr9s0vVRr+eM`E3m97w3T>AXGHx1bBUk|vIp^$@Dv2'
    b'-r^=4wr<JUIR9#W7<FPXm8#-Et55*No3Tv&CN?_xe5VU->mc-6l<nq<1QyJ!gOUWuGSouKwfqJLq2zz7?;49yH{wE_}i@rHA'
    b'g)+Y1NT+KzwtXH3Z%0*b4-7Ja|8ct7IfPd{Bk+K;<;zPiiyycr*Bd(V!2du&T<)S{K`odbssWmmub@y9~e(=JyjjK#c=Y~h*'
    b'bUwCl(SALf^CB1vco$J2$ua@mQ-VL)YU@u##^1ab6-n0HyT$;?=n&9u!Bc&v)Id{K*v3Vrk6>4Xvc)x8&u<ICK$j9lPIP9J7'
    b'_qc!E4QUnQyrYm;TXpDUdv))jgZHa{6}8Met7OTQb1(Z>exb*@8%BTJTmDs$*?edH%kHlV??qf(ZB?me?Lrpy*1PZCSr-c{8'
    b'&Qn$UnLYiRuUtl?fs=IM9y2d&=&97t51>2={IoDzqNna=B|0D``6RMhZoCdx*M%>Q9H<8&e4joe-(8<cIsq_3Lcwx?0CR^z-'
    b'~MLdVArZqV_L_EZFz*133SRPf03R;=22E0mVDR!h5i}jO{&%X(<nW|0>=|P*MF4ABz4}@TCGKX!#}IxWE0YFcMuM_ks<k#Vg'
    b'?5rJ2mpzaFmsMW}05Uwo-epN4nlZDs47_#oJq?_mFZ(_ePWELFZj@lK$MmwFxj>)z}it{9qMcNjRf6T8%FM4RF=SO=CWU5x%'
    b'4MQyI2(&6{a!*J8~?ZvL3aP+T-u74>#;uU+5k42T`l>2M7s8Q@uW_RCQC1eu`D_8!GRS-q0&$%m??r;CPzXHQU-M{S8e3Pzq'
    b'3*RF)Cr`P{tWzc0J34ghR#Z~|eEz&Ut{avcOG3f^(DkqHfBwm~oEr5T7O8GyCQNvE``5adiG}o^4=EddH+gKPE*rvb2rXCU4'
    b'(fR+>YCjayBZT+EZwtsX*E2uQVAKb?oI!?1N(Au(Rtw|frp}h6)8jo?^AyqteR`<S1!CE?Cw(p6g3%C0fEW3PE93|WTqtg*V'
    b'jvy+^_z15Bx5UoH+3>?qB)Mo1T2VQ(@B17w`yW$(2T(>fCWX2S4{*0d)1!*m1i1arY@aDHafm(XLBZyY(p`Y_>!lFz#dj+W+'
    b'^Vq87Mn{klTdv)~Zdhqr$fa&Y<m#>6}5S+d&j?(^rAs1~avO1_su={<{2k?+B5&F(#ur%o+QZJ!=Kyj-O!KdoGOXYpSTOaH1'
    b'^w^GS1nOD3em#B*PVd-C89_@V(`d8lp14}fI@!iK)K14aPN+Q>;T<jCCb||@2UBzX83CSnl+P%z=eGe3>h5zBznCN0@;Ws8u'
    b'DvA664_6MlV((%~X@A_BRJ>KKQm1Y)ro}Fn{yY22FN;_EQF7L$BK`2g88eE7eMMHQQ4;xW9<CgZg;dD5e6%6k^Sfcv;wP1Iw'
    b'xs^Agld~##OvL+ZPhyUN>1P`E*c0c8}UHpXH#O93)o|m5^h^gMCGdg8vAll-FJ(s(*J75=zCD-*T#>x+n#@H-guWKKl#kF`H'
    b'{ia-Mb!;43_t7@7B9-QR77N+YcN$tSjf_xikNfW_)aPyTUlh>+pshY8U&04vyWi|6BL`wDJ93RD0jZ4<5ZUrM+W!?2g^P=u4'
    b'b$xHZ|)XpY^n7ilkDF{0pZRdPxU$L`qwvxAzWDIB|Fcl0mE?${l>V|VP1-LX4%$L`o2yJL6kj@_|4cE|469lK+9?2g^BJ9fw'
    b'J*d4oLckG4PO(+5(cjRtD<xzrHpcg`DDFDntbi2dD@9^R0?C^7Z_#QhPhYz1)hyC&4BkZs-KCH$L!|<UODqt&g9ZaYKO7IEv'
    b'LFf+ve>4lADY;y{ClAzSLXjvTI53!>`dQ#pgdPWIuio+qK!1d5pC`5Py8vc{_QN5ms6XK<LLNEd3zE$#8I~c`24EmNH-dJXS'
    b'Oko0r(q{T6#yovk0=Z94ni*gG*YqW0GcE83nV(R^P#%pDi#65TPuJe2z>;WK=l#tgVlu4QP?9jz#;e>p;ELyVhgdthqT-#N_'
    b'$sC@d050{PYXxt^FQz^}v@J;L#sXXF|r&Wg{c$soNU0vPJ@Y0$RW+0U)vK*YHG@uG7yrljq|LOVJ#)&>#%ls3!sF0{L+sta+'
    b'{q2L>xe9&E>ur=kR6>BJD1E+1cH$X=zOIq<^JbbO183iL*+@GZE1g`JquCDLOKJl^6KKpd|aKrSoeQw3n#@1Er6RY(7P=!OL'
    b'{&wl@?)Fkr?ZZUgps<yfbRYD1-K>R5q7RTgVog2#F3Yjp89aW5_6}ZeUtb?;|3||j0F5pvuh2*4<!j*jU;Hm+6Wk3=pJ<luf'
    b'Gk;DUfIsoSQvkT2X^<MO;(t-P#(1?H7$<6o%eiJip0u3JaNMX=eI3A9fBcmfpeF%ZtFNTg(>Df|py1h;b8h}fzhA_X8#&j%3'
    b'`3tmVrbBLdQ);;^>=miU=(g3m>2LeNW^T|0|%W@EaU|tbO|6_?OB#a$PXX}AO8-}Mi5aPe2EAi&6u62*f(&CQ2H&%!(9i{M`'
    b';E(wZc&L9bm5iXn<V|cK#c78fbC6p0yeNGUV1`N5P+6&ACP1%Y-VUgpj}x20yVOF6Y|L|22?4vGa0WCnnn~U<W*ePk%Cb*Lw'
    b'D^3MzO*9ca{TF9tu;gD;WJ(pCo!qScq{gPi8DC&$&G9RaLfyu03r!GB_Kg|_0)M;IFJ14$LCMq~6!*)sTKJ_cU|`o9Y4cV}?'
    b'}Lo-C^2uQP|%DgxJLZ0(FK8PmmQt3Lu&QP9J-HH!Sbn_2+^dADA^yl3`vu&dN)Oog506X&VpGB<t_2wQ=%}dxnvk@9gE=|H;'
    b'pbAQG3v}ayTT%WM>+n?-iyt9uWWvQCQid$(!<rqx@Ciy(s5=J7D!s^JrbneL3i;s<1)s3Pukc|%cDM^4^8RubAC_f@m}!YuI'
    b'j5q#)q5AHB@p)c5jzaWZM%(E9oIH5jB|B-$19vnP5>NZ^+jDV+)KUtAbH(t>~#&t0ai-H#yg_(IeHu2CW11G;}H{9sN|j-B-'
    b'k-PU(V1~(r$(iH?qSj`0yw@#KRgH-UWJ$9X40*eOi^>q;l1#l~?OPYSuxi?;(TkE!1~2q3T>5qb<-y{qEw#efLNgdJ?(xb<{'
    b'BvE)Mw%hR@H1{RUKORtBZwQ%_PUpl%#K{*{t=shRA`$$?I&Lnd5!`cHUvUJmRtxbGe%N_zw4|IiW@$7-PDU_T*_p#h+d3HJs'
    b'Yr)3JWih|vrI-5{Ul<VQ{fzWh8W3~sgfsC1m$gGfB4*&PZ%<V-2^u=A$z{G@%O02wEDAUu!6Rl;hh9y{gM|bs=YvUTb6kKEd'
    b'feF<?2_C^7Oz=yEuLV=<!C6+iJMBF&@GBc+snm+M4<V1y(@D;IDgulV-<l1CJK#7QUoG%HJ$MG7F+KPVqG{uJq{BSHtGaRym'
    b'r7+Jr<+{LX#wyQJ@^=MnWTIMwul$5ixL6?snqNB`mWgQ>%a9^B#`Tzg#KdvyiB}0BGE^$Bwe+R`(v5-|FihK92uZm)8{buM2'
    b'7W50~6E%uw?wL5JQ6r@Hj%-@xL{+buhb!*NNbc2YvcDQtDI&u-C|9fbtV3EBgs4bRU)Jd7<R7N#wDu`D1Ct+VC%SR8;*`9ry'
    b'm^A;aiwMSZ!=jPKPGufNfUH;DHed*XAVSNG>FSC6-xQ@vML5+0@up*=)N`2t-J&+7At43Mqi!wJ-txs7)r028XuTdw@jMTg^'
    b'aGcGRg$s1U`ZM~NcU_{^z8FO0tguReT5F)U7Ei=)dzCeJHQXNYZU_8>yM**IcfbsY|Gf0xS(^PqYZ1ssOu~C^Lp|;8Re7ic='
    b'?n4N2y@zuCERo8Vs`tM^9yrsWNbYnBC{2*%c@%t87{G)Y@RsxK`}M)=Iq6sac+Fo`lyEt=r4E1_l>dCTutz12!0tpUg3eMiv'
    b'>`x$31~-vnu>TF((9bk1rZv~ij4ihMGG8#25A9+#Y%}rbH5`5k!Od2q&2^jnJ*F2woB*!iM*!|{_B;-;jUpl50WxolOKV%^W'
    b'IuucNseCZ98qpg|wWwgY!G{-r7*%bA%&OQCgWiA=i_j1^x$Gphk`saM}Z~RtE4S?P>!FD2pkyS5*mEM`R}nz+zQu83_owMc+'
    b'*YmH_<iECX?5il+tSZC+sjzE#z}Z9#wuHR3HN2^Kr`5=j9-Mfn>S4mh5ib93X%-g>#`a((?%Zqd#^>c^*Q`vrAAK>M3il<#F'
    b'iA6oqa7JCgkAV&iH$WKn=gUDkacd6nX*ohYU9vhpL?Siis*jtVf$xFW;jm}9s|6?B~Mstl-n)7~jV^sFdLv!15%~!V@;>R87'
    b'dEZ>n0A-U%BR=BiS$)vTwoC}Z!>+1sK(1-(oJN@*+-UpTt(+UHx(H<(aI%H3$UD9%6T@2=c!wOMKkidwAO4?;IolW^G1emoo'
    b'$v&n{2xpRp44wBf9t0O@HiD-q@NI$Jc<<B-@E!=F&%N*r93s4%_RJ{^YfIxf;$de8=aGMaB3;ma!pvv$sL`}p9%(cNX=1)03'
    b'#$|Az@o8w?@I4swSImZ{hQ7lX`BvreR`K`wCD;0(O#bBAwSKH*}YPC4`zJ@(LwG#tYI7lL*6>D&;~n2JcHZ3?v`1lmuYL1K;'
    b'Y$;<~B;+f>k;(|{Eh((;myebtPsg7zrw#3qzKN-am^Lk~hM+pBnVAfnLkWKvA7G@*hj5Dh9aW&;yH39yps_yD$6_Glk31{F_'
    b'5y_5MoC)5wwd16;SOFgGN^#?LAxe~SJkCC3uPjEtd4FA9B%15RgcQ!5EO`DIC*m(I4sEkl2@_%Us4_Zc|k!q~e?SJIA<xVK)'
    b'i&-~v8NBjhdS3EBU$<f{*G%cH&6k`{PdhWWh9HD_f_mRjZ6JK3B1bJUoO~Qwirkk*KGsyC;4$#eIgv{1_-zr>&B1>Be*^yiy'
    b'#TWCV7iD%r1&RBDt4OaObTFHh>0nK@Jkwx$+S*18xg13ah8y@unfO1CFlI7q}yJS8Q(`3SR$QQCIS={6h55asf<hb3q(t~4v'
    b'A07wu_-!U_0*|enVEDPEEhCw5OoC<|x(E#}lF6z*NSCKPq@DYI!Eq0@uX<p4Ws}zb??DPZbRd{#eUdpSMD6h#2w*@D^){Qi6'
    b'Shbq{Ir)w^0CV$yld1Ri-0*<#g9>J9Ceq)~1Emf>6wtUUD!{aAmGGxK|z?`B_fYBlXBduvW}q#t>&PuJ*1QFF#LPQO!0Mk~L'
    b'6mBI&JlR1-9hi_S3HVu;}3*JMwT6KyD`fiiY+hBNW`SldiKCMt%uy=5AC_V0MyFbr0q1K!(MlS8-WT#HoKdfr6p8G~g1~BCH'
    b'<T@%$WUuHU$qOiW)GqoRZhl%v^BvwgPRlsbT~lzKkFMIhPt_^sv{?AK!%X-WzYQG0zV*$Sd_?jbxQ2=#*}wEOYU{lJ#X#M=O'
    b'{=DTw^84BcG9;`8<gN1=*xJcCHe5jWw_3XZD}3kGl+3RsNbI>>iGH7shDaDxGB$gs^)>vso+t97&!jnBX(&b3?}i`awm$26h'
    b'4-s$%N~+5=9(S71Ue>{aB&CHxbW!7xB!5+M)zgh>%lU`z=11m~(T-|Eg$8e)_V~3X9Y!uKTwDXU8}4b1UEL$6SaNUEOIN<i6'
    b'(2Pih~Acy8302I-Ps)n`APp?al?xiAX<=#^7hmnUM85{1Sy9r+?E^nXPkiiw8^R42&jnLwlqJVI}cDEAi-9LtcHZ!`f5X4K2'
    b'Uf`#W&IRr;(WJr1pqVVB)I7!MpK=D{2ijIK8v>~?hQ4=9IE7T|VU!=BCdjCO!cZ3W#A`fR{iS}n&erenxkZ}tYoLp1LJhU6F'
    b'&qgB9t%g`?CRk3DVoTUmgZ#O~8mP8~$hppA&tzYj_y#0y9_^)AP1A(+*hTJXE}J29n2`EfZ1YoD;V-zayi&v0y~2<`f$Iqw8'
    b'-F2MvD^M!PX3S{PyTQwIXmjFi4jU4XonJl0)vD}6;yW%_HZ`mlV!+WeEK8_qCfMewNfWbL>!J`)-1jaBjitJ5ecpW+Ct>4z+'
    b'A<OgL#038dNq3GZ&v{WO$;{q>uQkJ!B;_vv8M@+G1w0AB5?JC`fXN05$<1SjjhWx~^fbM0wId%W+R2COXMmJ>;IOx{!DhQD+'
    b'95$p}}3#l#lpw3>)q;>~EeolK}bN(c-Lq?AOqoP@()aohSq=@H*L=@Ir?1o;C$b3mS$8gPUv0N7+ygB*~5^*CwRcl9N2@zf#'
    b'F&1~vp9VV6IR(Bg|dXxMtst$WuMo<c8<_cm4&c`_7O3R^h1I?RW_tGIz_2l|wT>X8tH>K1Lye(<_et!5So*S<m#igD)Y5|N$'
    b'dSyr@lAG$KlNVdm)W@sl_-KmIS>v<3W6TX=zD8P=Kb_KQ<eFc&fURz%nCnQ7Ttha$G8SAiefkeJ1yQOdHT)t-d5dqFczM=*l'
    b'f4D%m8pAE+!}{;t%0|WbB@I3re9e3VlZjTj@%oFHd|iit&?ltQCPn8Ev#$Jw$utY8zYrIjHUW+p~ItDLyhPI5E?lZGmxo!UT'
    b'F=+M%W=*tc>sukuVqFb5%XIM2k_)><le7NHnBWmp!(1`AAo1qp9y!?Yr4)1EsA>OKoMziaoV%N>#ySJD~*sK!0r+Ls8+*|Bx'
    b'u+PR@lUx3K4T`@DRf4@+-*ZbF^^!|hb~a}#<*^5$#y$?mAE?6|{ApBM9|syo!`T9}hg*EE@WsUTLHLcethb_sjrvt))*a(_w'
    b'4XdjWWsu3tgG-aD?!@cZrMu|6a+e4Df9VJZRj}k^XWK)$#Bnck5REse#IaG@=KKWg1KNs`I0@HFzj>)_dvK0$LhdF=8=4Qm~'
    b'nm;g*ws#kaU;d$v`qy>e=AL8nI9gQfL3$4@W<p(2f=8f-bnO8>FrjYN1g|g;-FrL~hljXg7H`pt;8WAe#eMe{)Q7BvG6i0z%'
    b'!dCWbC3bnlru}a8yGw4PP#{sTzU_p+&!lmUb_+Ke7IbTM~JTRVi~z+ok%CWTu!cS2O`T|DKE3acBFq_t01$-%LKY!(T1f*SG'
    b'HyIkJw@T7s_Zcs(LtAT7zx;mFlld8n*1Rih3D^YFM=^5y#=5U`?yLZJ@f5K+TtMC(}ka9H99+o>Znf;HUXwUX;`A@iCzuD8V'
    b'n#&t{nTcb-b}LP4h{)RX)8GMLM=9qGvmwXhlToK?c(s5&AnM~}lG#3zwDoJ=zf7j-zX@Kt4=iTh>zo$FMf#q@Jvo{UeN0ub+'
    b'B3QyIBYw<F8&iB+rfMhQ%j@AI|ybLfG>2U5AQb&(FUFGiDI-CvS&)DK-{NyB0Tb!63K1X(N#Y6j!a1(k|o{UUU%>L@&l@er&'
    b'G2aRumL6t{!E8N-nNC)?4x5)nbrl+H;%q!)ub{)i(uo;Qi;;;#UKJe{glELdbQtjju+G+DehJLxB4gBisK>l+*<#Gds>9r)Y'
    b'%yv`WrJ%kRd{qC{?mn&?C70SRVMjZj3PQN@RWQ{#CDiEFm)m9@y3u~k0$GcPqKm7#8PNMPQ*e*oVVJ8&_N&+p2q~q_od!R1<'
    b'qRr>Oqw*G)l9`4WU%7yDDn+Ho>Z+9WpkNX{+r0*5(<p23D8J3^Mb&&^jm6LBsG1uQTdO-Yxp+AooTz?&4S5Hu&3@71Lj_yIU'
    b'4|DoVEDD=wyH$LxB)3K!OUYn4EddhW+w1{?OaCBQ~l+ahs9uZ}ceqrJ={I|_TGf{+*~%o+-~$FswExg2HNrhod5AQ?%&u)MF'
    b'q?$qR7A|})a({3oI-DfH7?s{LfV)RuNpNqL(b&OSdr=wJR+S#I^-Bsk{|D&Vbw%l_`N4rz+n0BjC+P$Ko-I~;rn}+1ymZIix'
    b'h?Jg@z`x>~67BwgD@yFO@nu!oCF<9n<aMtM4B)iOjD{2B4}FMhke^U!7rygRbo$ROKTousLfxrs0oMR>o9V!|xFN3w=|EEbw'
    b'FWKbvY%Dog!<|gq6a^#YpZseXsdK;t<r;2_-yKhB2$PHaj)2{p&8;&u~u^r(f>}<my=ai_pHQ@x~HFxu&Lp-N)mngzd(eBBh'
    b'K=(X!ykQGU7_C0GEw&4PO@SFRI)Z$1O%G<<og^4;cv}6Zf4a)K76SXtU%@YR;|Gn?4;(rBJ7@wb~Ij)JuR1`Nqp?d-*ng?*;'
    b'{kuSo(k+PIDH&lT7j9cC>$l!izKT58qEJMi@g(I0x`iDw+)jyUaAH;F0SHqq++txOeRQHLC3>)&O)1GPlOF}79qCtkYY7IW8'
    b'&0PCjbYxsE7`hn{QB4jEdHY0P6#HguC#P_jTTd$;B(k`qRM3oHaG17AWmvx%{wzmhEzY#fnRrW3XuK*_0pPP$RYHTVLN)Hiq'
    b'Kns!S;5NZOm>UqD_oAQ31W<{3fl8uVS7!D-%zO!(D@(}jbX%YDA6S*xm=7eHxxut@PM<2sImKjNbLN5g+_cNT4s~a(`#5b~!'
    b'nu!Y{AW8+dlNULQln_JGqp;6$oXqLo7gN;J#~68+ZD4!F;(67+`>iqAg!opns6c}*0P(<e2Q-^r`Xhp8`dhtrbaDqi!n`PtH'
    b'IjDK9}rH&3nSwK&^Ov(MHLNM{Rv8OnH*6kNzZcqQ)ZVm&qNF<`-mLv}c2~W2vNGj*30ggq}bNr2|XXP%u9Wivd7%UIt$oupk'
    b'b@sdTGIUo=E;2#p7!A#(3gVTf>%N-V&TjIC$MmCYb*f+W89CXW}u{Md*a`8tdI`kEOosc&3wgc{(%W-3#zo&px?vX>dn@W}9'
    b'cXCSugAS?fVGnn5Rrn`y0xZ)A0Cuu4-7TN;Y?g)>7?a&c2U;Rk9%u;c%Wm!CQdy#OhFX))~u@cYr=0NK9i2ojO%~GP!h!Sq~'
    b'=XBnLe`%p@5u*5j#{JD4HSw%+qj+_Ms)Op$%sl~lM4^F&LQuhHG`ljKe;yWO^MmB}U!7lJ0t=1XaVCaENDyDTHMhx<?N6bW!'
    b'ryiP?Kwf@YyHXYq+Wb)(5PKbt3HIC?;}LMjL>WuZt>2dPYu4w)M4$cs$czMbiDK;g7-mZi5e40Ps&!D+CyS>@#~1Yx?*8VHu'
    b'|jrz00TfB?`S@L$i=lR+X}>JYsr-;*&#awC@SIEk7eQs!mx}GV{D{Wo3T3A!OiOPbVg4MU5U8f&gJkIknXnD~+02RH-+Vyx3'
    b'~ox&r~XZh#l5ZG4CnBG8R0I=BaE2k|w(6B7)#v*HKDADudUOcB;T7Kn+TRE6-8zxZpcC*PwA;T7pZxmS)@-06f?4G$9$zK5J'
    b'uabzDw^6JSl3zY;u)`+6SaW~6D1I?0!@OuuK&>$wqEz`;x{<j5GR}eqy1*`H*1D(Sha8m%<q2g3ukPd_qTU0e@_$_I2Ot>la'
    b')LXCeR~puQNp-TKA1|}Ma$b{YUs>=Ia{xIj!cO=`HK&K%wec(o5$X-G+LwDw7j9q&Frg=TRB#eQh(Bchhdct{!9FbDEllVs8'
    b'X0(o%PDFAo)VI$1nDVZdukw`656K(`>El7N<g3zBB%xpRuW-^N?@THYN!MsD&dGqfT9|*=$;DSn9$SgQ}NszHxSC_kcaa<*o'
    b'U`!3lkbFr(5yF)8BI;8V=x02ZOzyGB%(6ewE79sG4B;Y@PssZ9_1V!<=wXI*YoXLtPHsqHaaC&kIVZn*#fI1Wv#@$mxjw)td'
    b'=nGW2%!F6!?fpUs4ZqImBhZ!|a;4k&}gqnVO_PTLfv`LQ5(%i8<lZM$bss=p5w-9w*Td@MOH_1rR^jo^sV9&22+=Zssd{-kZ'
    b'Bhj(q_<CrMXtV<@Jt9XuFb0N*be$WYzG3TTf?xl?wA<{4rz!p_-MedpGoCuDe2f5W-%dh{YyT1w#vi)4RvzGnldT#v2zTCal'
    b'gr4R4kv!0)WGXhG(&B5`QHv@lz<bQYAhnGE#1<RI0n1yaQWLG*e32)@HkR|5W*(1%V#BKk1KKER+^~G^pl%DxxJMv;%J?wT1'
    b'Phma<a)%LI53sfG_9TTE|nKw&xu}Aky6Akl<Mn4b=-Ak9gNSpwuQP^yUmw_F@FZ>j84c-JZkc-_vQy|tiPqiBV5tsQz7E~7-'
    b'aw2O3m+hnPEP4-X@K;LVg}{`$`)aT4(m5#GLC}UJAsuA1()HA|Cf!6BQE>@X7hCTPs^AKn12GvQFZF@vuy%HM#TI!U_R{(>O'
    b'rhgeEJQz=1QuoK=GZF(QXaaDI0Xh3|1v#(4QDUq|>qmC6B^Bf5H^idVUIRe6`d=@+tZ{U+YUgr4J^0HNmJoJ`J%Su=?BYtQe'
    b'MfLN-{SS^`@+}Q*)?~PKPZO^lM|0Y5wA7w#%S2fJl9i?i{!*$mqsKP;xrRzr~K$9zb_*85&VdI<1%#m$muHv~=dyY`!xkr+6'
    b'<4*oHrJXx|uMs499T{t#U)qyoWxftSDk&angK|h_xG@!|bTn2ZJ(;dboc0e{5W+?^9-%}JP3U=)%IMqw<8xY4yi^!cTpAfTE'
    b'JGs2(@sJ|%n9w|qLJbX5#%5qJAjd5z|i#k>Y?p4HCVTzq*z@aI!x5x$z;yj{r4d?eO)V0&K0_a-csalxE46Zg6)hQzdU?1H~'
    b'Hk!zDCw^FO>L*Q0B|a*|(NgQ-F6EttZ#ej|hJ#z>G3w2*K05dwKjyMbS`s+;P=iL{Ewl!64k@lzNmPU_v8Nf_tF5dLh66`qn'
    b'Ag|0XmF5<J4(<q8yVVEgUv!GVQq1%r4(vcQ>S+;!&Gqy^lpbUBP1<XrkJloINT)Id>^gvzJjmf<QuhNJBM>K$a9Nb9WrgmlG'
    b'(W@;IP3&+%w3MI~5kw^<%tsn!pB<C&)bSD;~i)E#XmA;_3iSc?w5PkL8(o)r{-V$zD;$7+`Q6DT58eK?2y|@2O=p~d|%BK|X'
    b'P<4NaOF#U)0fo-KoE^2Wj4~Jbh?%Yy)MB0<(WUj1ltd|?2fbi<C7=m4*zT$pK$L&6;=&JHp2{mr^~@~8iqI*{<?-&+-PX)6w'
    b'C0Mbl_Gc}Tw(~bxQAf)18~8FUdAJ!Pr%)<T=Q>wmK&*Oxo-EF<-Vc_V{I0mPRY5s`E{QBL6N*;i7m_UyZVM%%~|*`d{@!87o'
    b'njeOjbMLBvjHhiJ1UCpn4fAebH1UD_s%|>d{|cEhNpy+3)GU#gV=}Z?N(We@YJ2BnaGRr83*#k(})ppGnQVwe=0=OZ_SrU;f'
    b'22s1jk^CiI#R{HWY634TJdpOl~M|CD|X@{4{Ba<=GmkQF5`2Pu(Rn+c6Usop-`yh&?*AC<d>9Zw?+cdPV;xAEiOYk4&PkR4x'
    b'fRX@jg>C^O<j+@!}WJNnRp|O0@?LBtOjqJ2Df4<iO_u9bIaweClAfJ(rKgiE5qV?px?I^Ric2?9d&(ZF9X5F+$Xnx>17LnkH'
    b'nxD$PxM15A(ue+0nyOp^)qB0Sa(KgVSKr>*l+(^qpLfY1ou#(NbFN1|*>NE)H*U|=a8mnmDA6mxi+Od<Qyn}DI8^mHarO_3Q'
    b'kdp&u4;N9miSX;>4dJo8dmRqPK~fHHUAQM*;yv^IvZ6Yc*+cR5X}FF>48u^5L|SC=!C0qpqv=>I&*;byJjLH6$1vsptqI}qk'
    b'M@L_ATgQ|H?7JA$x)n3>dLE8Z)IT{IMqV1|3z#DBcdGFbU>`2W4UEDI?~YYY_TD5IYG}@5$T{PH;D%YlO-Ozo^gr2Brvm&P?'
    b'PKg;^(+=0b7Ly5ZbONd!XmMP0vD`wh9Y3NwmmZXz{YV6QP%P$YAKwJ0W{Qn{dY2c+XnU*3D(M5&=Zq2BnZdA`h!o@zua%XK5'
    b'_de;>puUs~w6FDNmiB2u2F<)(BD1Mr`E3^QbA(^^xtY;ZsN8+hu3N@ndhKys7;!KOJ#7(-LJab^<4E&gIVdp01$*K7LCOrx;'
    b'?rD*dlCaGkxCgfmu)tbU>_8EFk$s35@{d5$Mf??5909eV63#T6IW8)?f7af8Wmk3@jY|x!!PM80XU3tal(LEPnxtgN@uICXo'
    b'_u}3@HlS%^|`<_E#2@BQz96pZFNR0=i+uJqIbDPWl$r@`tfNzt{%4;mQ4Vyzr~|0sf)sZjOT=N8&YE{Ay%XjAwISi^#^8R{p'
    b')i?e17Nc)I+6O2EK`yE{Hqtad(!N?}iC=#y`%gEl6OKlL<}0?-l4jN%7Vtohscg1P{@<rGx|ALiRD=Cg&#@-zC(133J(+BDv'
    b'Hi<{(78JVulAo~%Sn?CDezGn^$Q)>GXZNM7i-r>P@=H}0dCE=r7b25Tq9w=IGWFB$%txH&m7R4ZL<9dUp-uAT;cB<d!Z9-f4'
    b'GY0mSy$v*Zs)-_foh_~1nvsmRC$5H-g$7C~9W=F|#o848i#OH`id?U%jMY4)v<O}l!0npR<TU&<+-w50U*5^dow=_?W%m2)T'
    b'-o~@yP(`sjU~{~MF>1C=61E%Jmq-Q($I0p`8Hon!9gd&UB{rhKVi_0?JQ+Na94}_8r+x#{)u?i1^0v=Y3mhn?w?V~7slt4Fr'
    b'}ET<$~Ik1yR6n@QGqobq_SS#<;X{DFS$O1<mwtos5(`^@a&F6D+NqwB1-Tuk)NkAx7vT#feB3#)P<=tY3DG5{u9m819_63(x'
    b'W|@g+C#;_fol|BJOPSs{X5LfKOB}Z#B?%sSFUKNY1m8al`nh{+oqv(gHpgba#*uDSMz)#=ClAvZ==meNDgR2_X39)-(Zx=~>'
    b'cQRMY{B<R-Kx?|sQx;Y^cJdazfpjdhZDobG=n#r^&myZbTf^ytA={ukb;?9pH;`#7&@t+;e}9G5e@o=1fjSz03alfHEy?t|5'
    b'J<;}ERgAMo0(E2+{_wXuOI_Numl+l20`G@**G7L8=W`x_HBbx{eN5X=96BZc#9qDsQE`5$MKo>a$iZ6O$k>ZL%qO;!fKMye4'
    b'P|5KMHcvk#MR~Z^+9Z+{D<zi_M4?Teqlw!pt-D88j<TI}(ILmmYvZ<744?}F83P@uh>9x}kugY$zb<5W^1nV<+hhzz2_d1>&'
    b'250(szPU0M6f1T-;I}qbz&;kfK=mHRR=!JMGp-~o%71*K$`D2NC%Qdc)(Q$lJ#~{kPf7YS@qx&?rtrEzKJ|mLju{NUhOpCEE'
    b'`X>q#}ZHg6i?b0Gf;;j?_hkk_19gLfODF)NLfMm(I&O@RV@&By)hw)|#vCL_2ksioS;BB1fdS>O_?6H@OYfZ7X$8QLmE8XIe'
    b'ugQi}w!o(~gO3CZSmRbMFl8jW0LR|i@(?%KqIn`jred`V3jL?QZ)RuEhdJOOwvxi3ePR#4lE)esCRiU4dz6j}JWCUOK{5`h_'
    b'Pqbl3Yek?^#T;=vw`5Ofj%|S{z6hc&ydCj=|C8plXg+IDzD{q>Alj)!OD3K$|SLmQXG>9a=l=chG7jX+T>~Ns&`}$mA!4p)t'
    b'``O0FpN68W#xxSf{ZDF+`{{UcUfPu{@3WbRyb$7dZaRRDWzGjDwh#AoEjuQMGa_Xp>7%W#67Yo*wnjzJh*xveso7`|2rV+Db'
    b'HKWykru!+#C}Q{?v-95a$Bq~(gnEmk^p5O7TaUI$%b!usa~LqM}=3Ccxc&Z`Q_#y4UjjJNGq-#rtiI(Wl6oXVPZu#wwR<G5f'
    b'jylYI7WT-LS<b+U7?HOtQs3vCX$&&a}<T@D+Z8&$L+OT-!VkKiTGksBg8+8?nJQzr;qc%|iip@>ST&YhgeCg`GSZ_VQ_H@@|'
    b'-nrO+)AXI}yK)HIqt)z1G{*=VhB4}1SyX7sYk1<p(z-|yahztT1d%Z&7sjgUt=C(6vmXhuKkSNo1;M5K|c(>0?cUD0HoX5@U'
    b'GGB1OS(PeagahAV*9AV+sDt1QMtp+<I?`vA@Fd5-8tI62O;JSpr9Wbic_0l}&!aLfL-I)Y6<u=fc_LYdf_Jq4u0vN5RkEDc='
    b'e~N5+lB5t$1iOnqCZk!6_xMBNZbGY46l^aK0~Hu~?k*j+k;kXX*ft&_C}Sij?l&EFoExNM>?$WT8O!4OO9?Y^%d?CTuS;sQQ'
    b'Ze_v%r!*Cg8LofRyGx5>IAkNrHmy_W}}(FP9B>7xG->V%w!CA<a&A-b3GZ$I1(w|%S4LCvW{F&_cGU$v7DUC>|aS!4;Fn#IC'
    b'5(hS8gq1c}Ifv;!3b?tl-EnbVq>67)dQ^G>Oyq46DVJAf(ghvBX<s;*wX6IqoojjL1Ckb%~}bx17+~Pz^p!qVpv}rL$DIm1c'
    b'r8Gna?Xl1^h*V5;hHg`A1dmoXP)>-J0HV_j7!&Qo}*sG*Hw)yG61NfpLO=|h<Ysmo5byz~*O2Eu1dY=Ok<$EsU$No^qsI;L3'
    b'&$C7$+%?LNCk5}Y!v*a}bRc)u~_V8+Nu0BK821`Bm<0z$w8k;oqo4c6Bxwp&EEB$ELhYuM<t@9dF#e3t9>jfu%9++pAc<xI6'
    b'=}3?s@#hnGTi(XoI0q28iA($2?cvjzYj>WHinrnAJkM3{0$;(O%j)?>!(r4=*<r0RV%Wad6~0{KW^FqxQR4lpjbD2%o4Sf0U'
    b'pA`L?c3Q7ZZcMK<hLog{5HnQC?Pa7)V|c=K<^aQZpVv=>b5z>gPM$0n8${{no)?xjn+j)f!?r%rf47<JhVgu(NtoIt&K9YK>'
    b'OYV3cq0kp)w1iEILTpdOtvr$yk+G!OF^1@v0&=1>5n=a9n+muiD-2@~X*L4JAZ`M%?cCj_d!1>-lX%i{W~HoBKVvZZcL!31N'
    b'X@Xw<u6YboD#+{Ue?Ab9Hyyxp{c)hM=Nfo~i?estH5ubFkQu=u`fum=N7(!jgt%vnSiM9%QEdE`vt)1rmx)Vse8+*>4HRp9>'
    b'x2bb$jrd)YJc5AZ0ZUt9)>S1fjiA5cm<Xi(KlnN|mtM521tEwN&3rwN)(-Y42F3`zdL_Qbbgwf_1uC?eCrKg>Tb7w<4wPJpW'
    b'winFyf8knd3-eO6U#pWY`MgJYJMWQx;pYL;o12U^C0*bB(vsPJ7~3ym`zdU{K>?ng_PjyOHr}9H?#vtXXYLJJ3%6wuZcDdr)'
    b'7S6YxoTP$F_G(bQ;GN-qWFO++Y)Dn<ZS+U!bfbCu`dWR<`bq6XqPCISju9%bS}18(}Z*xK$^WW@>RBN;5ouHSzQ30v_a@Zw`'
    b'UgHa@7DpS(ze>rh&1{=ztn>hGL+`K#~Q1eB$(`uE?bowZq;D6mOcw77WO0p?mks%tOZijiZdi9D7*}>IrVsr)P^Gb+%p`C4>'
    b'itYpAErjJ-FqQ!f7cf|s7M{C-k{+@IE7qaIz#Hbrxd&bBwV^b8zuRcQu(ts6D0(l1(;y#Gas0#{2u>aS@%lWBbE-$*j`&eBq'
    b'o68I$45Yjaz%POhz;e4)<!S9gzywv>4{DWz7?AGNEo;ROcd|uUgSNjo7+@F+8X;M@9-O;nu*52GB;Bl&V?Wg$;bMtR&gx*$^'
    b'z;RF8aE8*8wnb;BU0ONPi+}$*iY7f^?53D3{!6;TUV|9vDFku920DZ~wJxh@L@fnEEM0lT^;kg`ilmeZGTG*y^5ntGBArzP4'
    b'a(C!3!z6-^axWaX%O-?Zg{KZFweXZQps*))IKghYXT2ORS*+-(qD27$@JG!M?&gZM3fLmOvbwZ&g_K7dMG|1C_rXj!GdQ7JU'
    b'V{<x<l8qfrnhan65Yns;<yrxp{2EH`L+I4|nqYkC#*5@+B;#$u5EDFMx5=4kqO$9R8H`n@f_*9d(mQmh1nvxa038-VKOvLv}'
    b'fYi1$nm8Q#oUOesPfQ})x+b~4@j8WuZ_m>zXKi(+PX>|l4iA$&(mXR<OX5FUQ8u~+>){3&vd17^WBd?<7u7LgRL`pm;gc}ai'
    b'Is>ZroeU$3w<0rB><i_otLV2-D>lXtwr_`;5rC#v(jO*j2)Bf_!md~8z)2z83+M>Qwerv3sfNxh)4>{LQWXW};n`52jQ_Enr'
    b'sEl(<nvhp%fKq*YeB=kB+np#WLhi$f$=DF32Kfi6o_Z|Hglx6HEi{E{VW|_bfTl5%y$sD`gM|#OWvOap=qmI2m7sQ9DXl`y2'
    b'*<r<kf3Gy>7{$&p#f?y%PKTvGB)~mrdl*MMyVzrlaa8`e?k$eO76p>QYF&npJK6)3|yy53A}oYVAlpR{GJVGc->gZ+CXAYFV'
    b'Z9p?GrQ>Ho_?=+rsS8I#P-mjaI98RAT+#$*->3;7HW^HQKAPu>fT4$>E0hJEhm4VI$p%mq;RW!VkPmO@X}r|Kpzp8P+k!PmV'
    b'hgf%a>}g3=GUsqGMSg(?p^T6lp1M~$;F6R2%6HenI^PHpBKipfns|5JBmFa+V!sGenD;il=&oyxiRwj<&b7cC7wo$w&DLs7}'
    b'&`@RpA&eE5bmd>!C&tt-!{hMxOgWuXuItDrWHQUM*A*#xPIBqIuRze<S#%{itnG<*L^ZJw<G?f!`;c3cgo@h(})U`(fA~JLU'
    b'BX<?x;gSl_{<01r^QlcTK+cD2f$S<e;60=TE_&#I?nn##iWI<PY^IFd&%rE{G2%Bhax;w0o{p)5Z?)x7S(oRPzVoo*e|1wf='
    b'UkA#lQSX7Q{m#=m533CL&OVsl9}30KT%L;B2#SeR2qpi{V!6kCc?=oAk8@(beGOAstP4?{;vOd?jS9mUmG`Rc4Mi{No3iz5N'
    b'QY`u@;-1)pHk;C*>29u?0#E^a&ImtDs3BV2kXtLCEA{6zicJ`I}9CCFC><uaJ-^HWgA4V-BmAijX7_WZ?*b_&-N@>OQ0*)C8'
    b'W}LWd+hfh6RI=-qFdk%X9xEm3N)PcUl<8llMube_`MB&VEPj227u<}r8@2CpE)Nj-MixhH5bEI$s|hB=#z&7=$M-1<(&n$ao'
    b'rxOp<xl#FsWJhhnNZ=$%?Vyfg(1k7Y?rR9QZ^A{JOp_ak{#as`QvGu<*J)yCU^zrV0JD1SMYwO6tct?QA*zRFYjc;sEYp?Mz'
    b'I8x9V`F%wpqN4kIW-@kgWcgCh^Uv~S?1&OfVXBiKU0ltMWLa{!^XNnA*IuN!@#BQ#tvr;}eFGy)nhJ;>ex`)5>NXO&TbAgCw'
    b'uG0Z^gK4C4w2WcyRhi2tkUXpsV7_u=I^;nu1^N@J^PX6J5lk=EWJ^F_rJtN7=cr+g@=x^H1|b#8D1Z<*bYRwa4FDUh_lB=P+'
    b'oPBYAnHW*~@=tTpP{W=aYn#ZT;`jcd?6`jGg|SSpkimu@vqfXlFcpNDy_~T1Z6N+7=cu86RPy+&EqcF{$k24#oQOZPNKz?k6'
    b'qINp{MdrUvD_iBvhd9OV|>dC0f%nscO@bc*5JWbDFou8Y<kEp8+X;4$<cxnQ&1$pw?KD@rx{n+tf>fA*4{?cF=RWN&--&M%p'
    b'a-B3!PZ(u+K-;~grY2v9h^GDi@A3uJg1`+;Gc95<WD})&|2$juOHPazjba_-oroH;+7A5tUDA^dxrUfeEN9KWU3i8|HAFl|d'
    b'l3a3H3mLJd{WGfqVFcZ2a$ub_udt1hL~$ijkAG3c2Bp*CN9>_+R$s2M4jER1bSSeg1=}m(g1vIHyV;=WC%>#NvCAHk8Ler)Q'
    b'=lTBDovn!cil_t-d6XTy7$w)nC^{C#-1p}*ALIqoE!HaIkY2>;OxQjM&$imS)@u}G}Dcq{k>ojby-NmlgH*Xr_PfW#o~&1EJ'
    b'YIWCRnx;Z!|AEu~(i~DnewBcjn;jPo8UvZNy*_>x4RyH+CM!l~}{!@~RCq0zTd>)g_ip3EDGLbkZCiEK;_0->$WtxUBXlN)7'
    b'V~lQfP`{&poJ>-w5!+~oEzr>wYis-_D2s&$2!a0Mp0Gpz5JgGXocISPY`KJ`cPV{$#+jlrqZ%>KAyl&CF#i8jiFtu=#pu2=4'
    b'EA>G}S#`)7=t&gR$n^K9+GO2XX$Sm$X&tUH}YQ1lkQQxwx@|I_7%f#pM^r~x_*-`6;xzi@=#p&8<=!WQQ)l2znjaza#t(P*9'
    b'`L9<qQp@(MEF$ZARcCREc4!@*%U;&{KbtZ&rxU5ITl_W>Up(WYoc_VQB={-Of~`g3)R!a&ucVxsjD1kNe-NEj4kfbsR#lF_-'
    b'FZ>Bf0b1-A{b?wJWQIODcc{Y$oK=cnGv3)c_0rnDv#p4f~lS$PL=gb>M&Z3*gB);sy(2(bZt^|Ca<J%(uLa!e6Sf+Kylu|-e'
    b'lT$nuugnYf@at5AJ40k<8s(Y-4F+mvP#7YO*NEDC+N{$?b+*(;*V~k}P#p;=U0Vs7>g!wu}$xa>KJE_2UcrPB6V7n0amfLzV'
    b'h_wMBnPZ}~>kyAfHYp%WFWTWiotkb#*?Wk_?8Xv4+_qX3vuDIUz7;&cH^wIL3VsEy#JHv989SdPfb6W?j8_ZN*r+$t$9sCp+'
    b'8$|B^IZ8b?>sUnICFa;=@mI%G-r9dEZ`jK?VI{C}9Ja}|)mNr39?L0W%yA9N=)o<YsTyqv5tSRF!(kEqLEu3}I0C?8EAXo-G'
    b'@sOT(7A7=OTy}kDGl#QV?<p!ruijq~lN%fll&W5_`8rugO$v3|E#;7;Px%yLG=SSN7D@Z-w*#yB*M)|C_HpOcog%{^<gwi2!'
    b'H>`1dnF5!56zGxWE<+6uz?<^uLtTWfEiUnaixQa_Nv8SscBo=i(7`M39!4cI&i<@z*|`&UyAV>tS%S+9mFx4^Vi%-6p`eC$y'
    b'mm8jb<?p&8_DY@*Bgl%rBuTG2=1j<IJaL3z=~BIi<TF)#{F6PIUA)Wzv$Rkl_xHh`)$S6cMR@(<GP2b^E2Pc?l$Vp`LKSNq+'
    b'mT)J@tl0C`@vG(avB&SXb_$t?-3Hl?L+?@ZKip9!nQX*tOss*w}zi~2zJvwm%(rOu6zVFyWezmisd0Nj+W45OpMMe5(_4WQO'
    b'OI4-jy?W!~bS0<=Qz!tIy6Wiakw4QNeqsM2IncPymIFAGSbdN#S5Wm*fMW!d>vAt9>nc(;F<EQ1)69w~hdHY;W3~d85s*K`7'
    b'f?0QSeR)rE=K1v_<Sg`l!Z!b#hKa$VYHlH2zWQ1MleAec8Hcb*qe-@FtOIDb@gmMt-h7gzg))RkJCQvtT2AD=1#YxF4S7tD+'
    b'ysCa1Kt2@D`dXNm*;o_tUj1buG93C<*%~|*k`aCQQ?*rSLG&Tv_sC<saV=kWJRc*fM?ZDK!OkLdtzK^lmf}uSQxB(8c!LH=?'
    b'U|Vqb!o(Gj4;yO}L9CEhXLtCjnNq^Kq*>E(UUP;XLz7Dz#O~wNn?*gbuNU35H%jUCBy2_iYc%p+Ce7(AA8ppg6Z+H$Gw)<zE'
    b'So%2iRUmx-~-;G|r!`sEiONTXVAb~$AtD8}lLY~Z$M^d{UAp%;ghVaLy+bnYGi4OJ2eQ0z^4V&M9grN3nyBVHU%2aCAj4fSW'
    b';)U4~ic`E<dua0-);HIcfP^MBz{E+41u&Vk(XpUHB3%`6Kd3iIc#@k~aO}I_BGFjOb)L*QSEPIL)X^*gsAT$b6gz+ze&mGAY'
    b'Ljz*y_A8tehaZF0sJ4#i-_J1*Z?cV0A0plGiTbmZG;6)?5z>Q4s@2)8R5DV1z~@S){qU^pNR5<3>7zP|^9|-aRjaB~&X$jIV'
    b'rP*Xnj!B^u(u9Ab9pN>i8zh+Je~UqtU8hV1>;J_(Xn`fD8@tMi}-8}KkIQScRH*-kvj+9>AjJa;`%l%<);^=ClpwhdoI=1Ku'
    b'KZ#VRCrYXnQx_f4HJv#N1gB{D8lX8P!A<4_CH2SegjVVF%6$d|uZKEVa3VHg}WTn_imzx)#dvboUfN52KNEbXU|+8`sL&gRa'
    b'oV_=NtzjOw5`&rlD+9OJlY@f%@Wce*JSm}{v7s7_Z#?{gxsw+7_#Vg7Ap^g1BYjhd}co=09NiGcnT(w<)qS@(_x)3DXv@b;6'
    b'Cg56TMT!JT637o~u7u?kl1Kbea3^Kih0dx%#?tH_PW~hrN5y6aUxA@^|cFejyN*ldn<(Yr@i$4qSSAF-&i$$_apIA6Zr%T^M'
    b'URBNknRT|Dg)LOI4icRN*QGCTOPR-iN|z)I1cecfrmK=vR*ejg)5S*Ws}aUMsqj!=T`!0MHb1c`)aJ3a6&oR<jYQRzm-~Ugo'
    b'XzXoHV|&YAFpNKSl^eoZ9UPp;r%|^k}7%T3p0WOxLyBseEWeK-+eY9|5pJi0OB`0fEm^2ZEG4ZZ{OAI<fAji)Ja)7CTENQwm'
    b'n<HEqKsXks<D<CY<<hL7a=;j@3#7JfW}TtDs6Me5AI7=zg(WqgY6UBsqh9;3=^7lg_>OYBQ9%Z_*0#E^DQrM#3_G)-KOxSOW'
    b'01K|5pkR-Tl7j4R|UPv7JbWV{`~j2iH^b#6NG&oe1m*VjJ7n@LT+e}aiw{WiVPwt{<Ts~-W*x@+2Hy1wPAYZoUXDi^lsud+='
    b'Rg8<zE8qTw-Ey0$H+t3|pfr}I5SMzD{9l&}`G#U{}wHXSWuBeOu2#2X$EwD<AQ{o%kq@kqhHjU4q4$kOQ#orj#^LKzFZo+Yt'
    b'ZND>~Uv9*Tf8ufzkIZk&c|t>#-;%cfTe}bj4dRf28rhlAGT^))CLEN3H{qCz3{=UqG({5Nw2S1umw;Cx%2x&=)2U8G0SsGMk'
    b'5d3FC5OvExfJevCV<7T-$?^#0u;$i#0HQ=h4XsZ;Z6ZFY9x4qK6!^d;3-WR#RMF=nv;C&^BO9^t;5q;4-MNfszIo0<V!I;*S'
    b'fNWodZh^4bqwW9;<YlqUylec991>=6gpcUH-q&Ghm@pl>M{1RP}c$|6-J=hoaQXo62fh?)hJi$LGfF`KS`7+r|>z)}M1KCHd'
    b'&Q)|~A)e=edX+4Rxy6aL1n{ah;y+ftv4Hr%gT@VsR0a*<>f)kXvS1_@eiX*B$47`i<%^TLAKf{T62-MuZeD+ZGc{QKH@_&s)'
    b'+EshvU!osNVRyGl?U;)Wf9dJKl4w31K{-+zu9CuLB<~C)Cx8}-sj9^WwmO&=CPRG=zoTlBNbq?%n>*3q)GFW)B#{oR3HdCRO'
    b'3bW6or=Oe|!P>S7Z`-|c4nryg+sWI`wy8Se!(1)dQwBN$e5LutQg!KY#w^oyd~le^H72$lkf+HZ7ztt>OTN7aAP;58a2aAX+'
    b'_$}EDN8!J*Cg#j-f1*|U)`ROJX`6u4YK7llc<7~L~Bah6m=P5R*8!c<*bVNO%=K|P1&1}n|x%pn9+6@amYFBiRCjO{q2hG<('
    b'|I@(1Eux;}%V<)TtBw3>HseM4)XqR|2+iDq%TZ8(Vo}egkRaE4Y;z9s}EW(>%3@KK0C4KB&4)iK0OATsCC*?tt{y%ejONje&'
    b'FJm?DGK2SujPn08~TVygO#m@vtQ5hCeefNuCzGyoQC-LvJNRHMclwa|<7C3DDQjiLCle9@Wy!giV~)P?5v_9f&cADvx|wQVz'
    b'{Z38DCNXojjSaA$)$(P!-@W{$a$&frU)UEz%u_Dh3w!Q%}tcC<qf_IK!3AGusXaev$FD!w!?IUW2#`82WcQg48(hPoiVun+b'
    b'^P&x4p<X(M-*~Q|2HBAGe28nkm1MaN%5wVfzIps3=2d}N-=`<j(~nGW#|@>SJUmr6t2r-~r=#vqz*<$O4rij8+o6~1`g_)!l'
    b'?!{lw0=at2_1OdPY%XqUi_}Jpxfps#lzR`q**;Et}VYum{AK{i-7x8i^6CJTIzH<!gBNJavQAjyJz$&6I6N(am2Ci93)`@!#'
    b'9)h?9e#Lfa&qXD&o#@d{RY86zlpO=^*FduZ8r=n`@so)<2!V7e1)1hn>4EC54=Pr;7fH=YZAZkw?at*Ix;EZVRd4zSqKSv>I'
    b'bcwrK12fi^E+Wy)Ebm*?vBnal4$d(sM}g?WeFsjBL(w)^nNqP0zHPLq+lM~B+4f9@ZHee|&R3=(ga@lzi+-33GIxrCc0F6iK'
    b'-yJCD~5t(pA&upYG%&qq_!q?7Du~{O?YapRyo3?T9vpii7yL9`O43X#lCl%t{;Va@u9X(4Ta6^mFNhnX!!j4h}y{8jTo6Mj4'
    b'y6Im&Z^ICqmyg`@Qs`Z`dmEwu4teKbO4ga#%+-HH8Y71UQe%IJn_S(!!beuPjO*pMfN|fs8WEzqMz=Ubp2xZ!gA^su#`uf0`'
    b'nuCHklaq@vb0Z%BsNDaZviAo>!NR@Rxz>d)Hu!W)Vt8<yPei}l;m?}Mr~2N*`y}qt2=4irHsrg>s~YIifgVI$slKzw=87hF*'
    b'0UGSF@Xc^+CU7!4)+Lp>Z{2j8#Ox$n}t_1RQ+<(G9ioS~BN#{UBbuwjY+Mx3l8TFu}6x=H%1^BMdts92t+WWPbzM?3Ay+{mU'
    b'MF31i<f)hM~6VIKTY)iv@f>g|Pm@}dZZCM7vjRo)gcKMkiET6Z#U*v=G_O#RoGT{;M%M2a8=Og8|QK-!C4Iu9-+&TA#RR7Sc'
    b'KU^z$U9eW5A%T=Kb>7_ALQgBL3CNkf0wyG`3FddF+CTG$zR#R<mQww}o#ijflutLLElB`ei+0iQUZ-Vm50I`qqaVd&PF+I1Y'
    b'rXL#RwCU>F7ZpE>5zO(@?zRk0Rm|s-$96~<rsUd=Sn;)_B6Ix)k9SjBm3H;3F?>y)^<&L42;J4RNc-FCd03lI_FvDAJ2Jby)'
    b'L+}7xS(JmV&S*D<)SBR?XrJV<jY~AxU$WMq-l^N+tJ+<VL@f>jB_AaDdT{W<O@;JFv^KgkvbhQTZqtH%EH_UMWq_hUaD5@G&'
    b'A!)qgJgMPafo(sZ?#gSdV^%s2Z-+K6b5-sM<iy(l5MH@>YjcYKb)en#n5FNs>uP)lNgSst0?KRIQmh10eQQ(rWYg3I%*y4LK'
    b'oZ)Si5UAVsrhNjm(g;P%o=n>jBi5V3f;M~+DVYf~9wbDxDe$SIxY2GKyPbx;?PfQ3VD6<&^m3x2vv-1sC=UoXpsCYpK~0=n#'
    b'ijIO%k-Ht-Mj}{{8{=qt^B~2Qmfm(6SEkV!ojP_FT$ADRBL?!&Y>=r9?%8Qk*_S8UW=f3a4`#}f(4XA84dez0$tf)WU5HhXd'
    b'bw#I`GoAKr<8sV}C)D$Ij~up}&xxi3tP=fxa0-DM;ZCUb&PIKxniF(Vse6`Ua}rw{t#+AgLjhjYL1THo#DXC^KeSW4ol20Z>'
    b'O~sNnD?qQ-jG_UW&->wlpaqe)0S{qfrXPd>-f1<7`k0d7!Bi<jAPl;MKcAyyyj9GZs^xT={M-eeRJ67$%#F`_J3-~to#{|cR'
    b'@1E8T>0h`HMvv?j=g8b6&_15{SwtL28g5B>n=EY`_pJlgBh5Is@4*HsBhjrqY7n(KW1f;P+&?D?PXtz+?lSv-6-(uv4W8b}D'
    b'c0HT4Z*@T)XvMV{Prb{m;|j`$1fmCs>Dow(XTvlOri*#~-SsHmg>t+C1;aBu2SgqqT*G96$>ol%^Bu)pR)mhP8X_KGfnbJa)'
    b'R{&`71|1QqW=n>V|5BWU*)49Z)*h6!>sSIpPg1QjfvuxUA{27Zt?=}l@Dc$~yB#~Nn7Ut|i1P@)vz^0fLN|M*enp~!BU?a+9'
    b'YeXKlwUzy7CAI5|HlQ7rE`wcI_19{CE`jZ|4~nB8uF_!}kW{|D4TwdU-OhRt&BhY2mmYM%O?P8*(;#QhO3!Y#3N4^vtlG#q3'
    b'l(jS?+Yu=C*>xb{QmhM_N}_0xZvPm?Kd=XGt~oz*_hGt!5;MYC<JCkT~VBSu)BKg!TfJV-K=q*rQEe|@$eiCWI4hS4GrY^^x'
    b'qfr7sFAq#3h#6%YVa6g*1HdAmK>Et;ze|@MJxxJD<r(Uva1fqN-{h^r96mRnR>94S+M@n(Dj@a4bwyLoC`J2$Y$u;Y)xWzB1'
    b'o+UIOr!r_74`V}7vOO~ak9W1=$Z2bj!qIv#!);9O}PTmJ&!beI-0;0fOG5H0gJEC4tfq#X~OaLo<}Xom==rTC5fv|qs)i}ZV'
    b'Zv>(QZCE1<c+Hd888Rb?_ZFh0S!rvwjGwOlj{DS>#MkdFpyyB_m)QozfxUk?b2LCO40ZGiYwrW>Y;Ur~t-4-&l6nH+|;54=v'
    b'mL(~0=M?C{^hBx9MTJ`~<kQ3<5alevts#rj%og0^B-n5sNaoQ9D^!zVG?@lIy+ia1GK}x5iVPP>jFt@JQa?oO2^x3^Tz6VXO'
    b'{*Fh*SL2IF)3<c{C+nf#@PlYi{^cTY+%xMHEdyJD?Zqa9#uzku`Dk!w@nuxG&#@~6W$mSb{;ZH>9HZX+$~$eT7CuD5qc~<ll'
    b'h3s7@n<CM?wu2l1fQHgQ54pT3?U(C6FZ7T8vB^Tk0{-7}%!ANSdKX^qA{qIH<>nkK-Uc=6o8?=`oi3PKS}ShI))>(+Orqy(E'
    b'b^V$#m&?6_mI<*ZcGlmN6<g0s4<!>o5$Ik(UrzvB-Q!N55H%iV-46C8BqqT)e?xzFYvU%$#(ue=i>#+8bnCnS=YOGmsmpoRn'
    b'>>cKbJMk207!_{>XaX3vTJ<cBZti7MNwf7*qRU#6x>aF3GKr2rI+xICF@u$ME4UdOEaMk-uqCt@R9{{JGDdQU4eZAUr$oNUN'
    b'qK=a6E#=?YeIqB~pU<0%*-LNDEYO;A@|z}lZaPDn$cGHR!IYW`^R1pu6OgOS_-AU6SI;L=PhItVvhG}Wf7NV=Gb+yuekvNM1'
    b'GQA2*;4&dPc3NnK+FRBV44rp(R?$zG`}*~9?hREYmeslyV#@o*X_}KlwF!{Ymeq9*`xVIg{Jv+_Gtcldo=&9y(&GzDzBmWI6'
    b'}(Jbu>RwG>Am=C)|~$Q)vFGFq<1cQfPjSMDr1t=5uwyc6<=nXfM%?=XSljDxKQzVQyh&)K{xWPdmS?mmL}84^NGF7~by`i10'
    b'0icEaKy&tFGQ3xv*J(_{MUpoQY=D^RHfi1(6pZsGmUC>~a7y>7l>Q`K2U4NZI0!BtqQC-WJK7n%aOUx90Gx_XVY)r7j=giA('
    b'Um%%(?kPZq=W6EK<W6fr+`Z8257q;SW&`<G4GQYbsE+_uvU+=VHR5CbCc`@qC)XfSv->Tv3Q-9($2K)mFTtQ%bnP`p8dPQ}8'
    b'X>Bs*h-O1OS8&T}EMjDJl^aV&HC1OKLs%BFtPM{H_eS3lYZ$gmnq!oEY%%5x`!x3c$Y{3sj7GmcLj%;7*0`ZtXX*f2;Rg{D='
    b'eCu4eN_a@`e&<pyMzz?oB0*Wz7uQd+^X_3U+=k?niGF;ZfnNM9)q~R;DBJglf@icgg?uqF?&0ZA|YnfpNp}}0F06+!Dwc^{r'
    b'6%^c{VO?QG9{95U6q5PcrXbG6E^K<f#BnxQ$4$-5!NhX0tsE>D3hd23JTn&4Ktak#1h~XItQkn6r0LG6Wv4q<j;<v46#6XI%'
    b'N^DI@<bk5g60e61hrTF42}T3kbOi81)JG9P3v3%#hdL=9p%Lan!Ei|W!^hrhxG$nsYQy*gY`^E_u!H~4JTJyH0N^iT}mxN4Q'
    b'S2$d6}Sg2_djDRfFczzl#8yIWuB^h#v=($(2cH^oorpa$-%9is~FZ6+?0dUoxcDklfHsh*o?5Okmo)4DIN~M&lfzG0D$L>#N'
    b'I!dL?=m`{O4mP`Hu(h}u@uWB_I`5Sv9ZWJmC(CAVTVi_}X){?-ly8G95eWY-wT-tCNs-;MV6M<2Z-FEyiZE{98e;44;4xf*H'
    b'LRR?0~^17bxLF^`j%W+n8KrXH{vI+WsUI`cav|=2;L<f>Z3PVWbX$47Wf^0qHTj;qB&K-8B@i(?xbsRjVGtBnPgJkSc!*wpR'
    b'QE4o=yw45?#SK-Y=-z`UvElOvQuu$UJ!sq;bmh%E9A$L&$KY<3$W|N>HN+_P{kP|Irooyz`)PUAhW7+ol1OU&ZC5gE0JMnii'
    b'LBT>+j+;JtGue7Ay?&E%y#I0!jR2<i)0Z^>TmWbr3X%^{klKv`O_X%clvxmz&dgGf*OH9)2tr;!0n9t((pvx1)lM8R24=7I6'
    b'CVh*)1iD^0HHR81r%7D;V_=i+H^cEa<Q%CeER8q~UFFR7yCd)NQQCp>x;6S-VNj^u^z5XU-X@fle0@a6^Z><61jauKCEuia1'
    b'WD*byX%!@-at3Uvn#moD*yLglq()%M;>%3%4vtTp4~TW`v5cP0a!l3A5w86%hau4{`oz<s3-KHfF2^9Ah$#(nRoSOO9*LH9J'
    b'Hb-6E5t#Ji36$3fGIM&hGc-YG(+J@uwMxEJ(<p6m=dSu9|fnWK>r71G0we+{Dy30l9>}g7d8FQb2Mtf_bQxGhK)ZVvkLl3d|'
    b'9%UO@ZB=wbIh_WL<}|9&)Q<x!=-4)6Ug->bQqQW*Ee1exg<&%R|T>B>VMk&;>10UUI@)gY>jQiq=WFVv=r2Oyqe?c6>y9Jm2'
    b'K3K`^Vh8lrVL%;9UFC|g*ROt*B*+ol(8$-sC>8+7<M?mQ9NFPI9JN3>J6)9QLps=LV=ZMf0v0O$R+H|^EQxn1l*X7nUaN<kC'
    b'l-{4MQ(&1K7-oNnB_KnTxDH=nsMx3ir=xSuT8m+EIuuD<xYNWdw{Vqkst5Nc5<h&G3uSVFbQTI|Lz8amcM(j&b{Ay&s8tt!U'
    b'0H9d`%;;(U&FKnWEGMaS$Sn5%&O>`|Y(|5*Sp_MYinw|<suQ~SVuIey>mz{moo_*sCRB|$dVS%HDx888N#k#r0~Y!{{Wn8eT'
    b'LqmDX<T@8Sp*r}Q_^W6M5`nA+t$pk$gve+GovAZ{9JwSri_l-=nUPd84X3Zd_(aQp0MW1qwoZ{Du-cx!`(;usPLz>j0qM4{>'
    b'f?lpZq${pyU8Q60zUn{T-LGl8;U=BZ<dMC(d2!x@>;2L237j&qYC!);m1xhAt)<%YFZ7fq{_6R8n4}f4`c+%B7=Z&1+h}JEz'
    b'l-JfTsrE7kX!m=?E}G7C1b86%egHZuTE8kmjrX<mkRBHVl`)V0Q^mLC{^2JrO1Qy$|0YO>;HPW0+dhyiBwEQ$>X2_XFYy0+#'
    b'e287KxpLye_h6)hL((_tg;6U`Q^Syn2dY%Pqdj>!Zt$Jt_(|}J`f=ymv+VAOfAy+;LdV>Nfs=L!%3Mg3)FVoS|&K)*oh^LHD'
    b'o)S%!;UU*WJ)(D?ebmRh`)ROt;O|oLs`g#3Bh#!4SvP)e$Y^dDO7`=kjtowZueh3-aOA62REP@SFDG{oI1iS&4ZZwo58qB4P'
    b'v>zRFBkQ*)f`=jrts}4oxTQ|9HQ@VVzYm>hxWIAS=un+FSy!BTs{kyISo90YYpF8oxaThZ9;mdL93&)<BrV3Z)8TpIaSFs1)'
    b'b`*Sb>TQuVr2NrlJD$WGS8#n{%LA7Q{Ri=-KYTm3<6Y3u#m`_d3dS(xogy3h%;zeu^T%DTU{91;NV?QUFi(gp|J3{v9@Ds88'
    b't(q8_PK_2l_CC^d~96yVWz-&I~y^eB6mq!!BCR$6#1`|6^~>}}2HInK%OV+O8@%1+!jUIdGk68RCY)D(hz(zr;MpeLjF2r(0'
    b'qt25h9BF&xPovsM_AHXF<Lx^ju<br?m3Z4q(<ykCNn#iXzr7>x%Ndk8uSo4*7iDZQmrTwV=ke`Efkao&(9IOjl`nrZU82;<0'
    b'Ot-K}d5B1B_sDnW(=xB@`?8l0X@(J4qzs{wXRRNja+#jAE@QbyY95Yi!KXgSip=Y&Mo9aM(Dk8e-ix7f3Jm3j2jS3+p2uIEb'
    b'+IaoF!3*_q!53fEG@y*%!ca&13X*r79{mMq|jV=9)}pwm9~mJGaVW5m=gEklzgYeua;p*7EhVVfDWA2|A1sV&u}}yfm%6m?F'
    b'oO6Ry!5q@6RleNi8>V#~)N}NmTaLg_Y1gHM=3(5_Hz4mLfkD-#qriO{NfC_->1Em(a(KDih|7;ya7syv)Qc7c<h&FKWyi`-O'
    b'WxO8UHWDl=|P3k5J8V<XEGVwBu;s<)p<4=j@e@j>wdC59GsX;L|v&>6P=-*m9}h*{@$2E-y^Dm|>N$2V+kx%&c`(MS~Q9^y_'
    b'&iu%pl{LgR8@BWhgZ$_ga*2C;BSJ3vL5Y@i#2N`1S$?4)-mMq7+S1KK~h(hcZk;EoiZhRlf`o)VV)<4AGmV`^}{3Q$ZV&LZn'
    b'JolYpP_Dat2i7s_{XTy}_5k(wro)ijUM;WkC5W!0mY)^}r^-ps%gTnsLGtsvXTh-$xjvmU;Dkx8U;A`8W0vdNIu*{BmFwR;8'
    b'7@W0@6$LDu13o5S3e%2s+iH}+jM~k>%SSjgpy19m1ge|H0^B0#o46oI;_8u@%Qrv(E{bz0w*T|h;2%7Kq9<s`;pFG0WamkoJ'
    b'XzGE4o(S%=IJFMZ)WkA^ked4da){d_SfOPmX#3SDm?*oJ-{vriArSviVGcR4u==h~&qwfmKUwdBVE&DqEZ5VZ35SFLQzLKR%'
    b'AUqR7PolMf_jU;jzbYB!JN<NZ=*W~-0_i6g_@8?EKbMx&LGONV}^Rm>D>vIt@-YoQd_PnBtR(Hu8pS*SZx$YwJM$xq=9WN|E'
    b';JESsp(lWx7r-bJ*I$sGnRNZIzm773uO%q-Saci(z)YRr(=-Vb`U;p_LF1x(S1;zjL-22{$Zf5kFB9;G#r=<60-fu=@P_nn5'
    b'7yAl<Q%<B2jTSyGf1WGVFqP~))5l-*!E3>4e|%p3f~up8M49+F%I;S#o?|l_i<0RYXsG7=)9IO)cCu_nPv(kPcS7vxaJWa9Y'
    b'k1Si2blU#3bPr`LXG)`nf1b8jrBWs+tf$6sVHC(T{0tm0e{b+C%!m>C+|^eqPkL_YZIoPkylZ2jv|xwNo!whT*ft^)jFz`RM'
    b'sN2l6j+N*I9e7<)oeZx)FV|aVXv^$cqqTk|^Ughh0Q*N%CP)N+{al+e{$fHf_;C8emy6#2|W)r~~qzdNj?756$RxKAx;qnr9'
    b'~qtGG|VYQ^j1AOn76c~lTdrLv5fh7z5H&(JciilHlGy6xeB>orIi;O*6M?}<Y^$!G`Gx35;+DYA~%{^@4+#aUtOv1arJO7{2'
    b'j_sw9rAILTbQasTQaD($6msnzU?xHxE^rm^^7#$(%3PSy;K86h1^nuwd4Nwife8ngcNq2}DO7{vEmzTj>j^?iBoi{j#D66Kb'
    b'ZeOe53^H6&wU~V|vui7q<m6@J;fsap5(-4c8J{fsX*DKqF5BHsDXWN^(VHka)Gt(FM(>LecmY{M?Jc0`au9CUa}>Qqq}!%Ud'
    b'hp4G9IAPZpuNXAnYtf!hm%`j2=(Kz_|xx8mMED4b0*W=Jl_N9^=J&F<8l3O=-ZMqk7%Z%s7oAr0<D%nmo%tMmI$GPy&(>!U='
    b'DwXXjVp|7a_-s+v<1VH~oYJ5B`i#b_#QEj@K!oA!!J)&T%3W6E5l*`a7pYd;r2m7!8-$?|#Dv8E%SW3iItD{t2pE(lD{sAW1'
    b'2xI6svK;nQ@3OZR3po>CIY7sWL<qnJ0@w~$ATmbEfrJ)souvs7K_c><!@46J@O`3PULg{H~&3cyQ`%jsWNLsl~EQNMK1b=;j'
    b'Jv>rmTRgBI^RR8=Yxv*>p*OHNG$3?i{TQ-4*5fCp-Vl?Z^1Gk8mB%Pgn$(Gu#mJWYXKH~ll+z3PNN8u*7?AFMDKMZCx0l#;M'
    b'zfUTk0MTD2d0?q9fh#CIlZaqcU#Zbh=74uVEKReE`3(-|J*7IAm%NhMSUwXn12}yXXG*s?Cb?5@=RQ2O58L(-r?|~<LAY`Z1'
    b'xuNVRxv%olc+>^XBy<G8L(!<l^8jtX?4<WeWZrm0Yb~hw!zw=g*a4cTw>1fbT>k!t1)&sH#!IB)sINVb=fuLJS6YvBne+{u`'
    b'zY3q>nc0&cs$X4R$I1E2Xc&MP+L5c@UDSD`fI3<f^*skGXTLAajKQqV_qkMsYo_k^n~(N1&i{5Up4ZUAIBHn%V1Xuu8r_r#1'
    b'D|oSD(vC^n#!VowR2x<5YWpyZ5n6qMz5S#<!uDKERkjRmW}&XpihD^g8U7pln@h}8mL=%wL<uuC>Hm!Gb2!XvAvN6U%D32^l'
    b'Vxd4~y%k>EqT(0X^ZdytW6Vf(AU3seT@1g^ys3HN|Myu=5aFzh@eWb?CaHp=-k<aA4@wo>nDNaPO9%c_DEvfS#IWVJ1f>syj'
    b'B^{d+q5I%)Lv~GY3VW058Px5fE(<f-B2@o{pCJ6D2iED5L1T^^ug!Yj!3xW2XrMu-bl<n@F)dI(2evkr-RVBjxoYF#@_@c#Y'
    b'l}YF(K&nX(61^Pr3t)oGED|5SIDh?S@KL=oR@rLW+|0zPDbfrUSW1L(?WkyYTEIPTbo934$_Nd9X7ne-5Jup?GobC{x>D3Xw'
    b'2A(?v+Oh%i~GrIbLxwuRzU@|4C2SEVAV}JuvPdzoT>yuY%ULDYi!$4Jd{)^Kj~lnx@j`?Sb2Ejto!5p5e*p@5s7%zq2kH1GK'
    b'@SY-?%z0bAPt$oB$bPGe`k?`nsz*2^KK$Pn0dkKiiWw1~BJ#XrxZFSRKaXWt%rp3g~cmvwQiO;xw~YoPRtKlOEDj4RNQ`BL>'
    b'QxIdXMjX}2A=BOBM=llWA_IBU%3>bq^T!@JYYjvfjo2pC@^8v?mDd#p|LlI&ogUv-eybQJ##ts?mA{Kp+!6(Hk6EgUUn9R%I'
    b'RF<+*3oaL`P8mE5*N`4`$q<@G32dfB_)Fj<C25HY21Y}?iw>;%w;Dhqz!hL8`+Pp2HiBp3-GgRhh$ACriOEZ$D6UL!84`l9+'
    b'(}UlTo%8_!~3@eWcXeU!%{C!0a!<-1}=XnIzi>)NPyjpEqd(}o?GJLV-`3e1hk-2kk?1L*e(mMs(#yLuR&&O<zl^Lh?CbJsU'
    b'8nWwfV)!8<5sSE7fH|bOgN^b{;HUv;sg=3&7bBe9`x?6ko}E)IX32aNra~Z3aky%U<%ux3C!WrbrRf%qnS>a2+y9nCqwX8g8'
    b'_?kk>$-7$%p-L&#DhUf@Raje^6@lG=?<t6k1REN!%YYA%l8SlI2PZQE6l#wY4aAg89T;lopSBy9(EJv#N1z0A0h`#Dh7RaY-'
    b'M?Sq>E#Fvz>oTH_LI=Qd_)yz>sgESY>M__GZHin4=6)ye0znGPF;g`W&``r7AvhEYrQX2s-cJp)csQBDv$Z1Z24P0YZDv?f3'
    b'oj+5W=Lg8sMvN|jEX`ar;HIpXbP0dr1muW78lJTMgc4HAfT-u>&+1Wm)HOH}sd-571vsgF>`=)%A@uLsNV{58hh9%r6uv+^U'
    b'DG@<Z76%4E_vS+;E!G=qgS1`;~|$My>OY5A{yunSL6E(`T0^-+L`bB8rc|VQuBW4a!=hZN0psiR`zmU*~yJXa%g$nKG&9K3~'
    b'Vn%?k>N0+Z<nZa)H^)88#F0s-fHGAo~h(B6OI&oM!fNpV`ZiW;d6bHs_kzSPI1im->Hu*8yHdvHj=X+*AUAG!g<Kp_kC4LqI'
    b'xGMO2y;6{RQ&77(6|2NqC7tbm|21q7vuQba&R1*t;lC7}jFNJvO8cmBC|XLio)&dzS$d-_Mc^L>0|&-u;X-I>`lXU;iuMp=&'
    b'e=l$Bm*RRE)OmEJ1<u06E-FxEinHh)1mD-@<>H9mY?<=u27M*ro=`XkWL6U7D#y{~%EkD3`Z#izho{90{3fvT4GP@oR<7V|q'
    b'7@vvcCi;^8NQ&m>{>Pj+xjLr~JXA8(rA0#0k|Lb$RL<OBI>N1{?*VU)i*&m+3OI{XD>71!OElf>RF7#NM7_Hos)xL*FI46{P'
    b'6^ZKBpsb(8#ZXKxnz$uAO$AjYatqCrn5WQ7O&sTFPV#@98p9rB6q;OT4*jO1Dc}EIOMbtnj{I(!s(HJfEG=+>jPSCl9L3|n$'
    b'Z&o0j(QdJOJ85G!qh_O`&!cK>G|k%W7%+@HwQRl`Wvw9!49Z9&M=7>ZjtPUK}mvl`Nb|cd8QF<&t5kdc_EB-^zhZlqs|*M`c'
    b'g$(Z5^nQAZU|Ch<Ellei<=lY8{9l6%xq73A;z=Zw)i{~L<&<b?g7*lJ@vr#)%PpMKhtqnam~<)282a#VNAjt9W0_fduT7spk'
    b'6lP2Jr?ix_j)B`nruH)-Iu8ku^GajZG>(<dMbHCvt*SfAdkykB94#5&NwZOHMTZXX`OgYhQ=nv1wCzbfPkUX61?GiLkliw{t'
    b'4t89|SwYOJ@yh^pI|_2;k;I8i5qB>PFgc}CncQ85se$|?nhfn54`6kJHd0iBLKcB&4;$?S+sDVb&jDvqM&q1WCqJphWJe7?u'
    b'@2fO-jOLF-}UdEmz@~j{OyCDY$;NAI~eMxY5Iho*%)shUhP|)SFz`!Lh320lZA5!srQaMM+88LqVov&$vS!Xa*2Xet`MKL!6'
    b'#YZ-W}AH$^%MP+GZHF=2CJqcLxloy+p~4N)|cpK7WlPcXOY-TE2*6qN3z!%8u#v*x4A61FzyME)A|;j&k&fLiS%z6B+l(!8e'
    b'`_cazJwLZ*nD2*v$~aq*d(xcK)HE#?f!!`pQFk5@_>Hf`TWz3k@Qpd&{)YI+hC{(mPbbkrjLQ;{y@A^u53zFamU>P)`>H8IL'
    b'jo9JZg*qQc+@mcr(|4Y&uoUJ7-#ZE5`X*$Un3rJmAToEPNkK^JgVH^oHy1|<2EL{?QlvJo8A?-ul0i-BL9mUTIhsS00K=KJ>'
    b'n}vt@&teLT88gaJ7o|o=M4Q~+!~Lgo4a#Iwu2I?ZhjODF^-yYfXm~UFC|w{zOjXKbcLvp6GEXk;qNln~w)fNA!4}fz0A>Ld?'
    b'7n4AV`mNhuT5ZEngF#c3-mCh3hxl8|2134y@&ZHQ_C7ZEj8=((yofGUmvALghuFXL@$xNbAKT^7ay#p(;#8ZeQd!!_qZd4_4'
    b'oHna4oV0zdObiGc2IHql8OAH@J`gF;~R5_Bku`+NXU^qxVw6iq9_Z$=V^x5vTWi8%Ci01>(C&uL(L#(8lOLi0{@{RQg5GC5D'
    b'g6bwo)YG@y3Y*r_{`^KYH`@=?0H4qsACt6v$St^>C{6zf}|$)qb(F3h-2w;BX)C7ZcN)lgfoY!c3?sJDQ=sUi7fksZ{ad<T*'
    b'=kTQ$9i;Cb((^pUGV^op5eI?C9+}1tBa3xPWc%i`aI5&cO?SM^WNnX-8-w%oL32OBGWonQJU#vD^@-TXfm{)dOE66;zdZa(K'
    b'Z8Ri0eJl6L8%nA3`ft|@QVzV;SdBGQnLZ!Vmvt^Ht6}>8fbsr^qI@DA+>P;}FrK*(V-gN$djsRmHpuLV!7jBgNy<UW+=+{0R'
    b'c2&?;teCrNGCf8L$P$#Wz0b&8lIH#N>dT$i~J6nu1aIKQhV`ke%k)T0&{{QUBtIFeIV(pNE<=ke6EIn&#pH77Mrfi_6@G&Q}'
    b'KR5mm!~z)z1E0+u5#R^5(vjg49E^8q=}Vi1|%=esTIXsjJwB{J#O;NM#ZOiI4V+Qqrj@q-stjYzB}XV@7I9dYQ(cFw#WkI;E'
    b'sum`3lYB)<z7AG?qHMb!M7?zvFVJGZr@l2v-1%e2WVx}$e)h4G}8P9@njBY7Rdr@VR61bV)ZN{Y&)5%4N$H7=~nlkUOl{(VC'
    b'7JBw2*aHJ?lV^5lCS2Hw0DHXzDLSXN3)uV0i_3@tTc`V+j4c+{HT=78k%)`#jV>;B2ByRKQTlhMsEic7s_26~cT#aAtUW}_e'
    b'^<!GWwT<Kuxu<d7G4dndmm{HZIPYIoeCvOT@g|!xs7YRfIZCd%k|9ktqWj;(-@EUjnqQaTY=?VFrV%a^-80I=Y}eixciMx#T'
    b'0}#3kHzkL*wfTsNp=5<%ZJyGjwpBTmawZhcS>cSdJD*tBGl*-_b#p$c;VM{^=+dZcPWWBT(>AGg(=%ddDB~xvXguhNv<)}Vk'
    b'3F1StK0W>n5HHuYGPQ`9cW3)n;5!8{V(z+gAMjPme_m?^EriBE=y=?}y%0HcqS8_bFi&fbaHVf%;dyx#z##k^P=C<KWE7?)P'
    b'p=k}NS?64GB?=Cp&q!c~-`8OjI=QAG1f^>tL8RY=<7RyY7@jgl@1lD<<8`GBMyc$1cNQc1A`Nw<|aGC+#O?)W!I8b|^T0qIM'
    b'eYUfF@IV7u!N~(Pr7gXg)^E3vA4hEz_p#9eUH>4;>b5D|O*SKqeG9rQ^P}u|cyjvp=B<hWA8P0Zn^I@m(k@A2(8y6_kTh+^W'
    b'm%mD%f}MlO{p+XU4PJykQaxzZ6(yF97b*06i#UI9pAwbYMQ@+Wwj2|u7B2bs?k$WD0ykTO0!;Ed|D4M*+qhh1Kil7Qk@p3@f'
    b'b-M|WU}ihESLB7R2cI54euc?%G$Z^4Si)5=WSd*@xR)C#{0a$`@Vv6YA8BIK?B%6-iPszCBnE`HgP3VI%-l_GFREQ<0IZY9l'
    b'eHc$3!_=5(ySQa^0z%oYS8wuF0KrPpf;6&lj`0#rj4JNrGN-S2it>mZuI|^w`4gJB4>B6UR_@rmtzl{NldK`ASu6?Gb(V;dF'
    b'3fK;R`VIAt}=%u?a1%eE80WoTRl|7xSpxOXLXP!G>?EmiGze{kSNVfy}e>bNCXE0hr&6zq~~XH~DiqC8NF{{<~&I@VCC<>Ie'
    b'+$_Bi<A4lndi<@v1pHui_#8D>W)L@PhmF0>;hm;lgpq-=Kjh(I*Wt7At%4lR1j58v%6eT?|pd9xGlqg4QbR#${ScwF3M++Q0'
    b'z?#3{Qm255Gu=5e!H~x|6ZDaN^r72V*49C#D4rgGJ<vwgl}H<G$Jy=J+xc$6xt-X%d4GfR?qRLy_!<}VVXf-50vF!TTG_sY>'
    b'?BvN&wYY{`NOT1{J@UWb6t=3+Jnyps@El7QLSv69cPvjmH#ALyttpwwgq1cg*_IPrfjZIdwH<(5bAY_YH%w$%F$Mx;8316VU'
    b'~a}nP|0yP^>HgRe~2;m#Ty^L>*8GRY?4ZN@z^1$134|jO%cOmvD|3N7zBmB%_25PO_I;Ayl25jZgalLdgr9sD%LG+U7_75Fk'
    b'W3;!#FuP^i-UG{o)zR?<beXp7W!H>G9d<ph(!sOyw=d9gA-gym(vr_!3@GdB0!_u*?Q4gKm0x$(My>j2siS4i@`CF(z*c_$Z'
    b'FMO#bOYJgU<YI&oUGtth`A`7n1b#(@$m3%xnH$+2gqoiQqXo$`|rJzMQ+Nq+P^5RLl;y;oCiXr9Cd>)<><!J9oKkaIUyVb#Q'
    b'XLs12J2*Ocl5*>pxPJ^G%F*#3a_p9)lUsLb#w`|aA?>xQ>~Sd}|GL*vj?SKhs%rTkCRBBFK{qN!0iWGhYD@@M{#0`RJvmqB1'
    b'eB1yU%!}pkmfmjMX_S8#k-XhGVfD=&!z_c{nH9?LC(VgwO5h^I=|sVt`=>ci;G<|pzV8n-nBNTOYg5q8q*%`xR*h00}ObQ^6'
    b'rS;i5Lg)59l_5l}x*Ko_xb)I(<Qae#dQ5=kFclj_a-?coLV7>nJ|p>bqvSxTu?=>R<6vjHTbkmAqv>&d(kZP;)um{`;1@CAO'
    b'Ee$tw3>pOHa1XkSh;ZNa?XAOC;sO945`(e<C17246QL{SO}{^uw`8U@fTdi4~p?Eg<GQI77)sB);$N~!LR3Kp)%!fRAW_X3d'
    b'XGjwMQxqhcaJXZ$S!Kc)>nX0JA?<5t$Yo>Pn0oPHEdr(GXP$X#mB$8~PG0E=kVU&iUFEU1yqen^ehj^O*k86I68%r3Xvh#n+'
    b'h;sBq86iO-G+!Xdvn(LdiQ#`qa(O&&CwyE_A6Z#AjH~DsH98&VL}>0cOidQ8lIp4f9fl~cs8QU#=r0cEA0qqs$MxNldM}g_7'
    b'8Iskn@ttil>S(vlDBmK8<AR~dmCX}O?9`YInl1W=bNtOgO+%oE9;v%(%W^<B)j0(<28@u%sB97CHkCEj^3(a`j0+q5jK*xeY'
    b'8!ZeOGOR81ZQ{Xj?%0@==aH%IZCE=!Vldw~l^LkD4Bd3+zp|zWu_oJ~e#HcUXtH^m(q3rncZRI89A7MA*07wJ&oqGT^c{AIT'
    b'd5F2BYZY`ZlI$%1Lyy;dm_>xCt~s`-Z8w-+nn6Y5bEAGuY~z~LKDWo4iFv^i0H`=X4BK^58IivAOJr50S@@-X=sLXM@;F?+%'
    b'Q+5Z?WdcB%YtvQ(Jw+i`Rbc^>(M2~TkZ5J`|DmfCBg|C|&%Z_V#M>#Lzc}*0-BZ{M%k~_1dcw2gtwgPksxe~kgEPC%e_iB|q'
    b'iPw4XB(7h0jB4Oxz*`>0g|Ef<)R^tWd%#<w=wqTbDOsqG+j+AfW$PneN(0|Zz959Ue0e@cJ!gw}wb*q%C%!nKqPx|y$U34OX'
    b'~itE*z|+fkGM|b0oN67l++Jr*C_4~cmI+ec#ywF8*xs3hIfh2F`#}-CSC*XZ`+A4Rsh$};3D{Zb#tjI=)R6}+(&aLx~8P5u2'
    b'f?y!5n2mFfae)fQXn-lo#a}<=SR1EbEYrb;p-D6yrJuA}9_uMu}Bp*#Wtz<?Guo<rHO{_-b5)zS=#9*lQLoj^df#^Z9m2?+d'
    b'w(Z?)}I1k+}`uW!c!mZY_Hv7nug(DlCkD50c07U>`N5#`fO+TCa<nfvrZL{qX}vhy)j#FS^J>pI1J7LccjPkotOFLhtFC0FO'
    b'@lXj$maqg?9=yo18nu5mpy1%K<U~(3B$tD!{XTO<TuwdqMgyJ?N|3WUtsqEhg#cldI1}~6e9#hKmiVm)nM^yIDa5;ONT#N#%'
    b'ZP2X0k_#5qa}-wC%(p4{Iroz<A{Q*^B$rUyD?yx^4~ga?ah4-i1~tf!S_9ohiR>>!dyEchIteUO1Gn9U7@-`rO=+|)9WAwh{'
    b'So8KWU{s&Q^#6_U)+4%PPlldV5A=PhF$<|DQpG4q0L%u@d)@8`7GqQx9-z?p*;_S4{T{={U_Y|&7GHXi*KJ=^K>K>2Tf2?)f'
    b'iO_c(r(OXFlI9YN;{i>vZr08n&P2@&9ag@xC`Zzbj_@o}KrAYqFeS@M5HR*dDe8_DSK~Kkv?F$DzC6bRRS1?X^dfvx?Faf0{'
    b'EWfd5!}&cDo6&-gF|uqWv6pVC{(#)bW*Y@8D#WivOeoBiv*J4E}IYyEzKsx6dP*|*+Smv=4I1XvFe%E;H@ZiS(gJxSR4UTK6'
    b'qOFTH}6#RymeONb%!cvA#_VtA9F@$?i$gP~F4Frd!!U4ivE#ijKsXU>afEz;<po>)n+(uXFgjij`?LbquofB~%pfmH4NC9^o'
    b')$w))3ApMKdzG)A>G+g#-xuV`4xl@toT6Rj!L$zxh6%XQC#X8m9m$@GFZ=Isb{uL7#X!jYv%Wo@T99}1;?JK=sLj7&*tlPLj'
    b'V56*Y+}J0=!XhYHa_ShWrK)tA^WPGv7LLT_Nf-+Rj%RFr?@k#+~wm}*eLT|OWD1IUsHq=9D5-sRN-kW<VKR(IsPK9&(~V{%('
    b'T6bX3x?mPYUK(bNIJD6oZV}hev77E#ufXX6b^4`I{FnEGuJ|e6Ar<wz8dx*TlkGjQ>UD-z#jjAv71yH{v#blP)90Y;~7tSs}'
    b'Y6WrqscuhWlSah(VK_5^&#fd$+u&J`I@y!Z8i4Z?jL<r|OrQGKzQDqB?OzCr^wO%N|;FLFrOx1VRv+HB4ho_S?fIRCD7$9}T'
    b'&LV96dYSNxX6I<G#*58cN`jN(F<`6VovqBl$_ZXJ3-^Ma_n_?L|;53%8KTxt<8n8RMztFGui`iw}i_`022J8i7o)xo|_2ObA'
    b'W|wy>QI~=Y*vs70QdcBq_hWfC1?<r4?lo_K0eiK31=t#i*-DatH<6efk?Q{JeGJ$e++R*3BxXDKmA{y6sG;7$Y+dw$@mF$Zv'
    b'Exv4^*bMAm_-WxHP~GYESi4?d+CPrnfcdFtew<U$Yy2leNr~YpO=%e@z4J9W?3m`v&;!4?3>F+x2Wh{rsgn~;&i(jboW(v=I'
    b'k0ur@g`;VJl29O1(jZKRuV|NpU0Y#iH;Si)=r7a}u>P{V8r8@GN~alEY;ozBD;f|6)`_b6L>}x4h7{vX6iDq0AFNS4#_pZCX'
    b'%U%6=Ki*z8DG0XuUnm@!6to6DQgKdho@=lDsBcO|9e7u-0rZN`26a6WILG3J-3NmDnS$tcRYvU~233cA(p<7c3{vZ1RDa_b$'
    b'?J|>L6>Yj-u?7Q=@gdKbt%h>8!ffrtC7w%oI#()p50Cs!2n47K&KU=rW)tL8IDbET=Q8bCr`cXUt$CAq3#O!4XH_c)1`{{}F'
    b'{N%%P?}v&vF(mKk$m}l{9#gsg)J(!Hr@o|FxueAM&L;A8#u>~@WCm|%z|M>2ycDj9tdU=tHtV@8^{!J9_-}6oxjdmXnrdt&L'
    b'Dw<#72G2#P|ZI?UzLukx}48q0Sm5CN*m4`|B04ek9d3yZXU`#iuTcH<iq#k7hAx5iK1pvrRRE4qpFXBqSE!;RQMU>Xt}xE3b'
    b'N%To_ksojuiARxIxORfw~b{e&iQNOTO+4d*AEt55z!AGToOqQfDg57AAi%J50*nEd26p$25@%eCZ`Mm8m0Yu#ii4Q6!0#DLO'
    b'vK3%RjGpri!~+0?7~x{w>3MZVGqA^Sz`hr`bTB%h8`ye0T?dWeg-Jx_3_YHLeh!u?g;o<9+Gf9cBmjQGepD&5Bjxz))UFhyu'
    b'eQN3rc2)QA|pqd>bWWS<0$UviDq!6cBH6eR6H9v|YC8!mrxsZJywQP#p^Jl4Tsx{#rv*~>Jt+?slx5r!GoJz?l%DA%s^GRBp'
    b'a)lZEgnje@c)M2DbRXh+cIahXj^IPxrq(|o{E(^5ySdy<If)X!=@j8tee5NTRfpP|mMfQ4$QOg_@ZT3T&VIwQ$7|RdiKatdt'
    b'(KF!d32V>oJD7g4V^0bR-=zr+)i!MLxT4LmYH&&X??-hALRO^{s&M^I{qZ@fhqTL5@)6Rp3_RY>3eJ)Q}Fs1i43n)tFKD4Zh'
    b'd)okay(~XL<iPv3IEFl?EN>_N94|adgg0BP?ccy2O0dZo`fJZrYQ#X~e@RMXMz2xvJLWgoe1gw4$XCT`no#zmxaI2hmyM3x0'
    b')xm$xtHh*IC1CdwZ#9;uncFza(l$W}YNNt!4Yh)pU@PV2azLG{u1MNS)V{@6h)WIDdO=0tLK(XC7SJ{?yTh=JC;)?atR+T+&'
    b'?b1weynm`)0`3`=Bn)R;z-<mj^58<3>TPb@z)lmw|+bXxQC@!K%eL(tD8562{hYzAE<6*)LCzT78h@h}5Fj_>(U*;++H0#u*'
    b'H0Dt$kJ8VMCdhO^tzH!p<#|uSH<~qp${xwp*4~`N^t{c>FE+-MoM`>&(o)$r8>%jh6q|TCYR^o6x{4!o09&n*ttlTGC{eqi8'
    b'Bbs6PN??zLbjTFryE!Qif$!ab)`C73O?-2H46z9nY8(QW`6RHmn*x{S%5WxuIwOclugKOt9>$FjiT!<)haW6Dl>uCJ3_c@_v'
    b'E~iwg1zt!o35l4g8XtvkO}Swq$WHWPk4^V{e9XUCS<*=Eb>YIU!K+g|4}5Eni)CI;}7-W&ff_LU?VUD@uxvaWD9?g#9{{An$'
    b'Ch(4T#WbGb6(ufhE*w)6k2k8r{r%Z)?bJm0bBJNA6Xe{pUc>VcBV$CMYLJlFr6>p0XKB~^~8Y&MoWJP+@$&J*c6cM2~K^+8E'
    b'-F>yTRXFd=pL+^(G_qz*X$6+aU5nQvKlw)&2j9ND=$HJ45zA?jI@Y34Vjj_y{KO383Np>YvCS8Wjhjv2}&zxs~P1*(HY!Z~^'
    b'z7ba0WSQljTNS%QaZ4ktL$Rqm!vadzMi^m<%jK*cp{h!Qbuz|=<x!)(l8@&YGRC4MgyDaaI6ov<#UbUarEImoRYry-8?oL~c'
    b'7Dx9QtS}LsG!`wx*Y4B%=*=p#Y%=H*=kiQniLzUM(m%mnPJg#igoWZlVho$B(t13mPSY^8_-O!BcPwn1ncYeB9ZjTCRncgW3'
    b'X|kFG{KzQ<IY^Zv&S$A??u#p4`e7K)_on0TtD@0AiabWFTiV3n0~}Bn46LwjA`E6%f8(3c8|L*iU%LKuHe)i>@KarfhP#=qC'
    b'fAo-8WI7=)BLAhnzn)JFMhniQnOsN&n<Qc#>C<lmQq&{AbGi;;q2l*w+X6h!=$#qm;5xZ<AMB?Y+;Hetm8RQ84ikSmX+Imq{'
    b'd1&}Laf;q_Rm<5pPG?#+V9xI>@RzT{eWd#(6`k|zlm>B)1m38Ilisu@c>A$}XG}Dhagvt5%a0NMEP1A40r#mk=-94bet1A9S'
    b'v2Gtnw{aDg7wi60=nXoF`3*4_a--u%QvMTSej}6mFUo&k`uzTJud1g`?JQmU>HI$O_CFdd<$o70>;Hp8jK)v))ni{yY;4^|<'
    b'>CJ~{5UiiCsm7ysY!!iE^wh<v2+vX)$%L|`F)7kN~wJjveQjb#bD3>2+k*5herP<sKEhY)DKI}Y@-=0SQyj_%_7c=rh3RH4#'
    b'b{nz^NL1LY=?6-9FdAi!{tIOc#Kre5D`Is{!oM9W?eQvoc81u?D_=qXO0I>_g@LP5!t@b@?z*{p%sV6TE3=iyQeGAGTWVD&)'
    b'VP^h&y})NF|yq3>*;1aY7zD9u4=O-5zmaGJ>wkBJAI-$|_q*A=zLY8fHa^v~rzh&vw<haN%6(UESyUT~}7udVv!%+2hgyp(f'
    b'4%pS}Kk7{RvtWPUSxF!1XJu)uNZYtyA1RLYtTsEd%<#JyBReQ{%b{cgf%g^_MK!rB>e8i2WtmcETHRTO*Yp~(9$&@elT~03$'
    b'?FaCB<h<aiN#Ibq?}alfiE7<~CENj6#@$Gz$V-jO+JNX#xI}-*t52Ts1IP{3N{_ve8>;#4+j75aCqnGD63tcZBL7r0Q1r~8D'
    b'4*(+(lpQfr1Xt^_^c3VEBUsnnF5(DUem+}SJ|a9cUD8M>7s`_FFcWve|g`mmYTMTLyw}wm{^w<-CHga|55zbA0E7xcVYX}6@'
    b'~mdKdZ5aPucbS&bL8VeQwwC7x2-#pKAHqa-RwRnxB@R_;4kkN)IQ}%SSYPqV|T++5Q&|zlCP#7Y1;Ab}km3jPK_7ELqkkgz_'
    b'-QXFGrX#Zf4Kw92P(g0GgUKKuRo!ry1le^mJVYK(Xr@%!T=%CfJ*QG@ow=SM_(M-D${)c&UZ$Cv){{@0D4w~j;h=U%$;S$2-'
    b'Pfi3fCyJ-AJO;~^SR{q5u<14b+aU@Ev6v=e9GQHo}eln#XGjYR|n(!;C{1yze{iUxudkxiYNUNa{&N|L3*no34HsYw(hTQqx'
    b'D|!dj9l4=M;iwjdQ|fk%=+CRc2+;Ictw1=e)#BBXX%sB!O9KOSRVq?t09mi2{*HbN$zgrmBPsNK(sbEj)HXPws;uD)t8r5x&'
    b'iS}&xOcglL%zr(E!xqrtu+=du21I~a?m5UjW{U!om<d6buSDyEz@_#j?*^^Zzp~;r4|{HkI|V+SIBMl8)<-lM}DVI64J8IY#'
    b'JFP<k$FtO<4jyOT*-f#&>A>aT#2XE!OZI2gRa^@}I?0zFnQE7Pl-D*n;iKAbh&%fF8L1l!iZp54u)^l_~#6?V5EE&!<Y9I+U'
    b'V$J{ho1CMt_LK6&0;oxQ?heckU@Dc$qW;EiPn{b103BpKurM(ywXw0W5_%@;aL*?*?}uN^<1%g5hW-um%dQ{5Y%Gub8{{|ge'
    b'*bIyJLWSD0B$Dzm7b)Dkv8ajV}QfB^@!;6RNa?jLX4AwZ=Z*zRx^BN1rb+A{|uHSo+&vF&LBU<*+M7upGWqG@DevRgm)<30e'
    b'ey|<jwbs#`O4CIfcTbjEC%8BP`a`b6m)Jlf7Mm2dW`r9A3@xs+z>K9Yi@{8%FW*S(ZkGP;W}vVoh@~P)D_LAg$fbcBA8^z%l'
    b'a$%rMw-Jpf$?g;o<jE`s=C*&BkKk_!s<RS%k7}1I~Cs(J~HLnzm##2?U{TDx8yPAW%Gu!F9&fcl`1?id-vI!g*i7)Z~1s^Lp'
    b'#;iMx*4I>Z(Y&d*0Es?6X@(2MgOKR$Yl_O%!}xcR`hIweIVz!*8rwrr~?-l}m@GOlAjl8`zg^0t4Hu(DG?=S$aIoOBz14X6z'
    b'#^W82H~>16S!*4#_@7qn_htZ;U~s-A5t-RzL5ogFmw>F=uoEQbGmDj3z1(}(l?*EPNn+a8`z_XW{B#4l>v&qjAOIX`JurcCS'
    b'Qy8e68WOgv?f3xwU8Goz1GdMrH+YY1J@Uxz`(e~TI>Av$_v%}UgAtgF5wB}0;yE6><O9|f~2}Kj~HRsUtZBfYf-fZe`azW>V'
    b'2rZdPJ{jIH)KR8t|1anqlNkp2x>5{``~tocrg+iwFLXi@{+WrIw3C(YnYeU!!ljI&jEldoe73cXvzm@Yi9xYJdi%=%@Um3pk'
    b'9!QyrFt2Mo^<VLtzzC+9=1|?(Mf)hm#A$i_dT1Sw#uC*x_KYMbv`5d?Y@Lt^r-03C>Q9efPF7fhO@hiUaTMC-fAm)?{$Qm(n'
    b'Q!Sq+G0xB<$1CNXGs>Sjxr+%1haJZ#f}*E?tZK94PG2cGQ0RV}P)~d(b7sHb3ETc#yhbH~R`l%ScsS_7)B%bv3reAslPdRDH'
    b'=yI27O0n5H#s+ak(Wj;+)VWG|Y*3D391p>cn_^!HredD8zWl-w|~p~g2q;@jlH%!4zC9o2r{s-*nPv!CA&)P+InO&Ze#HwA9'
    b'veG~OmgniZZ=)NEgN6GT74{)Gdt)WHF=T=Mo+i;oAezIxMe7SOwzwReRi<Y-M`bf`mfdg0we$k8?KDFtlfGoQPeI$@G&L|5K'
    b'-%GrySw$;8i)!kNArQZaaaSIFmVDYpob^D>VEzD){*1iGb#ficvq$ik^zakXba|wO2l78Ph>Isv4nTJKKFH-mV)SD?ng#<7^'
    b'`JfI5-IdFO0F8Ib#v5veec!$YkQ`}iYDKPHS~kYdqvM~ejR+x@9Xpe-htIe?v^`l;<at1WoJ%|^{uI%KJ%i6o!-EGP5EDI*d'
    b'&=#9je*z?3+Z9un}$VB+phu&Pd9lOFUb3F(q<QBb2SKG*1iJs(O6V!~R3racDem=Z=1K(V>f3dCAAtJ=ath0<{Vzp!)4WxTN'
    b'=*rajDS14~?`KP3#~#3-%9omaz&n%rOfAt>o;><P>Y9^_a5HR_?xjp9t?WQo&`PU`NweKZG|nlyJhv@jjzCpm;F5sO@L1z>M'
    b'x`Dm!Qs}ZwR=di}1@l2hWo%;sku468HKWSb0@0vU_ecvC1@2hRAc&@EjJAV;h*0<hts!HWWnfDP3=n(cVa(pKn8^~+Ac3geK'
    b'E#R81hWvdGYEunGk6e7{Qg;5e<LjSq2JBB0P;yK)tryr6zvGGDxl`kJ7Us&w&tqM0%j0)Y-MuF9JGOQoA5P)ocRcZZa(*0o7'
    b'A1#AhHI6{*#|QUuRO)o_I+QGQ*$8IcMBN3DpgG-4ykK66;nTIG}P_)NBUIlG;1nHogy-8eJ*-iXN-vYv#@362&vBrsiQ2k?c'
    b'bIfhn@q`aDIK>-<FhCkbC{i{_j71>A`x`Z0GZWHvRNeg;939uG0x;5jNn|!A6|P%0=>+n*LrDYV@A`T^8jmRygg|$M)|2xsn'
    b'Z2*?frwnRLG(*4v6Y4vqFI{(a^2hwg%=&sMza>F|3U)v0@%_L<Mp*)T$%ZIiCZ%Ff9$SS=w`?%^*IxlEPZ0crtF?w`1X9)Na'
    b'J_X-Z`JT9YS(J(ic*X_Ztdb1<2&~s!Gu`A2Z?9DIsuOIGj4{Gr?vGX2;3sbH<XT&+`Yrsi}MnX;o%`I+^=`wcqhCRnFrWfYj'
    b'JhypvFF!gWpGOzMs)oVfJ1%SW{~vLjpaJ~;G~ylDAf+RIr1k&13f;lP`ElvCvwbZB44ocI7P!zt0THbg5o_KS5K-$30wVHx='
    b'!+9+g_IbFCZcOqBdUTG3&}L1Zs%UCTv}w;m$U21*>&aY+H!UcIlG#i9V=(Y{7={+@+XfKvl|fhJv@6Rr&_b9;>En?PL8%NpT'
    b'e^rr5-xBoO67Qd3IxZy|cAnh2DFxhV8gv99(7;O$XSKd^pKW4IA|XgTHuUc`Y0DP|s^S(;4a6C}8Zyi#eIcm-q4JyCe=xLf5'
    b'K9RH;tpr<vf>Jgo+<k=V@3OmC-|amF+2Cp$%f1jpx<EctxNE>ksgk%P4Q7a-U#ljh~8M=o@5tFh#Q9<V^>!86J{O;*F-lG&F'
    b'mZzpjvgN5Pns(`2m0k_mgXOq2p4(!K79Jvh`WNoi{lAD0gc5;SD5^IwK%w%y`7wAsh7D+aG>PivV=2<R_YCSV~uZ+8p1Kk(c'
    b'h_|9IXEY$DR`Mxa<<FZSi)AACUgOmV?nGRtW+y=~bV2F%lP(9$2aVJcmm}Rr%e1k4({JlFIdu~<uB~TQEYQYGyT<R7lJQ%uN'
    b'+-g48o2gusclIX%|{utFI(r*=+rhU^K)V&D|z^UG|l*>M@G39{If`?0nLF=vrD-5(Z?3^wq_D+dq}w=hrp0z<N;aS<9FtaA`'
    b'g=BO9Oj}31y-CVl`)5S5F(taz$H~Azy`hhBD2pHJUjslG%Wn%}f<*bv;y#yiHS7HkY5-T!r`t=TRkaFYGrG?3h`GXz*jXUL_'
    b'lUo>R>HxqSEoaV(OtsM#1A2sd8nBHQ4BqL;L%hSUJ+xc(RwU@oqyV|K?H_a!&F)%}no1?zRH>t%~h7o}<9#OcV1U8kdn*OVB'
    b'5glW##a)J>S|GP*~V3sx{WuAVGCuE)sFlMGTM25^`dY;0}N&0%Q_SD%pM<`0FU0an0lMO6ZnuB)!Mlcdn+Qk4i#TtxiKflRg'
    b'G?I3Y9QF!tlQDu#<t4TeY&t*B7{O-nF$+epcX$_}5saR5us{x50QL|_U}Vm~|B}Pj^Wwn>Mt9HjlEV`CRfG|YNS0!MDU2SnL'
    b'L99|FlruLDuwlNYSvjo*br(}zFpQ3Hq<nPW!B#cCeClL@t+5ab5zmg^n<x{Ug9N{2Xu#nMCI=T@^tV&6%^-)Mu|0Jxs^insD'
    b'-~=$|}xFJ+k)2w!$L|?E`=222}F2Fde43ev4|xGa4=bsRGgP+)_@Yg=xznu-JOsaH#K8ow;>YC$Mwnz0tm5&8J_}uM^bdIag'
    b'?ieTCI({2DPb(BpRTO_q$nOSR-K<krhzlbg#dL9>?SxS!pR_Ra~eS?Kw$%I;%o8=$%wH7687Gns06(43Y^bDkXomKa>1F>BD'
    b'6gM3$4Z{g!t)iMzSOZl%D_+dby#t3(Uu7d^(O;w+00Pb`^b|<>k?2PQ0=-cIMmS8lZp}-E?sSyv_3quGyi(I}XEl!P?OSrx}'
    b'&h_21yoFxfhWaqTRG`MzTqP>vZVF0eW+Sh!w809hU+;2jYMfTbSUxp|*Hg!M@$$ZveL|Z3J6W(69%cNsIP~5}*>{J~(}g0;R'
    b'?TVY%@6Bk!Lzy*zkTp8e3-{;VL~M<dh}<%Udb-bPfJ+$a=e{eZO7^oRM=Wf`f~rZ?4pcIzkT|Y&MsH!^{d=Zo_YmtK=*x3f6'
    b'QmDy6Y3wIwpGemsBfr8kX_vi`kSP$dXePt{7IUyia7qk&ACKJ~PR0Wy0HU#8JYps!G;{+|tHt+!K8DU0y-~Pn)GMM%V@F5vD'
    b'7}ksnV}es3|Kew9w~?r5|LbAhqCLI=w427J1Qf42dj%ALaoe46<7A~JdY3Sz!`sG;}(ThxN`4bsKgljZHtP9*qI*ncQS{Vo@'
    b'B0Iw&>et>t`bj#Ag_zpcn$5&YvEl{}pp_)P76&pOfFa?a?hPR~S7oj%kaz3hiLe58iGjjFcA9rMR<r&Ew_spwWkzsE=dDX#`'
    b'+~V6;_Ah>>K9v)-QBsYV8ep=81A!in{hDS%zSA(jTfm&KfVn8aJV%uu2}a$HUfmcogkqjI#!$B$&UvDu%>d(*W4x?UJw!_^V'
    b'Cv_YV<a;r@J0=|X^uf<pWb*W#{{D-J3W}cHzv-}*pmR&T|5a;@joX4s-p=yU$t6QvEoy?rJm?htLq~#ez^L_<0(a2-@4z(FV'
    b'7T-LK>A2n`G^a9|zpwf+OJ@upkjZj-dQ8>LZ;6(FZq<Z24^3<K1d7O?wjYM!ea-QMg_~3vg>jIS-4Eb|&d$`r6yg*qoSNc<c'
    b'P0_Z}#(4PQta3r|J9Jv&Mp_`;WTY5?*o5D$n+e87{oIF&ewNTca6%Po$|F~XHG(LQ1QsQrO#XHh50(~9(RP=``(094A=_}Ng'
    b'J7r-ses2LzZ=iPeCbwPu?KUUczV8H4Uto0?+b@vYF7-Csmnn5GSY<cY|^4}gVfAXr@_YUFSn{GK%TWuZJYAl=6<<V8VL+@4F'
    b'oWz#<Bnf*gn}$5b3l$-DRL4NU3Ln~{+FsDE>>uDpbNQFyN0{|q72Vg}<Bc6>QVTN@_k1v*0$9u6g|1bOsH_R7%u74Fbxv<Tq'
    b'hL#SShg{b1%(K=j<k{R=1X{*?JTaa^?+t%iF!oOLujyau|d!CZ%V#`5yrnqtu%UG(Whk$-|y@&AIZD_79x4S!#>75vMm9=gC'
    b'ndLS=nt8ygN14p4IWZLTSBolHdDD!h6M-cdL>iFSoDZyZ_Wo)Mj}%Ppo^X5gn(^(6t)T>Kb~R=*Kl_QSLO%4hxu{NL#rt7K<'
    b'@N^xTqRNW@gK3`4>}6J?luXo41FXxgz25==Wza*Hv~Vi<EN#?Y9D*2Wn6Q~7>|n21C^NJNkE8gPYk4+t<b<lg%7e`!pfKwp~'
    b'hSH{FSntPI^a)HmDWT~wDZIh)sTG5><8ttG#A-~w?*|yzS#(o6L*cDQw?0HzmZeA>7+xKA^`w1*#ho?)~yfstHj>j_gm?K0B'
    b'6|)I>^&ByqEG{cc+0P>xJHa7kw?{Je5+q}%hfCQ{A{qODUB)hMfn@A?NXEVqtY^nLT5~p!ZETb8LhU!Ne6Z(~yVT0ihMW@v('
    b'Xl~MzA<A<l!5$6oh(^lWDg-;p3l|yd|fDu+AcVjS#;~byY<l>Q#?|_BPIR;QlbsI79A0-AMZ9gh3~1LAJ6trsVyo{KVH4*?E'
    b'bBvez^M4)Of4B_1{?_J=9>4AR$J1>Vf~jrvFC64w1j!6nw$2Qm^leqVJo0KhCFxUq2~NAsKhAO~%zk^=P?8on>5{QbokQF@#'
    b'wE_xk9$SL)F{P<XDMI|{hshYO{hgRH!B8VO}#B(biYD=(Ck?TMiL#wL`b)CK&qkc&tZQgJsSw=6MCrdAbkQGKE;@AHjw#G`9'
    b'9B5J@kWBD-HwxbT(R&T9F<YPn3*V-kx08?C@x9N&7_#;i^o(Ple{%Wfh$uLR;!@F3Dx#o*dP^KK?YRXC21asWxeOZE0^6T{)'
    b'1}=1%scr>-hx?<=ohHVx#407q|2P9oO?CDwj4{HXRTQ%f8Di*GRcD+rhQ<i3M-ohXbsQOEkXu{WiKG~{+{u_YM>~W01CbHCQ'
    b'GBO=3RhG95?oIYmW=E6o<xgE@g!OVZS^-#wCL#INwlcpdlD`3#&A!fMPtp#!>4kjqvs%5wRjGaHQ3zqXC5T$=!C9Sil~%e<W'
    b'1}M|IeWhAIe+vK=E+?YMeMnS0$$GEv*}~HCZ#9DT^G$vgsr_c>+nKXP)a=rK&_iUQy;*YIs$Wvh^cZE8xW%@(c8wkiiH=kPU'
    b'!|)MV#Nyy$6Bi0GLGEDE*;ktAE`N*`v29n70eH*$*Q0yv;Ag>a4Ie-zj}<25Z;FIyPt$7??LkZx<R<5$C5s<N%5T-0p(>H*V'
    b'>uIE^l_{4PM;aZM_(r1y4rukqcNR3#J$7ZPgN=hfvRO{FgC^TX{oNRhacEweE&U=)$z=+IpB>X(5K2-IH7q1N&N(ufYYAUh5'
    b'9-}$pUZsjQ3MO&f`RbNkFY2`#9Ovjx>^L+DEjbyHCe<OyS^s$MOeyzWDR-feTN}gBKrNS^1D)zE;;Qk*tLu2_x#+S`lDC3k('
    b'}vv6QZD*R$}RJqjEm3%-y|0rb3vK>_vXeq?m^cYMKls<tTc*^hBOgvVyA(E>w$aV9=Hx}QvPZ1I7csZtxiN8*$SC@K;unT(j'
    b'Hu?aEg9({m|!QDw^XIm2p8uOSlrfxu!K7KIpK9bM1Dqg!@9;E{@Q9h~09ZS^JSa5a;Cg3+sDQwSHTAzAr7}hFZfN^Ra}xQr}'
    b'8{6fcW1>)+fPhgUoqr5`VGF`+0UE+~#^<tD{_F2~;)>nV3iiAOOAg`u!`)EFJD*RUSX_3!!C=CiJYBNEoV*v4jjmumAeU>{$'
    b'2B}k0(o2}cwc~fZgt$tiIcGl=}-lB%r#lvim=0ti_<%-dW+{UL|^4eoOc=@c^FG_}aF|;5=fVlfxZ!|0$+IA6e^6mo-`#vx;'
    b'5EE~|JiWuJWG%^T+Rk=@2il<`ALryNDL$73R?y9i1`;~I$*3>TVZlP`b3w=$Fplri8h-f`gaV3nHvoBg7r;ga8<mMsX{kXl9'
    b'N0LoxTO&2$>9*Wn9+&-01OT;<;^=f!372|XC!)=(YNxe{gQGQL_WvpO4{IXfaGG9p8_GK${+?v&N4ri(a-3RoUZ^x>7Ld7dY'
    b'r+pAJe@N7q>7GxSSPx6KJJ&5c#UMm0-*F5o|XBEx(sh9)ZYZy53x>31*{ZyY3EC7-bPeUeJv?;EnhV0LwAsUmiJ~J%GJ@J~+'
    b'_5E4zW3Qx2qa=*f_?^<NxJ<?=NXrz`~^OO{^lwl12E#UX%|2rq3elYuv&K<^%Pg=qo_mhnczz>u~}K}f)U+kYYzk;Ag2MOCg'
    b'E0e{fuEN_%zFeB*aq#D9mW^I6ALh^rCw~zehD1+Is`h0FSyl6BVx(7?|SzFI%6y~QLU;nZ;S!FzGf)eV*adUD^|JOHxDNmTc'
    b'%vNLI%<r{XeT2w((fj|SkQdjz(mT=w+2-u3$=wwHg9#E857LA5AU(*^BlD!|=fxhRRb)K6t7J{v0M4KO?Z?d7oNzI{@b;yI?'
    b'Xw2OihIZw|L<MeUBkaTqCW$&<!rIf?z;9^rW(di`gJ+0NPMuoRV3bKw~E9QEF*80)gx0D460YwJG|peJ{{~REpl5QHM>;M*A'
    b'TgxM{eWtXW3Q(<ZT;3Cic@bak*3gWx-<AKGb*H8vxl@`l-SYq?S@-O@OQ?MOFpK3Q}Y{U^AAB6tMXGL<;meCs-T^%NX%`M_~'
    b'H_%5E1KFbG5|&6fhfx?sP*1Xu~=WxiNR0<3?L0dLfmbvOtEOO=g{!9YHwG?D;c0MQ|r>PUL#BQP#bMoU%<>j7|gh%qn>EST{'
    b'sKgrkyHWvJj#LU+UgtHVsC3)$7AP_sJp9J_MSVg8tzA)Qc;1N$(HwOB`&Evm>N`AV7iJ^Li2Wc4@kD6+%$5r~iv~cT*<cz|i'
    b'oExWqT>3)SGNL}H^W@r8-7O0?4R&aOm5qKsX@FHE#*4hIBJnDlRV2TgSBgvzw2I`8U2q|9ZJ9p2O?0rgZ)nRWw`+Z7YKc1hY'
    b'Gdxf+e7{2m{g3{0%oHd^4aENpc2TDk7&)3hUGDa+$cwaolKMDQ!;y_f=C$<rT~1~0AmlVa`*GQpgBn(P+t-ns6^Hu0Wx`<Q1'
    b'a@K-#p|iencHIV_9p9NLN5xj8!DQ)!Ql(=XbY?#OVfo<Xxe9_sP4sBixtEdb7a~09jZ`stp0tG2N79H0y#dX|;TS&Sc0Fa^w'
    b'iGWRN3=F=Un;`G(bd`hii;PD0u9s7~Rse+F7<nMy9gY4dt=A3^O+u#+AJNY`U;dUJ5&=yG0VDz$%l3zxYzyF8CHF7G0X$SV~'
    b'rB6C5KF)1>WJK|J=Jix1$hR6$JHHmd&A6p?Xa;LAl*IU$k6}wNI`_19YX}QjVtSi5N_raK^UOLZiGoAIA%K98E^atpr-p|+~'
    b'@;Ph~Su4jPlK*WP@;Ph~Su4jP(*6s!h<pxPMAF|*zion4fBWHUCP@0*-y#zv{q0*(CP?+SA3-Ka8sFkd2`)v}CVT2`RW?DYz'
    b'wOq2WXR{a7;FiW`)wIg{cUnIs4?<+joHEwNq;+|iV0HvZ8Z?W2uXi?3o=2fza4FYRDb(%WP<F*du=615)zdeZ51gm9;9WYs9'
    b'duoy*)@hG9EQAnLnxZSQg#JM=*Jir9uuh=^78xZIyfRo8#9DGLjB$p4KB+isZsA)_1muEGdVZSViLeNp@tl-<Q}ekC3-4BXK'
    b'v&$kSe0WY&h4y4MVLl&>}DQ+`A6AP$+o;y$nxs=)0=+ys#C{5wLT6BhVOI~ck`;-$!j069`VYCvq?t8(OSqsG^jpDiQ7ufHq'
    b'>HWDos2fQ1hN3H`%nnD9TjB{pJ)*9QPyU4+iC7;6Pfxv7M441TEO-oWZXKj0>YrRlMP|bm#@fnlbYLQ0eJ7f_FR5UrV5L!}X'
    b'$Xw3eE<qmP-4;Im*NG2T$(XD&$D)vtE3RpAzdjmZ(9`vXPXBWMxs=?(o97OGJFQQIZl&5n5PR(MVBG)irc<eT1u3V0m^H-Ml'
    b'4Bpp8x)FnJyl-pmN+F?*uSN>JC*-R++sR^eXUd28nRY0wuY>D30p(b{ln(SiJa|j;n2Ea-oZ8d&iGY_tPBQw!K=V*S$%3Uj|'
    b'3Lr>l(4;KmHx~I?PR<-&!gSz*9ai7cfVdna58Gj5Y`q)|W@EI&TrnBY44Ovw33G@sxs_r*^;FM;mVr!d1UT&DQ`wSKh~({1_'
    b'~hd)_QfBBp}raQX}a;y~Z)TY)dIj$Aw?FlZ~2mBkNstF9oHKB$`+GLzcpI`Q<~1EPG&x10sdG&BOXEeD)MsEvX9=!jsZ#J{M'
    b'IKL}9CrmhHxWakOk!I48G8r%yA7$@lJ1$sZw8Q|{)eK&!TX;zmFjC53N6{bh=y`q0hjd1^$K4QV(*J)^mZ>HHBsowk*qE@o8'
    b'R$|A<b_XqQ6SO?b5M?_q@6Czqk>I&@yC1CN9n|7&FhXuaefTHYsN<BOYMI8sqr8XZ-eMzQS}m;`%K)0*Tt6Az76DJx5(u4G{'
    b'V6zkZy6|-T{m%a;f;4Bp#+g57XExCt2i(9$l90Nduit6ma6sG#3~OC2>ItBFIq;vAe~ogGY8l0@>1kHp+7`WLfJ=BSXGJy;$'
    b'?*t=nF#6n@W)*8E}UbXgj78wg#mKaAn)1$ZcXrx^z*M>?=hs(TiGxm?Rb$loc#Rf{j)0OMzurY+X^T6gdt=Fi3&+vw{_suz<'
    b'XiyDTpe`$~Z=L7<boBUcF{3I!#GeSO#EO5q&+JS;9jOg`s?T2);?mI572xi79EMLxuCxkldV2N<%A6bLkfU*xy^h9Ub~6<TN'
    b'PR)aR4uqw1t1FQ<IX;y_+Zn)JTluxV*EoW^ZA|AEUuW92Ro4x7S#k9h_8;QSvJ$;B#P)gOAXEbw%^Op&N_^IG`^F<R)@>p$O'
    b'G`?sUC(H+@)J-#<zqo)G?_;v54vMp}(n+xhWN`dlK7X>q7&x{4yZfSi0&0zhM**{FhAx0gk7V!#!#huHslkl+JsXVRXs958H'
    b'amtr{AK|X?D)G+G?NtC1aAaR%h@7$BXm^ooMAbF$UXHiGw|+y-w9O$2M{9P_N(OWS9A0!gRiUlW#b-N&)bQr9WVmU_tD1qOi'
    b'C5u4)qXx9f2csMwfM+MAL}hQwR02g&PC`NrMdDX_qEa*s;Ly)w2e1;z4GSE`pl_o(A9ehW?d(18Y4FK7$+<=vtA@M!EOWNqi'
    b'QAvM_qE{}On0*D|X5R_q%-3nWH;hMZ3AVNA}?f$y2ftOSJ8+F-(F<L(-v^b*_M!TA;Wgz|v!h2TB0LwC>F;^(CIY|4<QY{GZ'
    b'HK-B;cc?Px}uK_Yt|7qeJ8X{*0i38R4RL>K4_xoCx1grVjVK_+CG}_e)<x&wyhEL>3pj?-~AOkMprmR$B;E%kfRp+E(G_7{6'
    b'8Za|ggu6UUv`Bqb`@I+M9%-cG)q3>9ttV3Rii@(7e_ucIfpE>7+*&^;2M?OF{j6&P?um`lIysD|{BGZH3%u)ZS2VD7@6x?i_'
    b'7pDx@NwY|rrml~bGkvRo{2JzMN$nKnp0yXYgI0|(dUG0pgbg2o$%Q)HT(nPUI3c~E(eIrw|Em77ZC{pBO<B?T3a<R)n`76^Q'
    b'zE#O7MwszO_!2wpirLfhjWP3M@%LM*`N;^OVMheK8OvwLyc>j=CU3LR&2r?Ptw?9Zx2-eM0>ocE@M>#nitUa<#x~1>9)K>d)'
    b'7K-XUtoy9>}Zl8>_D5jaRr(fV*GogP))uT1?(eD0PciX3HTKE9&P$VW|(Y~NJlTsiVMYm)orrkr1)O+v3QJ6St@%`H*2*$ys'
    b'tVPD95{FmJOS14*;E*H$MM(af0m@f}r%*na5@BMy$Tn-kwzXgOT=gL>iV1R!w2liz@K3)p+W|Li^d`b2pyX9AqzO#eIpaG{;'
    b'F5L>oKMezmr$$==kn14##@yRqO=uk*;1|{6If%ozE9;O3WdyQ_{0Lb@F1K4m&ecsb2Huy)_3hk#iy(aD%PPV?x$6TyQ2EA3#'
    b'#`#_ZJz!7(8bK+tZN5WO>XNDtdl#Tgobg-A<DX)0nYr}SC4I7@Jt8M2z|-ee7oTRFY9R6RNAvNXpG+|6<QO8VTLYlSsFA`KP'
    b'{o1RmJE%WN}<|Fej!)O3|+Vg=?bs%+M$xMf~xJ(a`a<*&GediC$}tUM{xUiP3)7#U^DT+BO&XX~U#wpDF`knES%g^yQWCQlL'
    b'}rD#aMw9&3GkJ6|r<mxdF1m+sqH<Ws8g{f)geXs9j<ddD8r;BnYJ`87>P)hOTqoM(!LyLHmNP0^v?=1ok|=#(J7${4*@6o6r'
    b'f1{TVxrs#@JksHhi{g!YxH9(Jbieke=eOa!-<J_)}Oh+lk3Cs>=jxLTX4SIH|q`glm(5nKhe><0kTK+BzcZ~2g|K^?fw-WcP'
    b'e6?4QX1?!?j>a{N6KD!|jh?sV#Eq<?tScvWemJU?;ac3*eaQ{2dwuzkK#{*?^cmp`+<HgnM(c9YQg6CM_IplAGd6?J3Ol7u4'
    b'za-|D;a<-vj<zo^2ci9Yl|Li9O+%5M$3_(oz`N9@bkqOs6o}7b{%5Na?xxXw4qPF<E}I8>kztB(5YqLYpnNkV*I1rp)?u>D8'
    b'|T_CEEqdW`hz8mVUV*axC1Ku~-h}Y&b(qu)tJ{V@<HY!fmo?8zG>={BDK?@ijZmu;6o8R|@Rf|K&3PweqkT_7E85s1$u+GRi'
    b'ok?qCyaAMw;8EFoY_<^-F7cYqsDGQp04A~9NyEt3xQL%G+UOR$4K6Bs|szN_X|DaXYTuPv*UB~M-hGHNI<%^ruhj(s(mmwn4'
    b'LZqZNgZy4cSzFPB#KRKq8lYzfkm#OS{M=Ntc@K4sU$oC`bScJNtwmN6IOfFBH6CyL-70DQTk7e2fk{PRp1{!s^SF^F7e19r6'
    b'yEr@f<gU3-#CwDJz6(mYEAB46mQY-fb@Sq}-D~ImYd}N8x!zC<$=x|Ax^y*MD#`Y)rL0j>er{0O8aV$&TPbT`yxOm{HSn&0('
    b'$>J6y^&<a6Ii9ueY5v!LKxpcrmN%HpYXnnd(2ngs1~R2obfTQfdbZGfj?hX1NlQ2aH5xm8mKDV^3lUe4VWdG9U3aFQ3*6yvZ'
    b'Wd@y)~|CsRqaj#sUzeHDHMMvzBVaVnH~fv__Dqv7|Lnp&&j{TEhmW%;lD9R1jHVq&2FGmT=M<@Q|(vmTLT4;2M(Gfb)M9D>Y'
    b'&Y1%4H24LC<Fuu`K|u241@*9e3YEOYZ2*C@+n9(l@KGSoj=I_XnyQNCpfSEfqC{<HTvtx3_+OKPL?Q)y>|Ri&J9@~4z?R@+s'
    b'-bhGmholB(w{5Y|Sxdz}Y%t^a+eD}J!{~9RNGU8EJlu$RWu7&r>vijm4pj4V85AY8J>dRpd@IL^0hS}fnQ-D4h56}o0kGgs0'
    b'M9-Y)nG-!g&*<?0JwW%I*aIbm$AwEOc&Hw#hx!+x#-rXSp;lb2Qb-C9%7gNtJSY$9KR`*W5*}0uDjxMUh?5wuX;kLg+-T6!i'
    b'9V&Rfyb4)#<en~t)WSrVx`8d3Z<<9H^5u0krP?k8r+5fYc&e0m$n8y_P7)^iW`)+2Hs$~hU(C4ZMDW1y6`=-8g11?72Pe?Xr'
    b'?9_I$*O{!%Ox3K4`H9%RqM0%VG_in*3m-#Tw`y`u9a&i#5=X^x_$-HQK1*qGc`CVCi69wOXSg4I#=5wO9jv0UYJlYE-BDEOR'
    b'Sctbx>hIiFaqQHchj7S^&@gYBzaX|+c1E$t^}Rzq~iwn>dL*GgLhZmYIf!zZz{HDI<wi#6=WN?QZnSLzyYJB-B|ol9K<Z7X$'
    b'+7NxF%)|9$Ny<%OBcr+L%G>oeca@ydGD80(JoUi#QxYP%H-vg)mlA8rx0R(O8sWNbExs%C*?Z)`3=9I13fVWNmX!AI5GY~G8'
    b'MZ#f2K}fk1=D2kn5(Oa+1jG|S|AHB*ce6+)7*{@3rB(wW@3|naR3z9Kk*}t&fB}JAazU8$dACjfneFEzvO(%1l6@!)B>gC8$'
    b'Tw^>$eWo_i4)!2yO8pPW&nT$q4=ma4G^;J<U$q$K$jOa(+{>9puMgH!6?j`qU8w8j{!4ApAznWw~M#gI1SRY*AwRA`k*vRqe'
    b'R2_YHrMt($#p~)kK#xW}(df{kjHxB}j($J<g;1NNww=6&FtY1u`k`0&q&G89E?K@F^M>Fsz4q&>pl0ZHSIXBhmR9)iqfvqlV'
    b'A<{`k$@qRguYR=m<#kbyYpX^o`H-!z=x(&O{5bb;ub1tAR+gpwCxdS_uXOpknQhN)$k16sw{_hVDc;~e?m3oRpkf@<`dbrN9'
    b'gaP!R#c0z-#`*sxrwW0HT!rmctM>b18kMo)s^y_)^=_eHYl+j_zAeGxWqapMl!x$zG2AO~j)7%0r;kEzfK31N`%6q}~sb&O9'
    b'v@p$E=`TsY_j%T2{Gb+J8IHqAEhBu&RqHbSx6+PhRQt9$2K6-mzASyGCExooa}4r%(Nu1fl=9;>@~2?Sh_d=7uRP-YZ70+6i'
    b'f<<$Sovy~09EEahK|&4R9_-9Sz^a)X5!TY{hL7jhb&9TD9Sjs`te{n)b|CpPRn{bPy(%am{<Ip7((yTraH*#YyhoxT_1kfLI'
    b'@SEY%XmPL7$QPEdVqs+cI<-BroqC;Zv#adNI@i5>4e$lkng|5ftvIzF+;RCq+<@HgyYVm4gB(I3Vj@(AJ~%PzPI!=E3Y3;d*'
    b'GKIM5EEt2!vifykday;BEmYqZ*1uY=xWG;^)^Z|+)(XRTzt1&rD?%zAH)l8*s!n49f@$;e_e?^v_(noW;S86X_5TuKP%=iS1'
    b'+Bm1m1_+TpMSpK%uLt-sJy+oVdFAL=Ws&PYy%xPsHvzlph#^&B*C<$vH;Y|;%Wb$<ildpLnm6uEHfT3R;&n&uqX6=*WM6L1Y'
    b'adf_Jbv|>Qz2)=E_g=YOly~#UnklUevm8{L#mm~uFA38!1kcka?@fDBf7dQog*~;Yf(G}fQ7+)4{E2Eqj1$xxg33^nJjpm&4'
    b'y;c=KXZQ7uaZx2$0fxgLoIL^+~`PXU70R<mTtiFVu?_5S<WVK(!@ZjJ~9%_Le4CoG$G|8w%~-V#;mf1Bm*uxwCG#dWL4M?_0'
    b')=O?wAN~MpqJ_wZW!EN$@ei9Joch&@n2zb+%Q5vd`)r_gj6&{o1!4B-N|J#XTq}?2Lk6<-nzEFxHX+@0Ix;5UToVE83}-4J_'
    b'$y4QyEfJDL;fL-XLb6g}QOb*MmZnC>>?!~0^&I>PF-8@G(6>|j>prg_r#2Il6W#TJ2RM1e&hYJbrp5S4pJoIy8zVJB^>rpT9'
    b'd2Uz?*r?-!=lWL8gxAV-c{NjwuCwI($wpR!zqQ~n+w0DOWzdCR&t2p=Ou}w4YH?&kYoS(rxK;d`2MdG~5N`b80r$0z#z%Ajs'
    b'7r(A~^%o39?^oP@?x!UEvjRM5dub|SmZ#4zNjiuMRA<r@NM7H+vTs<s_u)c*JzZ`CcX1v~9#Ibr7H1uWc0Z^*Kz*J%Il47EI'
    b'1>S!j*4Do<g*F|e2j3LeHfVi+>XbJ-~;2fc7uFheKk7lPh4*SkI^$4@y9E>k89or2-J7@al#n$H6nUC2LwkIEGg9;tvus9(z'
    b'l+adFu$HcKkuBPJ^E5F6$ZC*TCTn6Ox?Oj~=#atCg)AJ#akc(&MG-fO8C-R80H}j_|epqI^Q*-^&w4Jo%e^Gj-JGxx3ifSIC'
    b'{`A^olqnrw*s+MAat0}W))8@dd6RaOba&;GU|`PgWIRzCJIQg^*Oz5Ml|l$_%H^b=d&ez3eoi+&cJkFF+8#Z+g?cZr!r=?O{'
    b'_oh&Xyug<reE1&0rqY)n0aiIhorR5HX?=)J&UCWs$#%Q>F87t*JA>bA+y+0<PY|ZxLH$JB49@ZW!3%Q51iazA#>kp*OGKyo+'
    b'a+}Gx={6a68<KGsOS$h!xidW6zZW+iJ*ROM#*Uh^<>ZyjqMX#EUslc>-pE@gQpV}dhRWYFvj<Eh+WCxu9tFHTMp`bzG%`Fsh'
    b'hcujrkLi~9K+H-rc7%W;p-h%tJAYfPV*QwO;HkDvDcii)5$OgjaDKxXMUt}J&iVA{ix?i?J_>qhQ*)#HYCgdGlR3w?3nj#pB'
    b'g&J(OKUvSwFtff%{>b_<XmNccIIxi-EqIHx<MzjW$xU7eEEeXkjx3T9iiZ6JoCNuI-pnOONRXQa}AnS-aO$?{A0BGb2x>@6a'
    b'@<s3n$eHbod>s<JR9h49dlmRd|FttR*w#s^>I{E-!yE$~Yf<7$c3Qy*wlwSt#VM7ycU+6j<5W=30zDw<<HM5dVYfu@*as`_D'
    b'sDf*O6v5r=gHtG+xN?D*g!y@XQ=Re+X@Y2oP;;ifEb}x7~9_U-~j!=})ym@njs5?<vDe65>rT@=L%xJvWq|zh*Wu;`xl^z9B'
    b'$Z{pHdc0)068KmySgr&-Ux}70jn%FDEK~w#86UG;X*}Z}uv`haOn$ap2`oc?uw3aCy`jat5(v*+X1UTVy^uAp1Ts6mZn+XOy'
    b'|bj2rj@{{V?!)g0!I{ewp<DLxN2Fh#4H0&U#peu`GRlItWr&(E83(Ih$)|8wURFgAbP-RC6Lj)IK*P5VNTK4B&}q75!zQCwN'
    b'U9XT$+;Lsr3I{DMsd}S?8(rm#Y--s3P32tlJI#q0kiUso|;NsbQ&xtaxht`87Oa*Hgn&<4&&;?}$c6n>K8!Q(|n5M}PAD>C~'
    b'L!?9@}=&mYyu<R~MAn$OjS=Uw@@sjNchU&Jw69gHeOtTXlni>>lquS>*Maz{apVTDprmp@RtkP|zgAJo+7SYRqrbNSGk5WZ>'
    b'mKGU?4Po<{M@O$qsa6vwB7dKAo!ff1$knt&~!EKq}4TH7<cfr>I8=c|V&k4MDwmb}2W#^sM0<BftNYgM4fLEhfb$7sXE<e#V'
    b'|2)7|k81}fdOEA>gPFiH(6H(nSiBsk1)fetw)4Y7w#Lg1b2Ro7?%HiB`i20XoSpm~c$G4OD*nYf9~(F^NW60kxD59ylvEu>Q'
    b'-0N1PC=BL__%XmhPtUxK)bI&Cg!dji&a*EkLEvqu$vN*=`O$MUOz!(tAzy|I`*5!t64I-g<T1TKRNVyj>&*&rXMiFOoru?`c'
    b'R^pCW9Y-{+0EwC-}rFgML#FQG6R~VzjvOG2p5puywFRT*N_f!B*toTNFwxr4wppP4qb%1I|iLz;-qeu-u`Ap?q$cJrkNn`b0'
    b'LJz;83U$VU!!E;OAi^5RSB@4-%eF!Ccs@+dFSX`J`mkkq)|Mfh1%+Gto~T}7jrzx!Tcg<m_%^ov&WwW)lP=QTIeV(d-FF8JY'
    b'0TCOwq=II|6jA^1*d*U52C?PH`&S-^Hn0ofWx|i?KABt+cnkw4Z*UKu_<?8Kh9gCgw0xV-O{;6y!R(~68rC2FGSqf}=Ib&Vc'
    b'uS)-~xiG`$<a%#Mcs}C+6CJq&5L?b*6MY)y3+iHm9jXhrGsZRo*eNF1Sb_Fqgl!D4lTEP0bisqh*mc(1p`-Qo?O?Ire5>5|6'
    b'*nH9{V&Jae?NXV+Wv^|ZNBC2_<R?O@}c<Kd(Gue;mz|0H@wm_R3^{%n2A*n)`R_nvGI<^=zN{(EE?TWZ}9ZRKb%U=C@9Lles'
    b't4&BLo>L{JXsVi+;P#(dUDV!vwgJHr5&r<JG>_aCnW)8jefkB*Wbb*5J-9d8T9S2!BUVjUF=+1(SjsmokGh-Z=ingzRxfo;;'
    b'<DBo0#QB@1PW?LcY&GmrdqDUN0ASj;oZber<|PiIndbs8?*+Gy{;(a<cjox$2B$fUUn8<H;*(7P$@0lDpn;)1VZOE{RIZ132'
    b'{<-IiRLUG_w&u7@H9ns=|O$26%xvIr=VYr?Q7O8u_hZv=SFzAWkzz!W|3-mj$!+~s-EWgP@eY=1~axU5A;WJOreqKQ3$bY+O'
    b'8Q<zpoE5h7Vr;EHYKqow2af2+!3;g@Ms<C^A^Te0$K71eza?7HTpo6|9undZ>IYJ6WWE`IjBq6j+nK*y$|*=Yv~+kmvHWd<e'
    b'y`WKp7a}a#I$cEVcRM;?KAq-kH6k^BDF-^BnfTKeyzv8zv;AQGiV#Z;`CeLhEZJ#qVj8v7O)!KDBSqd=W`7D{boEgKI4#c4K'
    b'>pPUvMGo9kq7oOZ&e0Wa_A14Yd=Mof-d9S3ln?F2t~{RTV#RfI~h3)A#;5&}62jyPbFVn9b?L5b7+E1LYogeZ%o9Sw&gb_OF'
    b'`U&P$6tL``VD*Yo|E_CX!K)yV|4N07CpcoFmu)RTU^*TI&(p7QU!ki}pPF>?Y8upE<>O(U$wm@Z28*@VBI{dVh6-{?WmI**4'
    b'b$h$e<aXLdk0+vumiO+$PMwQezg<JPp=`615Y7z07VrJ;<%(tLI1Oju(u6D3xkxPad41~EdSdIy70h;JUa>O_IE_-vx&DvK2'
    b'R=;*e=4R!i2b*Y{8pV6|(OU8i@7c{w_|n32DiUwD(Yph^PKo+|!l*r&3X<og^#d985z)iF!H&zvK)-|BX*9ts*y)-QA#{<@b'
    b'om{i`IcIihZpH$<`AEII%{UD5TD8eV3J<^FjL#)iq=89HB}nt0>uS+Z;_bYczbD??+tB#qcj4~`$IACMo+yM?Q&EgX_iF@4V'
    b'(9G<@Mk6xyA|Hf(O2{^<;W}anALFU%kk0Pb!(`n|l(%NQQ_fAq*{^gfM!bCn1a{Aq*A3e_TQsM@w|RdUbckTJIX&$Ie>w^P$'
    b't1)AI{6l231)H=%)XP!MyKO$#xDV0`-lQwVmBHih8adZrK%sbUC8_hJy|{x=_LRw>BKH@MNmYl?NT8wgFE4v#ZJZ8HqiI8dg'
    b'F%olu7ccK;>X55))`n8U9YW(xuOdC+C)l<8TOkH#I>cCreIV63N?rk)X;?H~8OduuY<UOVkHAX=O;qrtSK=NZuA%dd~yaFmV'
    b'=>NuXeejRY4DqO{Dis(CNp_rr;+P5gX`puhzIv)h9x*jwe0Ansurr@je<)FfxF-C0!{S2hzQJ|-yawVdRzZlk+-nN?-P;V3N'
    b'5_L9<fdwtGlJ{@Sq>Wg`-o1j%3OZ8rmZUUczMZ>=Wk>?i*l|V-?m_U8*fgawL*#YVihqVO0dureB!K{0BM731}SnBwulT#wT'
    b'k=%TST@fwuscGsWwKA#TJpFX;zV+VvERDPK!vdgV-W+9JYuIPq&H`S#^a-wwO$oBi~kStEZ;Pk?cm@UXml3LkU?#W>v9@d;w'
    b'WRp76Gc?2IfTS0anZ+fi1L&m)V-W8PMg9gs!j7sw(qGtw&Z8DtT8)L|9b4jCci9c@rz-PpQ@5*OXiROO6#V=;<`F|)(X<`Q`'
    b'evXxwKC=sI10`oy_i3|mAlo*SQfx!22sxmSJ+CE^oBYdD52ebpJxL;%4fI!CzuqxF$Q~=Nyr2O8dbG9<z`@k5rQGZYq0|G11'
    b'YHuU~va-|*Spr@au2e*KoMjcLJKoF?m{HRr5FZJ!2n2ZqM8HCDqSsgnF#kTZj9oN01m^TWD1ce?E`%5X-K_@>W!Y>u9*>Ai9'
    b'ynDB1m@)8d!#@Ii-%9GDg&ZQEC};AU#Y^?k&Vo`QXtF;I7|w(ZD2l;1~MQj&!P-Ymy-ceW44-KBLzb1(Zmvg+TN3-Rc40qBx'
    b'$9B%#)<mlcbdpJxN+MM)W^4Nvop+I&XBYQRKLFXETd#{l4fyU*oCXCH_O_GZB<B-XVc@=C@D$8f^$2qIF<hu44f0rFV5*tR#'
    b'efCF+T-<~osD9<dHh4>o|V>J{k|+4D<CdQJ$<rH=64VECW0iJ(kygMc%9w*U%K34y~`nBOW(>%!MM$C&VE&}^s#2e9tAsfYf'
    b'?bvQ6g2I`=^Cb~`=*#My*a?m9V+E8zxFp5TM``_HP6wkWXdJANGTW(h_YGQ!2x8SKZaIO`N0U*=|n~W^CF7GZqa?Qpo#w&Y9'
    b'cvtMP!u%@`m0Q7<p(8EJfo)>x(pxWGE=3v0tcSGNtMv>eVK+X}<ld?h`5OKiGd$dQ#v4gjG*RQ%pUW!BIJ#t@iPV-B5A^Q`j'
    b'dyfHiPdAP?>2SZzxI!Wz_vPR<ZkppJP;4$zlFp*?m>wiVmla1FBbBU3Jg&~eaBPZQ{PkHQ{PknpI*Nd#Z&+9P(MB<6s5+8x}'
    b'5QQ{*$|qT^*jfcYa+@@sz(!`9E@r$sq'
)


if __name__=='__main__': sys.exit(main())
