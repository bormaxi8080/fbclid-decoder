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
import struct
import zipfile
import zlib
import base64
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs

VERSION = '1.28.0'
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
            name=take(4).decode('ascii'); kind=TYPES.get(name.lower()) if name.lower() in TIMES else TYPES.get(name)
            if kind is None: raise ValueError('Unknown field: '+repr(name))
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
    tail=data[pos:]; versions={ 'Iw':{29:44,30:46}, 'PA':{166:44,167:46}}[header]
    valid=len(tail)>=2 and tail[0]==1 and versions.get(tail[1])==len(tail) and not warnings
    if not valid: warnings.append('Unknown or truncated trailer; partial results only')
    if sep:
        try:
            b=b64(suffix); aem={'token':suffix,'length':len(b),'hex':b.hex()}
            if len(b) not in (16,66): warnings.append('Unusual AEM length')
        except ValueError as exc: warnings.append('AEM: '+str(exc)); aem={'token':suffix}
    return {'token':token,'platform':'Facebook' if header=='Iw' else 'Instagram','header':header,'format':('modern' if fields else 'legacy') if valid else 'unknown/partial','epoch':EPOCH,'fields':fields,'payload_hex':data.hex(),'trailer':{'offset':pos,'length':len(tail),'hex':tail.hex(),'version':tail[1] if valid else None},'aem':aem,'structure_valid':valid,'authenticity_verified':False,'warnings':warnings}

def decode_url(url):
    p=urlsplit(url.strip())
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
FULL = SUMMARY + ('url', 'token', 'fields', 'warnings', 'trailer', 'aem')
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
            source = summary if redacted else {**item, **summary, 'url': source_url}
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
            if key == 'fields':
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
        if len(keys) == len(SUMMARY):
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
            if len(keys) > 1:
                box(720, 332, 2, 142 if len(keys) == 3 else 286, RULE)
            if len(keys) > 2:
                box(112, 474, 1216, 2, RULE)
            labels = [('Platform','Платформа'), ('Token format','Формат токена'),
                      ('Structure recognized','Структура распознана'), ('Field count','Число полей'),
                      ('Warning count','Число предупреждений')]
            for i, key in enumerate(keys):
                x, y = 112+i%2*648, 430 if len(keys)<=2 else 360+i//2*175
                text(labels[SUMMARY.index(key)][ru], x, y, 27, MUTED, PANEL, 568)
                value, color = cell(row, key)
                text(value, x, y+72, 44, color, PANEL, 568)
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


def write_archive(output, formats, rows, keys, pages, total, render, art, ru):
    table = None
    with zipfile.ZipFile(output, 'w') as archive:
        for fmt in formats:
            if fmt == 'png':
                for number in pages:
                    suffix = f'-{number}-of-{total}' if total > 1 else ''
                    info = zipfile.ZipInfo('fbclid-redacted'+suffix+'.png')
                    archive.writestr(info, render(number).png())
            elif fmt == 'pdf':
                with archive.open(zipfile.ZipInfo('fbclid-redacted.pdf'), 'w', force_zip64=True) as pdf:
                    write_pdf(pdf, pages, render, art, ru)
            else:
                if table is None:
                    # Match the web archive. Exclude analysis time and free-form metadata.
                    fields = ('row', 'token_index', 'status', 'error', 'version', 'redacted', *keys)
                    table = [{key: row[key] for key in fields} for number in pages
                             for row in rows[(number-1)*PAGE_ROWS:number*PAGE_ROWS]]
                extension = 'md' if fmt == 'markdown' else fmt
                info = zipfile.ZipInfo('fbclid-redacted.'+extension)
                archive.writestr(info, serialize(table, fmt)+'\n', compress_type=zipfile.ZIP_DEFLATED)


def visual_report(output, rows, keys, fmt, spec, ru, filtered, *, first_png=False, zip_formats=('png',)):
    if not rows:
        raise ReportError('Нет совпадений. Файл не создан.' if ru else 'No matches. No file created.')
    total = (len(rows)+PAGE_ROWS-1)//PAGE_ROWS
    pages = page_selection(spec, total, ru)
    if not pages:
        raise ReportError('Нет выбранных страниц.' if ru else 'No pages selected.')
    if fmt == 'png' and len(pages) != 1 and not first_png:
        raise ReportError('Для PNG выберите одну страницу.' if ru else 'Select one page for PNG.')
    art = Artwork() if fmt != 'zip' or {'png', 'pdf'}.intersection(zip_formats) else None

    def render(number):
        return report_page(art, rows, number, keys, ru, filtered)

    if fmt == 'png':
        output.write(render(pages[0]).png())
    elif fmt == 'zip':
        write_archive(output, zip_formats, rows, keys, pages, total, render, art, ru)
    else:
        write_pdf(output, pages, render, art, ru)


def export_formats(args, rows, columns, filtered, ru):
    # One analysis supplies the same row numbers, timestamp and filters to every file.
    multiple = len(args.format) > 1
    prefix = args.output
    if multiple and os.path.isdir(prefix):
        prefix = os.path.join(prefix, 'fbclid-report')
    keys = [key for key in SUMMARY if key in columns]
    with ExitStack() as staged:
        for fmt in args.format:
            extension = 'md' if fmt == 'markdown' else fmt
            path = f'{prefix}.{extension}' if multiple else prefix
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
                output.write((serialize(rows, fmt, columns) + '\n').encode('utf-8'))
            output.flush()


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
    options.add_argument('--input', metavar='ФАЙЛ' if ru else 'FILE',
                         help='TXT с одной ссылкой на строку или CSV со столбцом url'
                         if ru else 'TXT with one URL per line or CSV with a url column')
    options.add_argument('--format', '--formats', action='append', metavar='ФОРМАТ' if ru else 'FORMAT',
                         help=('Перечислите через запятую или повторите параметр. Для нескольких форматов '
                               'нужен -o. PNG, PDF и ZIP обезличивают весь набор. ' if ru else
                               'Separate with commas or repeat. Multiple formats require -o. '
                               'PNG, PDF and ZIP redact the entire set. ') + ', '.join(REPORT_FORMATS))
    options.add_argument('--zip-formats', action='append', metavar='ФОРМАТЫ' if ru else 'FORMATS',
                         help=('Один обезличенный ZIP. Перечислите через запятую или повторите параметр. '
                               'По умолчанию только png. ' if ru else
                               'One redacted ZIP. Separate with commas or repeat. Default: png only. ')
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
    filters = dict(result=args.result, platform=args.platform,
                   token_format='unknown/partial' if args.token_format == 'partial' else args.token_format)
    if sum(map(bool, (args.input, args.example, args.url))) > 1:
        p.error('Выберите один источник данных' if ru else 'Choose one input source')
    def parse_formats(groups):
        return [fmt.strip().lower() for group in groups for fmt in group.split(',')]

    args.format = parse_formats(args.format or [])
    args.zip_formats = parse_formats(args.zip_formats or [])
    if args.zip_formats:
        if any(fmt not in REPORT_FORMATS or fmt == 'zip' for fmt in args.zip_formats):
            p.error('Для --zip-formats выберите json, csv, markdown, pdf или png' if ru else
                    'For --zip-formats choose json, csv, markdown, pdf or png')
        if len(set(args.zip_formats)) != len(args.zip_formats):
            p.error('Не повторяйте форматы в --zip-formats' if ru else 'Do not repeat formats in --zip-formats')
        if not args.format:
            args.format = ['zip']
        elif 'zip' not in args.format:
            p.error('Параметр --zip-formats требует zip в --format' if ru else
                    'Include zip in --format when using --zip-formats')
    else:
        args.zip_formats = ['png']
    if any(fmt not in REPORT_FORMATS for fmt in args.format):
        p.error('Для --format выберите json, csv, markdown, png, pdf или zip' if ru else
                'For --format choose json, csv, markdown, png, pdf or zip')
    if len(set(args.format)) != len(args.format):
        p.error('Форматы не должны повторяться' if ru else 'Do not repeat a format')
    if args.json and args.format and args.format != ['json']:
        p.error('Несовместимые форматы вывода' if ru else 'Conflicting formats')
    multiple = len(args.format) > 1
    if multiple and not args.output:
        p.error('Для нескольких форматов укажите префикс или каталог через -o' if ru else
                'Specify a prefix or directory with -o for multiple formats')
    visual = any(fmt in VISUAL_FORMATS for fmt in args.format)
    if visual:
        args.redacted = True
        if not args.output:
            p.error('Для PNG, PDF и ZIP укажите файл через -o' if ru else
                    'Specify an output file with -o for PNG, PDF and ZIP')
    elif args.pages is not None:
        p.error('Параметр --pages доступен только для PNG, PDF и ZIP'
                if ru else '--pages requires PNG, PDF or ZIP')
    allowed = SUMMARY if args.redacted else FULL
    columns = [k.strip() for k in args.fields.split(',')] if args.fields is not None else allowed
    if not set(columns).issubset(allowed):
        p.error('Недопустимое поле для этого режима экспорта' if ru else 'Unsupported field for this export mode')
    if args.license:
        print(BUNDLED_LICENSE, end='')
        return 0
    try:
        detailed = args.input or args.format or args.fields
        if detailed:
            urls = batch_urls(args.input) if args.input else [
                EXAMPLE if args.example else args.url or input()]
            rows, ok = analysis(urls, columns, args.redacted, filters=filters)
            if visual or multiple:
                if not args.redacted:
                    print('Предупреждение: полные отчёты могут содержать ссылки и токены.'
                          if ru else 'Warning: full reports can contain sensitive URLs and tokens.',
                          file=sys.stderr)
                export_formats(args, rows, columns, any(filters.values()), ru)
                return 0 if ok else 2
            text = serialize(rows, args.format[0] if args.format else 'json', columns)
        else:
            prompt = 'Полная ссылка: ' if ru else 'Full URL: '
            if (args.lang or any(filters.values())) and (args.json or args.redacted) and not (args.example or args.url):
                # Keep stdout clean in explicit language modes, preserving legacy prompts otherwise.
                if sys.stdin.isatty():
                    print(prompt, end='', file=sys.stderr, flush=True)
                prompt = ''
            url = EXAMPLE if args.example else args.url or input(prompt)
            result = decode_url(url)
            selected, ok = select_results(result, filters)
            if len(selected) != len(result['results']):
                result = {'url': '', 'results': [item for _, item in selected]}
            if args.redacted:
                text=json.dumps(redact(result), indent=2)
            elif args.json: text=json.dumps(result,ensure_ascii=False,indent=2)
            else:
                text = human_report(result, ru)
        if detailed and not args.redacted and not args.output:
            print('Предупреждение: отчёт может содержать конфиденциальные данные.'
                  if ru else 'Warning: report may contain sensitive data.', file=sys.stderr)
        if args.output:
            if not args.redacted:
                print('Предупреждение: полный отчёт может содержать конфиденциальные ссылки и токены.'
                      if ru else 'Warning: full reports can contain sensitive URLs and tokens.', file=sys.stderr)
            save_report(args.output, text)
        else: print(text)
        return 0 if ok else 2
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
    b'c-rh;2Y3`k8=gxpJs~~0a3O@=LhrpJMY<?pLq$PF<VR_W2#R7s1w{mvYD0=tDM}R(kluSI36S2COYY|1sXMc`2?-<t^yXQ}%'
    b'{#lZ)90J7tzT%EpW|{|j>~a5F307#9GByAT#n0eIWEWLxEz<`a$JtfaXBu><+vP|<8oY%E1zpe#{1-QG=<}GT*Y|xeYxHC^!'
    b'NDuT6uAN^G6#vn#FNBuDiZonADw5sDiJ^s7j9Ja$Jt9sB~bFt}iycbRWyyx?|@O$~mG+)y6GbJ4S`$y7%kT)i2mjoczvT_1Z'
    b'?+-(00Z)lw*DRKrHe8EFMyD}P^mcbU)r{`)&-UT_WtKVqNMd%)v`FJ1we-?7+5x*mi9X<w=@=X~?;*tQDK-)PXGw(hgakC~f'
    b'>6>lNu|FF2^#>uV3_#)-(Zz@|X^Q%aObj+`ZeRAC$|FFY=Cc1Rv=r12Dxz;Y^HSpPIODOYONeRU=zY0H|9rNp7Il1m`6a04f'
    b'i2FXd=tM|}E4j>zWqz&Ru--Ah{(bX{&xLn?c=AD;t;IF|$(5LvQbL*6sMp}$=T{+zv}1lfjFap2FZz`b@39mn*NU}ko_OY&F'
    b'TVczj(7I#uO(JDZ{MEZ%~xZi#XD!som<G!c-Ql*Fr(TrzaF~Dwer%0;>~dWKO_0?Q8W6L(Byh+^5naCs*raUwMbQJ)h?F#bv'
    b'rrnUYL_5@t|XVJqY?v;^ZpE{EK&;FX~>SdxeBY+zW@WM4A7N`Soy3t`!%?73NO+$)#N3RU+?kij@SbO?*7EYIXb6Wvf=*<5<'
    b'1N`E?h&XNk_Q`pudZ*Tg(|?u;g%Z|2Rrm-#j3?THWOib00`AMx+zcSG-&+7|L8r8~KbWed|C5>4B*yT=^%A3aP`|2J-&ed?5'
    b'H)9(BHDqx(H=KLzIW7^I5+jl2SEMR^eICkWLJv<hE%8+a5<Q{jtbK(Bi3%KE{%|#Y8D=m5NO?U3{#R4+v{AkaT=$&GjUzKXq'
    b'x{vd#OV3_~=Y&+NTQ9$Slw)b}N;=5=dcgTJ1<x;WW|gZ}p)mO@J~XP>PkFkH_UmuImBMJB{Nac9eSYOPLP}wNtysIJsLaNfM'
    b'(7ASUmr8(9{HBK^XurTlMgrxw15F$t9i{r&WOTHF6CN%WkNB|uhJatr8&O}U*D3RUu7#+DlUHhy^98P=hp)+Whmt4RV<TByt'
    b'zixY7fr*dUf>Z!jFMJw{I(j`SsbCU)tj%-yBoQ^DDnbsMoY<k@!vpwCBukzUlkKpfwve+{OHQ@TGVK%%ErA>Pin>Qy$eMy*+'
    b'=hz3lks<D*MX5Kvsrwcw{8i?<UWfBNYX;(pw_^3^@I=dFY|`+Iio+hd<w<Cd-M?;JE_2uWT1%P)m2r|zm!7>Riymxbqs4S#U'
    b'vSAI!bk|*Ew<ht+kt5t_i_p;a)a79$9S~}dtQk!4J#mT&*2>u>5Qc6OabMM#JTVGZ#KH5oCx$Za-bQR+Z`8v%TUwF4iDbKHa'
    b'8Cu17?kHqx>yDl6Q}-S`aKGkPQS-dJLY7=Ur8&RyGd<SaFyfOw;!}ZU^WDua-KPq#MO<8MRVAuUA+vgG^5nalVxbX{#c2OkL'
    b'gr&7u`}A=U$$bUIrHb+<K24qEmA)H2MzwW&M$l4H4pXtdV1*4V(F%P;VKt(g52X7tr+K5QLkgCPn9U)v32Lp2V4j2j_0qp=M'
    b'OIG{36J_eIp;h^H)M@a={eWy}Ju2-V>H`1)0m)-;<P{`ryy6;ynZvRsZmzm|q1a6>vby&-upvonM8a=n8oiEHEuz0`DHhWRC'
    b'guaLq3?x@PoKlG^rdba&cT_S%ULf_(Wdt_@rM)Xg)jLdD`eKo#%kb<D5Qxuz{2lHYU~^hRfr)cd8j#U-!~2rFBR`Wr=UuE4V'
    b'4rKVxH<*&brok8K4Uk}~<;xpoPJ<G?U(sKO%+AV7pyOr6!H&+SCL_*6~xN8<fk;-%a>gD@8zwR%=@KDb$-7(*^TfM^1h^;A8'
    b'?$PU1iO!CW-MbfcsDCwg&Rv&Hp&Ltr!T!+Aub-AJwa=$kgGNOv+vo`s9^U!&d+fwQ>dyy9gx`xFo2g5lB{zhWFLxK^yc~U9x'
    b'5ci-#uUr+EZ(siUa3k639w3Me%*z9xwyu8;VFTKVty6LL`Au#{_>0}u5D1Y@Pe>=cM(ujXHW$gCfh4Dm4uU-l9*rLEn0NH=2'
    b't1`T^u=i@?Si^@;f&@Ii_=A+|C#93jWEJ#+~clbvd7T@x=nh)oX9OskvX7K7}8O1=wP=@7hhbJO!A|mZ$>8eVkwa96ngo3|F'
    b'uJy^!TB*u?eWonM9ATsGXCco#EEWE<YQ|C|!#VwFVBrAd^Qnth6RkFu=k-ZN?H)WVeZ>7hf*SE;si<;uIW|9V*FSLJ$DO74?'
    b'+#hY`9vWOp+`PH>opHi4#{RR#yQ9s7_ZeRHj`N%2>U%O(qPmJnVa<00HOa2m^kH59j^p9N%4AsIvcr7-jSXy}O#CJ-<KfuG~'
    b'gRa=87|(6v?RSc|sMYG$D@M22#WH_qe)CQ7az9E=x>TeGr+xNWu`FMeYSbzT|27YokH<nX<XiP>M6Ud9cxU00JfCf8@0Cz#^'
    b'Rsxp_qMHGw|>bHoW(T;LL(v{DF1BSX1RbXE;;dz`9xN&{;!cQ7gc??s4V?&caA89GXHP<c-{8gxOMYA=KSPy&*wJ`w*S5R0r'
    b'6m2YFGC@{fcTQlHaxe$RSNWr_P`Kk2K?BBia{6NnV3D>R6}PKj`4N9M`|~%8wi0|5bJNz5HRXyJOlrF307#{EGgG^G&xWIU3'
    b'DzIj$mIWh+M(JgrKOiQ%{$*MD|Xb2NqHa$Ju2<+vP|<8oY%%W*j_$K|*jm*a9=j>~a5F307#9GByAT#n0eIWEWLxEz<`a$Jt'
    b'9Fqa8L0^knZO`s0Q^>Fb3U^;|wIRJ(EVFGnQqDPPif`D5Z{0{%<0pX+g$G0%U9sM=L!rw5^48mvek7+P32>&<*ci_L3Asmf='
    b'ya{1t{9`9Pf&T_s;RpD~a}YMcKUTpQ1N!Tc0q0<#7lhsLk9jc74gGbx1(#u<C4^7mAD_V70Q}=D+=l-uWv>Sk{R8~bZ?7@C<'
    b'8p4S8USdhcLS2}rw@*oOMonF!LMGa{5n<F{jn_N@AFE$yiNJh2EPZwqsrgcmA^^o*4F5uN&qZY{_Mr|LBQhx{H6R^i(AL4{2'
    b'BwmQRUB4{5q8DR05D{WD|ft;$$O_piK86Aed%~UYm?w+lIat7pyJqv7@Z$r|Y^8KreX#0TF8Dw&Kcx`mFk!eQ1MtkKL1CiCH'
    b's%wp@MMa!&O}t&B%E`qBFyWjW;wbUQSo?;|3BLZgQhs0W4MT?oJg8qk)jFl51@gxt(azxJdJtlqZXO9PNW;0-fpwekrao`#T'
    b'GXwWV(;YWuf;ANqVWf3r503s0ZqyUUp;#q-eyk5Eje5}SB+(w=6!sG2yl=xp>Jl+=#$n_pP{(PPi|53evEPCM=1{O7ZisBR0'
    b'{7quBd|w#A1RBzoE7R}012-%gS2zBTcEgYSzW7!e0N%vw&zJKbt>O{T<2*vT2+hzI0Rse}Jp!Uw%qh6{c|HXJ7)r8?`_M%Oj'
    b'y?xu0K$blN29s_5rp&--V%UX^9KO{f1~CV;(keVra$xN>rKL4Lwg=TdHhd&g%U1!%fR2|(6cV>KH7OP-4cIbZWlUR8}W4xt%'
    b'ztrfZ_aAuBV_3ya#2VmPH1f_CUB!1V%!5t)T!!C?m9YbpiMt!j(V(21A%uP5=UL<GQK9A_xyVi$FZIHU=^vhB<`+Xs9mNwjj'
    b'U+8q=10Q_X1?+ocKtR2KWVaKMQa%dO2Ly@4jvD-E=7xs50PE5AHd$2YLcemviVtjb(L<3r5+YX!(PXaI`<_@YP7C_gG4`=o0'
    b'%?|{xY)Az~V%)`YpGO)Ki86>a$b~MJ4e&LtCPGrnAQOBJ3sLjziw+_y3=R{uA{U&?36OQ-Gg%S{vj2iI~U(cF@SGGgIY_#nf'
    b')sniR)vBIQmF8%sw_A1Fa&vW847`ZyM)Uj@)p49S7~WEVchQfG$9-z;Q~stYE8A!U%s`tT`q3GHC(z$#(11tf8$xUSGy@*T#'
    b'Eb9<T9RKunGW!-xmWpn3{RHb{H?id$<+Rf##8&T)p5|e7)$bjsbQq$nv#|iCptW!nfdm>PN6yKBH$$fn2(k%b+raTS+r+acu'
    b'R@rnAEuOy0nM^@Hon{t^n*peImpgpc{G!z#=r7gy9u}wv6Gz4ey`@TPT!Ev;uq}+%O1rVweCZ3lChZ-HZ7+Fo9-l%sCBQela'
    b'~S`PjG3NmAe*-cDa);1{9g5Pj%@2FqX7JUSv$XoCWTqm-tYP*v6<)FL^Mke>)xiSn4E{McUAqeBAQR6KuWS!NBR19cjSClTr'
    b'tR6Eb#`ZL;?TrVoWeyQZy;v^kNk12m|xze4<qTDhOE$g`X=nxw(-T|uu&>8*xv7!ggBT1Ph&WDA{y@#GHf0D-+l4<1f%*sm{'
    b'c`3)gYfW0NIiIa97G20lKRde?8whjQ=p9RduhhIT$x$0^C!d6bq5INNXH8XpoHfwyoQSD)rMBqS4a$#yl)sylzdtb`TiHw(A'
    b'c|CZ#E8jGWf%@be?JN~eGO?PjmN~X9-%xNd4~MXW|Wpf!|zMAT=*PK+sop@_pt&j65>@60fh;LX>&W5a|s_Fr^J5;tV>C_6e'
    b'0tE(aGWa?3y!a85e)-$;Mm@kml**2|yn-nlV<`Uj>Jv=4S%!L1JJ4rRl!Gg{~pw=R)>FaenotTZ=GBm(l9BRyPu~RKzO(=5p'
    b'u-bjCm{Y@#cJwxKZ?fR@F+6bVO%n*Lym^8X47p*1+u6O2H;MoG70WHN=LLG&U<>abP!ALTDO8Y1E`7Y)t{$`2dre5V`I=8g!'
    b'<juHY-0y3<`P#?G>!fO_JwI><|pOIC*F)iUj<#&wJ8Z;bP&2YY*O`rov3<yw8kOxR!mc&EfwkLNS5MHs^NsEwbA!MWS&VhMs'
    b'*`x?2j>twWA^XLr9!Cv3S)21VPYn{&+^#&f7leG=>g_;HZxY{yj|wA21f<fnh$Cin&!;Nliu1wirc~1#UK%92zF3~jYa2#*<'
    b'B{5twk2-guMXW(=!TWA1kt@q&43J&-kCy<=%)G^sA3D6`FKT*kHHAuQJ*Kzd(2j*KobNk5vLR0?puh+3cC2H0cCRoXp!r{?k'
    b'QuzIpeqgY?l!p)u@DD2l85c-_*-9Y8<Hr=$)mhsnQw;HLan9PP2~0<z`%5`Dzeq%T6FMC?JToa$eT$Q|sQX#@;IQg>9YLezd'
    b'|{O@KN+jA8xIG={NeX*7ZlAv>+8m;sSBd1WPxtlH1YSUH4!E@Li`?&Df)k&NL}>t`}Hm^GwOmOb`m`B+nCqp9C^xo&!Gz}u>'
    b'<&{o#$xYNH+sm|8>&LGh*z)#L&2q;{9qc9@wCeBW|g^l0q`|^1|{PB))6X^0EZl}V>P2dqafAKNq)4!v$bK(#EIE+!f)px4J'
    b'wYDMrvvhIv;^R&o46W)K<P!SGmnj6p!~HdyjnBtuuWAfAgOP_xcB_}($|$UjlrNJku8so6*GB=vD`YcujYwu|<c~5&R>>hUM'
    b'%Kw6+W5MdKVg`>Qc_G@D`5`ju5_GrI4(CccK6&t0l2-p3hU)Yb=SY4>6=o=#C^1=*n?CL88d-yAkibhLr8l-f0#gbTcTH}ho'
    b'&A6#m|HE(5i$OPWVLGD7o+6@;DkTE$IeL&N}4hpT6j)E%oe=Jq%<y>Vc+5pqTrk=-_)^+FrXO=t8(yibv2n>{2<gWS!9@y;5'
    b'E*ZAV1QU9BK4h3(P&zFtvW9<LziMrFGtJ*KMtGXIFq(toj>jA4f7`LYtW`8NcfF-gm^%W4Fk3Xzs-S457(<3UoZyP-2IJQ5)'
    b'Fg!^U$9`cuZ#}m_3`+cPz^TI3L9v>5U6eRiv_}Xm~|IVmDFBB9tfu11I6kuX7rDr?g$Z|Ea&%`sUfX8DIV5mil!@+<aA~iTV'
    b'W*RPOaK!yos6HgB`bWgyy@3f@W&G@)BjOXMK$zejrX1CV%6K{D%=gqp2vfXd9IS<K*A)n70}W0^W_7i=(=|wBh#H)1;?LRRX'
    b'64Pvp7uCm$$SNLa2oCsH-TQ_VPpyyiKv@bYM?zv<W3qaBh(&)Gqsqq=wyd$usPY7S0P~&XDTQ5iW)351F<+|3>_Tus%fx5<w'
    b'U$hgCQx2ZKekEO(gs%5yPxiE#`IG9wQ8B4dxzgk6|V=*<5?8#H0Jrr596kVs=ec7s<zBIq5jhQ;^HCa0m-`yQ1as=CeT_P4P'
    b'm9m^B8(FHFT5IU(*H5^Q&Xj0XWgcpf1nKM-aoCOB^!uyi?tag=7D8$vK$ca4?mZG_bXJ4I|F;a2HAYxj;g11ZZS0-0%9aG6u'
    b'^reRn?%M7}qy2U&l=-zlOf_}4agTrM=HUqd!!aCoR70YAj@=IwsvAaL0Mv3)4G7|`<o&Tk`!ESlm=5I%=Z4*{RuTF^T3p<Ew'
    b'WGBX}<wz((W*2miXU7X-K0NHuzI|t)h-6&+wVy%vXi}Pp3G`LQZU`N_&*QPX`-AE{y<ZIPkA+n1JlZDI=_uMzK^Lnuc2}d$K'
    b'du?O?Wj~&Gj^xm_1LX}$L>{W>_%ZOcRCQC4a1@Wq=UiVkw|-SoG^BORtk!E*$ENq*hTEuo~XK42l>;n`zsJOFA@&=l5C#fV;'
    b'BCw^fi<={q+Lkb~1J+5B}F7%x$g#+bIosEl>lZ;;%Evn9Dz;_$JU#%Md;AWj%Yg(?olwQyX<WIEBx|5;}2&I3dx~R%y&2S<^'
    b'b{9>o9sNSjY~gyvmIoiuMh6KPk%>s5sD={Fn^4M&{CcfEn`8YUvHNKkskD3)*}6Ah|#AL6$kH;5x2pMxJ2kwA2C-(>>*x%j2'
    b'+qO)n1+h?|X{tTu<oxYQ~BV?-=02kE9OX_%)Y4ZL}3?MmNqBGIQ8b5$Cuq7U5ZM>BRtANuL%sbrw-AimfJetSeafAvfJE$V0'
    b'DO76N`h)F+6=7Ak9AldeBHsbaz~afW6|t1&Zn#ZU86u%=%dlEL9<_g_{DDYulprCx*&-~|m?cu?u^HR1W?0iNE+34U4B#=;a'
    b'(-7doc?xq28b*c{TwCgUHn%76Bt0nMe1m5#u!Qu5wu^1&~b1FTR(`1R5|y8rRV^Np{Eg4g-vTbaFNtD0WEV8Xt<qe=TqTBwD'
    b'f+ZGQXKF5#h=?ea?~dTp}Lz#r}lc^eev&aVM?&IBs3Ea-WcNi#lU@Q*8=;i^vmaER~u@*VhDcuvwr=F&`zeD<X*^th%45gbS'
    b'~OxS*ctOu-6C%WgT-BfhOXm#HBU^=d9t!;-g!%9zOEk~b`$OL52IJtl0xQoMd(vmnL8vcBb}JVDlnAIX|1Nd$efsBm^}LDEG'
    b'%8KjP+5^I2Pd8P?G0TRmwl&!@vUn|j%1o&JAzcna?I2?+pTTXp}n^-!5G?x~j==+!$LaRs>h!t_r-g*wDY=ulFI0UsN)umL{'
    b'W24f@N{hd)q<lvNmsoG04*(67&1NcLuAWwqH<iD8iO@{h88&o*Fj`scZM6SBBQkwu+)XT_6g(32L`{Vbt^E+|(j6!}V0&-`o'
    b'mW3*>O`0vY!#tw-Ckf8gkR%5@e^Dxq*E|%5LO9M{y*Z18of7X!marVpPQ5?t+*|MxqeLiVWPyMoGLf7ssm6Hs@h&uOJV_Cw~'
    b'3l4CVWPal%ceH)<G`vq6&{SX$m1&UPV8hkzf%fvYu{3WwI#z!Prtt-wwnxClK}4ALLG~;V>3}zFeH@gO>AsXpk>KW40WXcxU'
    b'6c2Hhg;u=X}p=kPJSUwR?J`+&1B8k5jW%Haxs!Ev<q!r}G_N^FTjzqL@S4&!|pL&NRHEKH41sVr0?B+K2z5L}{tPl#>#B`Q%'
    b'(ykw;it+duQqO%l?HqQ0<U~-O?=y65}phd}2N3B>{(A=t0y&<S#Yn0X<1eMnH_d=yj2o}^QyJJQN)voEtdh-W%z;HXq9zeQ!'
    b'@T@Xer!Z+B08bM7x*A$b{-o7dkNTq;S}QUbbFVy-xZ?xuo4iS0XSA%dN{;NqNM3!BX2F!eClV=&l$x?VBxr_6gqJ#G0)q)1w'
    b'?w8j{O$<&s!DiRLr7gS4fqVR-;D!!LdBQo@s4OAwyJE<@Y}-S7_FvQ^=ZAjzRp7N%K<!&J1?sNk4GWyD^Uz53Lxj0N-hnUb9'
    b'&HS*7Z${RBworEBBa26;lT=f#*P)pO3QXggm+MSV~^n`6Xlp14sBxYhC3y*&x<@+OCp^cO9f`mgFq#Az5^n^?Z5l#dIrqptI'
    b'6C=Y`kymi55UI*yi(1r=R^dlreKCGV?1xBBa7`YO%+)u`(HSMekcBEG+oo3ObbAaN6To>KOCstAmPVgsryyq*)ipdts}C$h1'
    b'$whUk)E|db+w@hIZZItnr$CR;tr8H6=)ommL!-D{AIRhdzpF6O?Z3)$7!EYHKYMNlBvsNref{6lCNlDY&^SV@Bc*7F2s4|{Q'
    b'FMzZ%KA1aGcgBGP%k^!qqA}|>S5&cH289?VB~JD-m8n1OLo!Nl2eFpA$~FI(hRbN6pSDtZj^-KaQ}=DuSj)xt0k>~ub?>?}4'
    b'<=b|Y<n$0Dg97U<(g^pM}cAj{6D>reS2j~4pbz^8{0b+Fdh=eX%tnPm|xNVnRE)Enw&JS^&|?J#ZX3UEeas!;TzmuMeh#8sy'
    b'Jbw)&%@5-$nX8l|})VBbsu6%GW4gfY&8p`o)~vt5{u3;6=I;0MO$5Qz@3%wS&pL_WX&fxnnwfjljrsC!|x}*f7s_7f88RF@@'
    b'+}L>2d%wBopfG$|ggNsq*&vZx{3A8p-}s(ScTZaZP~I8O7BfOc8WALTdzO=cfS&W%6y=alyDO1)kJiCzJSwdnlXo@5)5($VE'
    b'-2_@0VPehx=R>TW7I;3o7=2mpA)c;9T!#AsH<0bmj1cre$GQRyjIWG^z%Y_+=KUNBOAyXKNXPg*sgATM$iZ&FNQ)UZbuN_E+'
    b'qW_SL{K_Funp$L9;h|VlYY>1KHz|nP>apS3s4}iqC*?A#xR0QZA1(vOhzhN-(>I51<))nav7eE&-0%|L5z2jYCFl09H8}7t8'
    b'S5#vv^&B^4t!Rw92)R>UKH5Kl>DP8fK;yBnNBp@5e!VRgO{TO0TXx`B)SK<s|or2)wWK_{xyMDV4_E;yI6n%e%SY2Dg3a~^K'
    b'2kF>4JbS(7x+T`JnSCL-a~0`eC{JWe6UquVU6(Ne)y>JX(jU0NRdn2B>$SeImV!`UskeiOtnK&?+2TTgVitAyfh~aIK;U+!o'
    b'XlFwg_>HZMg81uJ`zD>%?{L?TYhxw1mhtKVh{1gtLgld<-I35+P@KrP+BCh!_a3-bx16RO^d_>4ot3?O9Ym7M7LL}da?V+qr'
    b'BUTq?yj48_!I9FY;(!&YX*ZrGfQN!*U{^-~m#}a;~^i*C1=8zD(N%VIhJsuxmiehG((1sqVRx-8YaA851L3LZgAAkfC7^&=l'
    b'KK}Qz<eFD$m)uI)CD-jfFS)OCVyx}_GpUwaTgOn7E>3yJAug<8gIdGv761&uvZ%^sdZRIPgwSdyoftDE3Ng6ghgeEw!xcrX^'
    b'*YWt8LOjf)7LOc^KtS#{<E-BnVvUE{)RsU)jwp~;j@yTHmFTfhlOX;a&K=ROSAw-QS#+qe1a;Gh1&%F#|S@6w+n<HqwL?wkM'
    b'@5`dj?sdJ%gMp`Wa+-37kPn<kV&Yqd}Utk2h`7sGp*9w~^l;p#^ul(8D|E?+vv*T1+Fquez$;F<$7JKEm(jI$c(@-zM+|J#>'
    b'4&vF&C~`q@9;Z>h}MfHR_f=2R%g(8M3?>lWE&(%$xXvA1>MY?v4EbUgd}M~@)V*J+lOnJr_+X~e7Zc3ees=s0hx@`>2|>;08'
    b'O8-=@;>63$3+8OHmE*pecS_kFK^~k3?FQ(_l@0l8oO8+KE^78j0`bcwB)uaM`s{EXI{hvk2O!_%nWtt%w(&-3%pc_E*ouMpk'
    b'=lM?%Huo~B><kkaLw1!&Y6wSu1kt~tS|CIV1Qi`XOx<b}D9?7iE)>A?t~s-%QUC*5ptn~D#p@EzY%$bWt&}H(L(T+l#uB+OM'
    b'p=}q(bt;5SiGx@=5o3)WeDbl2WBgyryM(Ht_9#{HrSCLjGjb*c9IIPucJ|h){6#2;x&bFBEJAm(aO?^sksnkX5Dn|%+32Szo'
    b'^?{b>5())yhH<Lz(-Ai=-M;MY~ufH_qG)%Z0Kc3*Kk?(b+Q&q=oo|cq?zsD?=neX(;21nEFOaBi#V-$|XBGq9YQW@X_)kqGg'
    b'Cg98VKLTT7%JN`;T>kyjIJY-voz;-9}^<}sM+jI*smg%O=SEpYQ^%4@=zga$Fzrz-V(rx%28K24~6vTW{DW^fySD_n=N9mKS'
    b'Ta}FXA)Df6`N$CZm0gJi+Xl0s7RBlL(pJhq_{X`{9Y)6Jf1wmL#huXVh1L+*Zqd$Sf6JEHL#-rZ%4UeaS3!jUG)6!jeFg22l'
    b'wC$*Ok-Gn1PKfVv8`Gdh<Rszq1f_VC+Z~YzWl3Q#Vyej(Ame$amZ4gLD!Vwfgu>ckR`mfh;#>DU!n)u2FDzTFk*VB-^hl5*+'
    b'6i~!ZR4g1bWtA8uEU1F7AF&!pwuhC?;WmZh9*^pZ?LjO=Y}!WjrpWA-$wD1WZgxh`LeRgMlqA|Ekv}9<dY*%yeG*~8SELD5;'
    b'L4bIo4MNbFZNsKT>x9Z)J{Nz9cNHpOJRrS{aded&%^ZEIveY@75Zt5G1-gp+*BgW@S@tWMjRgcwTo=JM`x7O;ifvEwaZfR9B'
    b'4?Aph7gQO_!?lOS`*=_bgKEX=>g%jo5gF}XDA;XyR=w9?nMXPHz_X#(4eEbrUW+vD?(nZO2+;o(&@CrNh~OhyB^?HA%lMReg'
    b't&W5{l9N6jJIZV~^HB~eEISi*u&T!i3uhE%>TnnkNNO9?(Vyf}NvVlgsQF5Z9-P=zK`hBjow=fqzJm)YrC}hLw*>=X&ALN@4'
    b'52su-$gv8t#_sZg&Ui%#a2TN%ml3)#P_Voyq+!ax-b}}23<8P4A;H|5n+0~}EFu_1kG~8YL`5wUh)?X*HQ>{fQ!Rl=9SfGzf'
    b'Y=L8pay&uMO-!D7^IB@G$3|Yq6HUGMH>+;lSH-j1kepD0=1XG8BiONiwKHto5mLdXfg&njMfW9350;eh=6if?3&kGqu&#N6#'
    b'MpiQdO(0Hd3lPI^CVahg}0=118rMQk@W!>K2tjxNXPcT{RWyd!;wxI=aYw;X)`&MME~Xn_8jp>)2+6qz<x4iaJPl2c6EheS='
    b'woh@tSVObD)r)Gbyny3bNxN*t&ei+_lTA#vKF`XbN}Ki8S(oXbolk6PAXzmmShI6J;-2b<VOL5T8BEf0dxQ9iFZrN5{v56n='
    b'-6=ZGYjYPJ|<owo`>kRT<=*S_gK9~?D_uyQnv4$1S2Wk4(=PFT~>kU<xe}Z-wRzh5(jFC_(zm0lx>4}uQ^sC!GAbNmCp>ck2'
    b'(*Srcb3QP!L%64F#Apj$h<HFwm29p8@HJOh#w2LuC<|ncOquQ_Jj(osQNXsmu?#3jr2ae)_bRU;x-G5@(5N={7685xa}zS!W'
    b'J5Q-RzJYSqvGqyRH=A`Sh-n10`k5<)QW4z>3eTwThlIYnpm0aEhfP_aH3jJ*}Bc^rad;%-ZCyA*&h4U-qOyTWp9!9tx|(8Wv'
    b'pthy@lUWdrQCuHhYV~P4<?Bo1wi0BGj=|)U#;Rw|xA#aF&#k#ihv@25vJ8tBP<>l+pCLWDbB;T$HuQBx2qloX?6`QnkR7siX'
    b'f&r~k^@xvDU(W}f{x=7bls(bDdR_0ryzc0_EmFkRXu-xK{}5^M}!ybL0Soy)Fp7W+OPE#bCmI=k$4gU-(TKN&lOcDSq>B6cd'
    b'M9$Me_8&&K^S!!+fuDr85BX!o?hVpJ-1u6NQbeAcB5u7_IxC;7%`B4!lg>XdJUGgy*&8ju+MqzbhT$Q3=d#M2c!_a$oYp~7K'
    b'GC{<4P~~tDL+a40G}sBs&=s+3bfAe?Hf7Wan2Gt>6fmT<gqgl7=DwGRR#hyh|3S*7Rx!d(*y5tak|&YfjA5q^&V8IQ2q|VVh'
    b'C8hMA4V&GV>yQlozirnV~lWE`In}Zzp=dN#o}K%rXH;E9qI6@P+VRWj1?TNHH*u&rm>>Kw*2mF%Z-(=L=Bto|0Fmam_a6e9&'
    b'x#V4la4+iQpRv#sR35$9flWs&dOSo=tsjKK%^<WwTYf75e}(6YGdB0#9Q`K$@zs0GtugmpL1%EEFO$C%VCW#CbAFuWA~^zJ-'
    b'wFBe25AP?{!=K`ipl5nYvo8j$H+un>Tx<~BjJNS*or1hmkx01>jLU0VB+n=r>KQ@WXkrzrni8}#rR<JO$T9<$Sq{qhRWqSh8'
    b'^{N^qsmZ9x4wM;*(HtmBpQQMp*nDO4E(|WcN4}(OrfxUMn?K))Sg7je+-j25M4!Qy`+(fDUzx43wL^U$cN5$LHe1=ihJHwaL'
    b'_mXmc-RK1@sO-3o?-=&=x=KG{uvKn{Mche7jq&Tw=U`RK6H8tRyK_71;3i`ghh=lgSvDK1g2a%J5Phn{f!-}DhZ99aHDOlqp'
    b'eAEAqOswp+LB|tt9qa)&{%tDiUeWh`$ZCjok%3LF^bSUx!wp0zi9`7a`U3C8i<EJ4-jNBR!35>2ys-5;$%~hj%J1<^+8V64f'
    b'mL8GS&czks*<HdcPz6-;kbP7*Y)B`33h<NjDj5g2d2(Q1HrR7FvmSov>4DDG1(vQwg{1VATqwSm2u{P8{9+%m2(8m`Qvm8}w'
    b'iZ-;v<IXU$rGKNFPcY4^%6m`;lf<D>TgJGc*XyT#%6f`ZETK}W8<K;4qe(=Fg?Pc3XqJ-MJ0p`2@h#IS%cdw$0mkyZU*CJ=_'
    b'!(kGnt67XR!GM@x^(rEV%*V_1q(o^T<RM}9cR75Y)KEbU2glp|>L`zY>RHt0>sYeB!dSqN&Hc+U!$rvT@`tBE(%)Vpnd&Isg'
    b'?E9bqO;0^-P_vyj=(fAl23<zAL2D~*8K|_STleYf_w8E!QCD`5>wb${Og+o>z<5~XOc2Y~PbPd!zAy1LLPmc|7y|8+7!%8hw'
    b'HH2%ZIzl3e*gyiEvht%giX}Pj^q`Aes;8vo$64}Y!Y%+0~(Q;B9f*7aYX0<8qo#CfQ5m`|L6Fm>CIe$OKU8Ly&b@6noeBBX1'
    b'CPT{R+{L@f&-TtT4w$@>K@}we8!pWuSUmuLBap1Hz@zQ}?sIH*-=i{Wjc7JF<M2sz#zu%V}7nOXEC~rQy@|)>fVY1F!LBplR'
    b'K)U={ah1giffVFa!bbkzSRYbIm+tiwPM_0Et-(|lG##)c5mxPL8F<U{$Sq0R50`o6UM^4v%`Il5)pNIj-fiO(pFcC|0!#QlM'
    b'XDRyTi)*U>LW$i6I{2#}B*ZxvJ%+9~90eG7;f#aXHTN%o}vm+)a{qo9}y=ec}<(zc?H@3uP(<kw_RT{<$Z$XIrb*MqGQtOh+'
    b'M$n2ONYa&uRF64=9GKk%A~MPDo(ky2ODZ|52pF8Fc^3e^Qnd(SDM<+Gjho(TK14I`B_U@wv}>Ob-!*|6b8*C!N`1U>1RZ~^b'
    b'p@opm6;|{#AK}Z@AU3vtPc|W1O3ItD~PR`{=LS}{r%vL9Qut@@M;EE4pdd4q4n0WP2XdMJ6~mz|MPfxwU)0bRGO#~2>yid&5'
    b'sTw=O!NdoXnfcg329MlSvWF|2Dhha8vJwNVg%UJo$pA1#NHUY{C>liYfo#+;$P(`&vjpF^>7D>xmU0xnn1}V=U7hEt^I1sEF'
    b'3^15Lad?4fTFZG?#g*D#IoKCH~CQq3<8CFdm{o>7BLw+0~1*T<JxLFdNrof0UU-(T{Vt>8y+(`An@DL-C_4iIm)e(5AevuAt'
    b'AS^dDDH8x08Zs)E$oEsz&=M=)tan54Y`iz=Y=J`cUQB@j(G#?)y@rB?{k!HH~_N5as85@DLK)*m$Q;%3_i&FbLLQ^mo7Ap}m'
    b'=p!Ps7oj<1vk;+m#MOfcT_ak*0@R)|rB$doT5+!%1Zau&c<EkvXrMaFvI`BFjE(=DuF8x}K$^+NWJJs7@eukwY-Lxfg4+CZg'
    b')BrH*Xb~Z*NkP$wE=Cv=fVkIFHVp)APdw>*vPp<q9kEMD+OM*l;zPTe8b)|MlIq|Vd?)tthy?LLsp;H@vO>G2p}8%IxA?T^i'
    b'xJHY&OyZX^A8eCH#OZSQJRh{~qlYVECOVep1{C5wza{;#2IPo7xV6S26RTla*%3aL^=2Sp@2sj7^D!t5e%q2V-+HE-dZAH$%'
    b'u&8r4{)LfkZ4*15b(nf8c$qNJt4r*k~}s57yK&HO1uh-Lg(R){HtK6QlZ?AL5N+5Fah+9}Z4xA}I$2vJ!UNO6<LY-o6tdt>X'
    b'REKB@>uNvUhpqc2{MmeUOp^kbOfK_`0ATm<}km0TZ)LfDS9j<5qbe`HG0w_LI26C!tfcJq6T=LKWJ%9}S1~_0cHs?F{i*Sa?'
    b'7`aNd+zchBr(^2oTjSU0>??E1g1Zj?>ZWW#S3z1QXEY>FhqJgVA|nn3vkG{kliDs{mQfc(Q*83&jf9$hh2ZN1tz;E}6o&`gh'
    b'4>|vp@ia-{VqWE>2vb_I!cq~G!fbyS(aT77PdfSYq8Z?jk_Q}1D~3VEkRm<PXN<c73?^4k$rXuI$XR$W++7tlf$oooFV2F0u'
    b'oJ*LMmdkkaDR=H}n!;74dr!t*QHfieM3VZc7c4`~(n?pJV=h+YAK6WNZb}f_#EVOJEC4GC=3>)<!;=++t-c$(wzNUd7<+z;H'
    b'^7U2*OSWlW(T2kuZ-HWB**yI8;dgNQZ9N9Z@_h*&eU%iZ*pF~ecRxRx=M@+bmkGPagiLACjd3y?-j;ecW;hsoIH-|61V*jDJ'
    b'g``^wb)Oqb3KFsb4Fd5rF%&w)49dPL-4TB>E#nAJW8Hoz+Z_H%u=<t%G#`E`*W9$SHO`)oiAO5U{4rN(#xbujE8P{LMxbc(3'
    b'l<m}%)O`~fmgqm?C*(_R!m0_#ayJ6;hPH)A;PL!Ma9u>N-Ebk+S=nXP_hL=BmPFrkw^*J`qI>oW@pq!)i0~bk|NXB~5{BV;)'
    b'l#;O2<-bJyc{i09YiihyHF}n&&1gSf7F#!b%81@QRuRfhcmB_Ano&MV(N|orPMFFxXIZ0-|1D$*hQhj{Q`9M!-oV>!}dZVLT'
    b'Fc5#AJMgkaBO*Opr)r7gZ?M#&-zuH>jR8izDxDmSzSXZz>cHe~4(CCLX*vL5c%aq*DxWld&uHS<G5@1iKL}0FQzHNP=Csn*@'
    b'`w8%Q(znG1N=e>O=cOup+Ry)gOilT60$AT^*&fPW+n+_dH+_SUHUk+$Q<kDn+ZO#ev-=~lU7s6j$7ZN9p>22n_tUMlj@sBzo'
    b'4>o1nGF^(JyRKypZ1Kl{XYT++e8B<BjIlZNb*wT;BsE8JV9@x32hMMQgMoFSdA<|BKUCj=~$KglxP<T$8udy!LRs%ICkuL@5'
    b'<#16i-<<AtXvV2;Y6{Ecqk<T%S-wZ0B1d@>XzH%1w5GP2YHI4IshFllCSy;KTE<s7r8zel@bZvO)PnO-;x{61SykpLfsC2%I'
    b'Cgm60<5x-t{fg)V4pfqTDim(P+N**q)o77mlCjFV<fM<zzc$Ck9TJ&;ScI-iUcGuiE{#-QH`D7q)e=#@XG2<*aAMmER-b<9S'
    b'J%RQFQVwYAh1breC)@PLx*b1=2!&LIsZFldG;~X5U!*oSWGG<@py&PDiP58MUl1Hk`xAcZTg<bI^z!dPX5I;-~(C9!BXIZUj'
    b'!lV)n<mP@<056K(l{tqp;9t><^Q6z*<@?fkK^)+a*V%`io0eWz^T%h^<Wp1|H`)pFk|r`9rp*YaE)aqzi3z504qPW10DxZ@`'
    b'4O~<v<kWDc;s+RJ1l3H?kSxXtw{5NVCv1EG`vB<hn-I+zfPFdkO;)<;QY|4_N6S1tDJzGghJnO=v8;O<#jUq1CI>4f3kaOKC'
    b'JZdub1qptE_*6Lr(dye(I{r@aqK1E!R5CIMWSKln(qlYq1VzRluwVwtDa`|Tm_Z$2^>FsU9-@i!SnUrps0-pfL#V{>Q5a8;X'
    b'5TaBgwrkN;JOu8@STo*h@fzuDMr_Vc|putpMDh<>}T#;%r;noYOZiY%0Jk*pM5QmelTz_{}B38#_4iP#n#hUP?1Pg66dlt*b'
    b'oaTBcVCW@?r<bwOn)d1>PL>K)intVMn+8`C3lw?|oIfVEQHapJ>IOhw#q^?o}5uXCXdu@BpTfeu8<}0PiKHqFmmJUG{+AVG>'
    b'o;*+VLDn_I4Zj$NV$5amrkD8|+RR8@(z$FZ~42C9a3PkbD1z`yHG0lP=+GPQfHeZgL0+FGpWymCL&%Gp)lzJZh`{N;Mi&Gr3'
    b'g+tz1o8{YrpZE1pL10%yY;CAD;@f`+9x(|5F{bvC|fn=2qU<M6n+nNT>*>^1`<>(j8RR?#yYZ=Xe9nV*E3mSZlS=cXaN(cXK'
    b'81JGz2eg)eC$xneg{8DY_#0Y-HBbC1#;YX3WYGg)z-egfFB%){l`Xv8x5)kkUDnATWOZJ~zL`yD`XUIw6Fej%+H0|s5Ld{CU'
    b'j@w$*<apx9l#74(zbPOHt~<Mso6KyJx7~KbzXRq$UypU8QZR+dr0eF6uQD)YM1HSmaD1x)-?Ja^cxZ|30mu@G5<z$Y-&r8Z}'
    b'4sE0c7CP1hHy9Eq{P;y`;^D)aYaj52vfD^JK<w&Xs}Hn$OR=+`_83YWRp+Iv)6}b2UF>XwMB09&uxWHxf3GHNX5z%a6zBCLN'
    b'jEj;;xf)b$p%{bAXWC{}_Ifm%6PF(Tmn51ep71jfN*E+SAZ%i0VGfYWZ|H&6gZ!RRs~P$>f|M03Efjm$U>yaH3hMWB2tW!^J'
    b'jA^gWl0we`b<i)}c5KIIv0FBMS-2!INn5_v~<0n1fDJhR)0*+j>q#XOImZ*%4Pjw%W85+9tm4+d%m0pXbzUp`gJrAw5B%}+K'
    b'-Kyg@Rkivi;SyCC&G(MZ8vh9)XQ36JasHXnwYr~6g;%3lIk@-zys4z5<%g{}k&qj|=i@4L+%^%$ZG%~-Q&W!4X+xJC=dYO7D'
    b'e<prSgQ1K8(-IoFKlZ-NgFDcW@}yw`%(xEFVX`M53AG<n3E6#|1b>sD=F*ZygF<ZTTI2});Fm&T{hg;-oy7X<$!@SFhY=89V'
    b'Xr)lHgT^K=M>K+>ePsDFZ@!ZtPAh?++k~8;54ZaCx?P$4jJ1)jW`ygVQnfE%@`App6CYYv)m>{}pJZ&N2p4rQ|F=UMkK!n~`'
    b'zqi%8P8O=;Wi6@5Tx^j|bz9hj;ae9Eep;wb{ksq9<ni67NZ7m>v>L$eOPz-+Zy*a`C_9}Jbqc}orNLnv-#z;Fe|Nvm%Mu5Ux'
    b'bV%g~d@J`1D5Ndc%kPPCm1LlZsIzUAm(smWX6!kMGq!5>2w6jX?H{;{hG-YpMZpx9F%vVGYrpIj|Z>*3BGv2Q3UVfNzn(s*4'
    b'n5-5}ZCEG<mO(3R<BO#2W(&X$I!cI-oF+EfnBT+n@fF?54UL66Xwy7}KNSwozCkxtw<-8z?J#9F*)q!Pgc)PXyMzvjh37HlF'
    b'pHK4R7%A*0md{gocIzQ0a3>=lJpt$jd@T(0u;j5Jx6>5>4I+%GQET=X+f_whA6M4PJ0Kivu7^*ki7Z*eTjJ~M`zX`ZQGo;ZN'
    b'Q}c$=R0|a=~gV`l$~q)l99D0#jZNaci)Kc{E;5{6hl68kmT3@V2lep$=IrnnE~+W|oNC_7T;?#RcrxthsmxY6jmtcEX9GYtb'
    b'fX#avGOd3U7w&@cxk4-0m!zY@7S#Y;|KIyX;zOt@0Y()anPjEo}_+?9rsMxJt1I48x!@-(CSQ)rVMlyu9bq?+5ok@fsM>(9u'
    b'Ad%a{n>?-CcxZbA+;<GOO(1nfL79iE54Edx_I<pAU{wS`H-z&_ZJ%|qsVy!R%!rL;vj1}v8OGtC%`g)}V&4tMyK}(QG<R-y+'
    b'Rpm`#5OM~#pW873+<VbZ$nZ*CG0avpuEVT^W5NoB+>~w>igpH`p-V|`wNThTqD&Sq+Fb1S9*;y?G^J4cxKYpRg7paVZbu6xh'
    b'PtFsi-aZe3sR`g!mvR_I|E}>QuS3-wC3t0MQRMF)#gwqOf;;4mS8jJfchYi6W`Y4L!Yy=j^Iq(GMqz*DdApebRx7h6CtuZ&D'
    b'TIq8C3mQg4SrDu1v?ALT(jD#>0!gnnK+CG(cM}>!zksxeWeYcf-tXn(W<<!UP`~LMQTPG*Bz77cW7r>Gx6uXc%?cBV>OJ5=I'
    b'IugkRUcne%bcANv|l2}(czQ&&10JJLSD2a^%2FQsKiZyX!ScAPPs?6*wE^V|3<gs~Iq`?*(o;cvQZDd&~dOe^J?R0K7K@E_G'
    b'DP~*Nt^`(hC!Q8VsTZl`V<O3k(V7{t>-k>I-1w%Ry>SV7|2vpR@8mI|`d(|=C2s4ttfbcg)mpqw*Tf${IgfZjl`npvd@)ujv'
    b'4db~{RnBzQOaUX;UQSmUdQ1rJgH9kmI4GEPk0tKHy7yGAAh8=ybOqv=Gx$|~a)p%`vdSZ+?ggefB!HkoGE589g2=q}9Xl}CM'
    b'ubEX2+qPB7dvn*p(JJS2l7R98T<)(^wfgu$ae~5@Vw58LZD8OCg>DiubSEhG5A&)ygW~AI^9M_-H~u{J?{=P=u9aC>1zijpb'
    b'zwsMo~!tGCxTVD4lW?p`=)Ft^v%T3yAj%@{<y>HBV;iWnBVsRScmYFX{K+L);7=q3a1g3=La)KFJbyaCUcf0UMpD`kH;7FgT'
    b'3M6cT81^I(^<9llOx*7Gxzm7VEehRi3Ra(vt?_<MUfin2u-YL`)u9Es%Nx<+5xfzR15)w)Z%2zDjKUne~-fbHcM#bZz@(jhw'
    b'#6~2KTsE{y!J8MDo9m^G7TF^ylx|@@l1v-0Hd48*n5$c9F)JC?<=W^gO!<S!3&P_b^)389&S6xATP*9NEhepatdcZI{PFFtI'
    b'gI<q9U}n$_#JdN%t7#ABUo+@#i}wt3muvCx{2D~upb$+A>N4m9c78D&MP9rWs=dPZgqw#oBo3ezX{aq_-&jvFgL=@DoY0Fyt'
    b'T4K|^rBa7@Nz}z-D4p<8!i=RGK9xMr4lNn?fw99ku`h+;m$JRy6e0M!aqI5rFej{9;|VbR_7bapfYMVn5^=eHT)2S=gVrA^{'
    b'*j36DmUn<$!l0SYG@M^B_DLDDMYOO34oS%Ugugk4lYv<z8@BNcufKa>p1IN_LmG+*dBjLb=^jo-VEm@wdgp3?2pXzCpfrJCh'
    b'?SI(3(#X3!JFhX#cb_^>Fb6BgGxD(g>$llkeo9n8w+@LYJ4j<JPsNiv7Kq{2rr>Xin&s&K3M^qBZ8jCK~_HZa?tsOf$T1lVu'
    b'^eLxyS+F%V429xlYO5R2M1rb*6tByW~{fZ1LxlRM*4HEn;yx}w-b3Y|mDRG}v#PyS5rGB?ytg{`A`~rUp>|oS(wd`RYiVrq}'
    b'Ug~bnzC3_9V$)fNrUckyOkg5l7hq<X7JD|A8V(3pt8ZaWq!tU$B5E8Wrkqx>tY5-{)9?_GFz`OKHPB+diO7$KjG<#=D=p?33'
    b'wLNSWJ&Re7IVD<4`?x@hA>!*IiG>&wHPt)(_qMQQ;UHf1T%x)0!1A8&aRl8_+v9g!<&z?xf?mQvbz1QEWIz3cMExRgVG_91e'
    b'^uouWnpke!!KIiU;`OK9dS%e-jORypv$8D<(fr3PWZ#-tpRUdk`jMpJYc7*Tx!o8j3g^`^$J!4}4zl@pgJI(k&9Ah*g1#S0X'
    b'Mv(%sv~DdNwW>{;0lf2Q33*I0u9_l*#qey*HrP>=O$(*fhBIh-98qQ0}jyMN!bBp&~&1v|a;kxqfO)KlL#)vl(W2?zP$XKoU'
    b'vCSQDO=3pNy>SDYM^UT%wJ6M@UjZf0VHTPG~f$>KEzM!XK$S0|U^2`*<mv(wy^9SM-*jE|zp_(z@TzAZ`4AL9(=OXmR{68*w'
    b'V}6X@n2**S^X>G;{5yJMenFwf{O@{W{wKXLKUuFxkC4JkV?G`Y<rbPTKan+vFy_f;!*J8_F@LQB8}lFYF~3$A^O4G!&*ch05'
    b'<_yco-V)VUs{b4e6-&~B)4YJPiCa2Us%#xhX&c`DUpZa{ZAA3B;wc!jfZ)Dn&C8$@%*J3Ge85)XT8s%utb>PCGy<D2b|?XP_'
    b'<mQhT9c&hEW>R9(CuD&#g+?f5rvH9CE)3ue)i=^|C!D)cqE`Y}8Ddcj$M&1SlY#Fo(s7HIr!5iBS1mxLxUk{#;~ep1dpGl5p'
    b'zJcUzND@=Q9f7#25nx4~O))hgrDVB&QG9EXXNL0}w-xW;BJqq>3MewE0I?Z(bkrDdgWpCAWvHy6FqOg)J_OAM{DH$A~L5X!u'
    b'?mSDSuGe-Hx7Ah;lJ|{^)9z*==N&NNCB%qGq#*gWFOjAnwGjqRzK3v-osfJtEKVRM3C4A6fBKof^kj3lp*{bSu-|e}SW=S|O'
    b'yA4^&9)s}#LH<EnCEQu|h^n753uskX97y31GZ;Y0*d-7e1+|M2R9*33i~UFqjs(RSWY^1eMV=%IIA{mzAn2<!r7|KeyFCiih'
    b'|Km7%&5Wn8<Zj0%mNceS90@eFw+XJvNL;EZUlLv3hxu&H~x&x$-KJaDI@Kd$1$s8uB>XZ4qAd`iEBtM5(b~)=RttIeD=oD5>'
    b'?Oe2$tTOt*X{ZU0Q`r>IaQJr|%jB;V`;H-K3{g_ayi?fga@oZ>4BeC<$c=<`QbG#qXc33eV5LD+aPO_Z9>>?Xg~vD(zN^wh-'
    b'I*e<4cF)4afkQUfSOd)n!`#B5fIwz-o=HES-kZsmpIMS~iNzK+}<opgAi%-{(SZw@lMW|Gg1kinDc%z54`k!OJv8b_YN8gqr'
    b'AQFz~M$h3d5={F_Nk-t7BiildTTQ;1{xX9aJvJ*zgYTpLN)usB~N&(iAd=d;~|N6}-iLmHfQDR{V@o@<@D{o#$8sjah$<~1k'
    b'c$W;=0F1*Q^HW-u)IzDlQrtF5C0bwxoH32nbr*IwIvzz`v(TZs30GPF06Sw{kB<f05wGA)Ixnzh*-OAV1(OHwqjU0Fm`+Egm'
    b'qppv8^KIhykEour$klJZx6h#(0|xzuy-D;S`UBdg@lhFtgxEWNeAH2k=XK|YNkN=Tq2#FU%(%hle`JNlm`z$3n7B~!E3ig#W'
    b'UpJl8)wJ$=f-xeELWj9c|Pk^a)Ppf#Ev{v)t$y8A#|c|5$jAttbA`@SG>n!1#oVL#>2j`W5Cirln%cfRH$N92Gp|Hay{`?&w'
    b'o6rD|y)DpJ%z9;pPy>axjjfB7VVJ|`M*w_vuchxsQ|)r@Fp17U(hL?E46%{)SffH;_5Q9!C@!fn;F;1=O<u?MC_DkF<}(xMY'
    b'wi8$|PpYBm;^c-SFQ`^F{?_3VSBr}^6PqQgRJq5TNg9(UCX_%|hJ`MAbL5tf-;+2LE4kSz*glPt4MCQ~I1kl#zAUqlV!-)Ex'
    b'glF&qSEcrghG#HAzY%7Wm3skt28D7dL<yiP{|++J?i{O7QP<#EzHR&gv#Nn_S<hni$yE4v7nxcbhFn+ip#jJwr5as4)YN{c?'
    b'!l%R29q&AQ6|Xp0MLVkfV?FBDnrUza?)EudfH%WH3_MltnvB{JddgKlm=x#-{LGG%2IJn+5<of3w7_tLuj-(Zt<SCLrdJEjq'
    b'#vt7x1_;c_QT=OoP@(<RjY|=>u9+-DIt-5j+OM3x4uVdo^@!S3SrKo&zcVzR0|x<p(=2XQv#UUQSr32zP=iH+0?lYQwVbm0y'
    b'g8$>DP4Z)y~{l^J+k1_r@AayalBvEds16dEpX)OA?{!s!f5nb0`M6`#CK<UHM*(<3Ibchlb3N&sc~Cfw?$X&&B5@YYiyuC+e'
    b'5{!9QcklLC~d5i*}>GE5am^GaN0nFfe5a%E4kHk0fCnHM^2>t9r*3G4jI8ce$f?9`DAZGW4K4pA*o`bdyRAnj_7d<4J@FJ#j'
    b'M?b>}A7VQ88cesNu^32I1<$iF5X*oo*f>t-4!b<qTVCRCiNS1%;2W$QF@K-y<>TGs477Emb*X$!uFDNznsG7v=CVd)-oF4+e'
    b'0{M<$?5Us*Rm3ieA^li=kR|-PXhiIpmla5FW)*t|3WH2bLeTCF1k6?K9Pi8TqwwfN;x6=E*)(8sgKIf`ew^I)n8Kro+Y1y)>'
    b'#cb%hVpa9e*FsykGWy;52wmOiuifIZBPpU??3`;+m~FgcmDNdH(h6tKV1VKu=;%oYaB>HL_vsQvsgs_g~#dfORk(uaRCy33n'
    b'jO%GSfK1nAF6GN)7wC^Q-qW*)$RvhA|<a=ZQ=c6q38=>l0f((oa`^DyKkjT!9k(Qe;0T2j!9)FrtkuWgn2*K@8ds7h*U1~1Z'
    b';OnJ?q)zLXg`^K{`XofLInOCFOlA8QxC6~Y_qv5pxLiMH8BwV&6Y-r-0!I#_*;bnmJt?Q`6MS13RWmC$_vs!J~>ai;QZY&hW'
    b'!f5u<R~CBn?}e%(?H9Qtzk;^G^5TC2+UB<^;~L&@=x?7BDo_1x=J)ibM}D}Fo^^HKH@$sOGrR=iyn->sTKkviTykQqN0wY8X'
    b'4FTwq?=F*Gp$9|AWWUykLmdjQH_L#i1tE$>PL?5|4%a*rt~_QV$~KXgMVHXKKT1)%L67V2i_Ru@7d;WHl#Md)JpjHa*zzVvN'
    b'mRv*NFg+aSc?bl)D}LY959Z_Livx=t#%<Mwo(`zi#^}pisBhpYZc&y^9b20fZ-<+-eII!Gao#qI0gzuLAb*VL(HohVR#ke~f'
    b'`1IRAmS$kBBE<d)$sA&(v9q|0X3&ulv{H*wpg%!~^Qn$X4`Uh2D~&%39y;@7t1faw_7S)O3K<d)NYd_5jjXp%s>DPF{bp(XZ'
    b'%D_UNjCC(<NLn~btmczdY5C<63`jA|X?};PB`vRE3%OK7@*c}ZitifpaH@}eI{U!U?3|@h89%gs3fc8HMQSAHvBa_K1=(t!+'
    b'EDODRr{P@-9ZhZ{N^GL_=1-N#ym%GF`33vg58)Dvzh=eqBpNq-teh1MJl*97XdA8G@AC)D8K^#QIs{WXsQFdB3}fo5`KQOj)'
    b'8&QtW#_;{f#UmnWW!^@VtKk`!jmSkd>u02S+iK)HfiuegjoI-De!WnSf3_I@LDCYehm^}bTu;=afd1JVEr|N*FZ{H-?F40fg'
    b'hdAyfhQFUB~q|GY=0luofs!yy=|uXJ3h$$=0&Jj&$+ze=Qfz>Sdc=*|p|Y>Jmv=!_MGM<rA230~^x$CJ`yzbS6`)ubfexDZh'
    b'eJ<yLYW_TZ+E@4z&9y|WT;r-&f7$)hcg@fk-EM=%d#iW!Wg1mS;tA9<bA#r~7_C*|B&%J~Z|*ay0QBn;1rsW9o~Q1`~`sE=~'
    b'666WHq-)S{rN}H@~FhyAL2<)%Yw7aoE;2X#-596Na5DLkcuMWr)o828k9=mWJq5Li3d1Rcggci*0H2g-H(Mm}ZhX=bgT*FFg'
    b'R~KB{<eVGJ9-*|$C`u^)r_bJ{L%Ny4|2S3tA3l<n&bi+VMuQY@UoX-N0aH$<BaW8xyTS#^R8vODuCsmp*c`kbq|V1-Y7eR+O'
    b'JQUxzoT_~xp;n?!5bh2JKO_NbI)XCUEcLB?)xWmnbjd0>>2RTqoJ<h%_i+9>_0)_c_=aZqCr`#=Lbo0h}<1hAEDM4{tGPF)8'
    b'9N=&%h_XKB64nqgAW^u&-qAGG|4XUCz<yu>Q`vSDTb`^>6(<=1OwMmo{{6^z1fc?{!Q1>F*ljn!O1UyaK(@U`%Ft+~H?emR+'
    b'*=vnV+f?dRKsAfVC(HbELHv}CY>%^p?;;63$dx=s0M24m=cvW_>;E~4OipMW)7{&#=?zrZ~dh$Fzq>`Q*lsYY~f>W0;A4+UJ'
    b'W!^DB!UY+)yJV-sVbR={8TJ>GbMN6Hfw{kAc2qmvIgRvmR&)2U^Cb7aLN?xg+;AeP~u01YsNC424i~IUuBYQHAi0&JfXnz7T'
    b'anlFn!1vJKTEvODa-5<z4F`$0g1t=GI1<{*V@F?f@&;KDvudg;fL{&I0>fpMi`h?E?AkFVIjU>|{CYmTWfWMP2`Qq)9DjCMw'
    b'7ovfUDlhyIFJ(J8^RZ(57-Vo4>|063nn`gK`j2F1Ns`^Ol$y#=7di!v|!F_B%VFaDOeEP1D@KBzDEOIfL1@;zkgs&tyz=cVo'
    b'cAXSr10T3|I6qn|`hE;t@kw6!nm3HNa*Ka7l+%k+Vg-*&E{F6lH}!h&U@RgIA%&i%Ly)DmDESnQ<&rBGmIUN<NJ^B#mI4b3E'
    b'w+?6>hb{G3yg@&kXE7U0)jCeN)>eq_3F5h4BV=Sa~r$qUS}CGx+(#n2TXlP=$+)V&#u$0G^3!KR#>SBPAHG0ekS$+ffKdNfk'
    b'J&tZ0@=SdhtPGAjkP$zsxyqcr%I)tx1F8az@1G7`$9<`?fZz$6_QkK=Ok@XftP06OYaLG=}B}2!KOYmZuh(xN;iS%JCP4Mvg'
    b'l<BMB)5$l)uX~LQ_y=A`+>gVXp}_qpyhSChwKCyGgBeUv>K*LolSU6f_{n4sg(^&>3`);rL>M*TB^p9hA@;*<jO08_-&>hVK'
    b'QX=Jl|uINFJP8G9p6Z;#Vwvt?pW`vFLkoO^aj==aneNt*Hp8Xt88P(Bjpg41mFD#=BeL5p9!zVivC|}qIT;mG~`amxNIamBX'
    b'2E8v@HoI&r-(&jHN3HJDeMzhZodNMEklZB)kAqc6JtsueZpaDt-{tsEM&qFCFgYlEkvt;U#{w_dEcTYw}_88_ZRC*Pl=|CpO'
    b'Ia0th--;99N(SS=AA;Ud|<^Du@>4PAG@j7I#S@1U)ptW2YpQ;M0v29V+5Rgjy?;tFP?0mS-;`O~at0g$fF>^lQ@3Jy!~Vz&f'
    b'0`Z>I_+;8tJMt@nUoP<{P9oS00lS>04Dh=m;>ZUWW){Cm=z!1=F4_j4a_bGKW*$<;y+OjK_nRkYU(H-+n-dWb!6?KQ71Z7-W'
    b'+RuqBTmcRbIjZFA{&>hS2HJb2z+|gV`~mg~ao_Ecj6oni*hEN@dP37p<>X5~AkoaLd?&CGQ$-cQ7R+u&1luuIoCtPh{@X<GN'
    b'#-z41Yc*QrU*_Yu5D!SS9TB=!9(ym(1I?R>>MnB&ABCz0KUVG8&xnM1}3;@!0LxpMKcC2xAS7YD_>C7^qY9^pxGGg@SIa(^i'
    b'l|jFBen}`K0>QiStjcu;-QSeX#);ep1yn)x;?f{*I0iE*trYl_$Oo;ooFg^xDVt3RvP}R(O&TXo06;USA=xeKx$NY86IYhgo'
    b'fSV*L~tFS-(}nE;dP(8NkNVR}=Us>_BkkvK8*0<?CO34mr+2+sv8iDeE6df0SE9fwH}?mrEqw?dc*uXu@xZz*KZIA%)P+$Nl'
    b'P@P`>zVC_zb8*MhsYbf$)Q_3n^2>Q;zdZp3IM8iYQ!l4igms~EuINWIcRhzw_IQX}d+_tM>Iz75Cf|e*v!-uC*jr)$OYiYI1'
    b'Mv_&@{X9JHZkOn^58m=enoiUSraThr=E8X($|8J(P)GzHLt9(3F_amyx%B_(Qg-^q70*!KNS~|Rg)8Qv7$LmW-Pg&Z@{3oXr'
    b'3D5yQT@2EB+OcI{*pJ(&oEEcEMEk(B@;9MTjHtNCH#q#(8BDvk5Jd#T=kv+(JzYK>QVKT>+obH=_NrI;VJpGLj>L#;||Fhxw'
    b'SEer@nfO9gZhmvpjZeh`0gcJuxF}V{enutM1zgFc%rexlBoA4Rn?=nS7pIb~!u!>`(oSWDhi{{sA;L>UXkb*RgrmvyIoWp+~'
    b'm%9(T6M_l$*q6~e~fH^JT)fR4`qJ>LRfz`PpZ&b|u1g_cMSrsw-W&qsouF9ltn3$kwpvoQ?B28EI1m`C=W`flz`4yTGo&TmM'
    b'!N?ae8F-KEV4v%muDm%i__YYRzmsQVLY}-X{ayGk*kl}j>cgoIhzJhRH8EL=%7{Vj|(iX1luBU>fU41Ns=fk9pUg?i35z^j2'
    b')COZKN#p?f3RPm52rbHkNjA7zrV)}G&J=i!2uf=XJTJibP!-BVOH*4LG5R9VFe>pNA88UQ<aG(&4%W~l?QPUtLujvWs4a#7d'
    b'0&Ay12x1<NAitmiN2Yu?8RoInXZdO9h8S3RTWV^j8HSig0VnmOf6s`%zL+hMKH4-0jtKoKqO#|m@{z!>%tBX0`?@cm=>@JjL'
    b'#xq^P$a0i|xl>H<K_Q3*+{v*l_NpoMW}(;c;gPi=31WQ<-Z6irr9#CFj{vZ2yuc)TNAIW@EU+N728{N0G6d!{gwC=yA{(;qX'
    b'!Pu=pr4mKXed{ddObgFlBN9loQAg;!g_;T2vJO5H2Gv7*E2O(`N~V<o(HJSKd=%A5=THpajNW~l!@8c^@CkL>~1Tkw`EQfsD'
    b'^@zaD^w~BeA_y^`i5cQ8Gbhuz4utKI<&{6IO2#KoC7|iGo$$@8x_C{bfjCDZ^%}DxQ<<3FI8!+8hm1_L`I9HYi$lnaStP<k*'
    b'U;v3CJKfw7W9kWc6O9%58;?P5K1kKsa#j5pr{G~W!MJe*{-lqpcQnG5e&*Y%>e^A6o*7tJr*AK$12>qm{e}&~gnz#3t{z2dY'
    b'!!z3IcD73Jp;n6&s6*!W`}lPkjo?`)ze|tK%RHhMY;eegwAuqE30S28w!C`CKsMFh$Z<B>#lcZ>j8sF+dR#<xeRWEJK!1COA'
    b'M~79CC1<PnBThg!rCvKFy;aD`N0_#GY?8wAB+}?-&@3D7c!L#6>ZIJytV^XFW4v+~^PtdksFVI*g0j0ipGL0<<1gsF?GDzpj'
    b'Sw?}%0!HgW&gJ)G{`4R)~ESjFMc<bFFeF;=DWQ$1S90hSUdha35Ub}Zj}2F=E5lqOrHekAJ%|14$kLBGKaEwmWgoHfw<)VGu'
    b'XbyoF?802&cS|<cc5U3lcHWmBaW%$=uay1ap7UBVb%*N_O&MFR%8%+5ats~7eW5<#BA4t><cS<xHYk>F&Q^XyzcclK;Q}YSq'
    b'@0glj*ju8hW@Akd9}*POh!v%ic!xep!q5i;#Ub^~;!gG`3M<?-IT!+a9)zkwg_^I|IcTeF|F%)8!o7fYRuw(&i0bCxZT~hyV'
    b'DBSx$$0q9U5lolTilt@`n5p3Dad5cBbrFPB0WU7q#vxsnUb(3A45R*y;xJ&K7aQU=#Z`R-r-1RSO>>i!bQOI$;aa)()iYv)4'
    b'#`lZ8`I+7f~y|@N;*y9n8ikd%1VM8fXuJemCtkoetA!V{jMx-S!WXe$nZYe2Xe|gwhAK8K1Sn<ZZDz$>)E4o*l147O_u{!|1'
    b'{M9Ju+(3U2=O$40Yt;iFs3)WG`>YHIjWW!{25S72tSJqL7}269cO_I*NFFPIS1FrA5u^2D8{mp#-ozXzr4%W4XdW><)3h(AZ'
    b'6Lf)5PmPx9%=LUKtR~qNf!I7@Mb>F<f7!n~1c@xGy&9aD`wC$!P_2RM@JQ#1I4yEavVGq3|RR7?gTbA1gKdHxc4SAyLELK_D'
    b'4?dbik1Y@$c+%`@8n6q(!@+Xm_YhKbIKzh!ZZwFA?Zpp}|4JQVvBd4rT7f5qS%@@@CWhHmhq;8)RYOf2NVVZ<c%3vAO?+Fnp'
    b'y^B+yBY7rw(_?9Z6Ojzk<~>%+dCGhz^WA32n9DEYWSH>yx}()?7D3Kpt7!^{dKwwxX$LC{iC+C(J+~||F$Lm@br3YEY(%zCf'
    b'$EJ$G$R7_(L9Rg*g&Vbs*vKK4#+Vhd>o=L~TZZhN?_z2EC(x(4IkKRM9DedO)VV!y)&p5T5KSy%99NX;&`b`&pV6QcmgFh_$'
    b'Ich_!c;gJr0xjkvK^A?L&JtcwhdVt&XuWKLxo@ElqOb8E;@SIDhPDdc_u#`{Z<*;vov1Qj(yeQ?`9M08i_62c|gPCaJty_K!'
    b'%8?|7jnWu;ZqI)*9Z5-aNRu~nVM<l~r61BV-Ce{?=K3N*MT5kx;y|yFKa&sO1*u+SfeUiT9&oWds4raeq&aKuw2saqWpr%&0'
    b'Gl(Z7Wk~-)H`)aFC(eVjUl+j)Bi@pkhRYbdqYP24_J(7l++Nx{>Zo}v#CbR+^0&m}w;&l_A2y<}XMx}tm^C5XwdQxUqyW^tF'
    b'4YCKz_>k0ytZaz17Ze_vQR?q?X54luq<iVPUplGG=`e2qs5v|)v=uu;5TC2HJMnm)BBrkgqCVzetEw)lk-3KGEnb#tvE4{2q'
    b'aj3U>fm-&*OcGT7{5~rC7rAF)mX1)7q==v!xvRI2_lzA$0+w-ggDq$8Jc}!NU+U8ykU?z(BGzFX7eUG^;MO7ZV%;^c!(zAwu'
    b'in4lT3|ZqPz!hyw@_N+Wt?0#pHF{WlSMf+`#e(62DwNroz9Qk#DcRXYML<t1p2hQZJ-A84S^eyi>UG8-E^T)?7n*94@Pd`-a'
    b'TAiRVra&JoB7=C~mXwC<pg~$8^{Bvj_+gte?@GlRJPk^>TH2+$OaE&v?U*I2PLRw-OZ~?)4=SlM5o(f5g@HSbh$uSjbLFL~U'
    b'$q*hA#B8-Kka{28ou&F+K%%nUPSX&)-+LU)<{QX(<T4*gU(W^u=YQZ{Dx$2Gg$??Ai10Qlhss}_cEkP7LVYK}%*uqOu+$dY$'
    b'K?pzp)AG~GpHz$;h=u5vR4_l!ecHn4yMAiNVBmiUBN<LSamit^V~cln%vH8TCt7KPt&_pa5D|QB1*}TuNT2-M0NGhV+ihh7H'
    b'%UO$5Yr3&3lynf@7J>IbrK$>a`yx3I43TuS?1)%h*<h1+X!Qx6^9VQ&IjN6^EV2R*CJnlYMklb!z+7!MNO{1D{pLD_Ap-65t'
    b'zv*0l><>Q9IVhIm}nBJV>DQZWlImytDaS04%K2Cela#Puwk4J2edj1Q0yb2`#O7m;7!AtwoG3vH-HRpjz9G8$C`!W5GhA<i='
    b'e<dlnmn2pUrTtILD(FDTU0*4N&&2PEh!87z@?9oja@(`v9edILka9Z@r>Yxb0(F0-+wBWQ7ZG){aqqSN)w@omsgIYJ2wJ^J@'
    b'+KR>%(9%<FRp(z|Zhy6v(KnEvQCt1uw@_ezV5($``q>Q>f8BX6yy(s2$}Fmy!5kP)CtCThs)rX`KEoz>Gf3<)b0RUW;JrME6'
    b'oSVU(jYm)Y;4IlIFPM%=b{6Qr&KKktmFvD0cUzH<$xC@2RKlU>W^@s9_1c$pg)AwC14`Vbe4c^gk0f3I~%p7CP4Y|8StFD04'
    b'NnWT@?tx&5h5y0|77_TY;1y-yqWbOvUaXgz>CP7VvX7!&0&{1E^xuEr#7#NcM-|?9`bYYY5L9@ZL9TD#yScq;lhY6;>Cp!AK'
    b'>!w?h64m`kj+JorO7s|lELYWc9L?Xr`Eg;{QWgE~XRl*t3L0yS6*;(|fK0NZ<tfSHZ0`BKi(T2W`3C5Z?jU!*k4BO_*G8;5g'
    b'L)C_I;;CQe*taJxQJBQ0y`y+120A^$R|HwySj2$rT(nvZiCIfAp6MNEUogUt}+1SzH?vICJboXcM1mZ%?g3N9?*9nnAslxsC'
    b'X2#6$RA846u4Ns1mZFmg7jq@tMO?^y$>cp7YJ2ocv_MPd5YK8$r~{pU;9=CFjkBN??SO_q;Uxq9iZMBQuYkMp-)>m%Wguq22'
    b'qp2u8oOg4^pp#TSzyYx>m<W*h;=$n=kCuiM_ta_7wdIb*C`2-aUF*TQQtMnf_YsCsUPi3n5Dl*DYeXjIT_D-R{5Ek|9*m7Vy'
    b'n_7OYyJybWjf5pBc+qF#G6>_pvW^V6(CFf755Fv5P_|1qS?gh#(CCh?ib_L<$G)7BL$iA*0I3wUy$rp+X_zFN<-I%WMH?{5-'
    b'R4q4Cd@<vCo42b|@#nM}yz&#vT&ah2>Ufw<Y&6{Ljuh6$~Ig*qFkM|}@F5{i;w9|}q^8@nmZALwZQl52j5zA~L}f?n8OtO;g'
    b'gcaRe38_4_x3SWxVf!M}SoDh<Drk$8w(_XVO_i5=tXY;Tmm}%1FrO+VHYM>fip(EeBoXsyud9gP>BNrm$)a+V#Q||#%f_;Ov'
    b'XS2yVJf)HaiQm!#ABJf`Y)05p^Ej3?Uv{#~a~e86Xu-b7>)W00bU}GuangBvD@~DXDF>&OW#u#*ALWeclKv8y*ht#;(Kd~?u'
    b'G$94FP$}mwgt46HyeAB)4TUmYtCgRAOET*V?9z4*fdOUkNcr#WjDWetDxjQ52-YXpRo=|<c@}Dax#AUhNL4SM61b~ye1*K0)'
    b'3KRr6kkEFQ_;#B`emrMLjCI1@_$siTVV0l>Rj)LA{?@cQ!ra{Jh4L@a+XsLVZKkPk(ug`YYaYYts<=8VXln+A({B1=!;x%=@'
    b'6CYt<Q$(zgVDi<x*&q;w314c8!*Dj6@6gD-|Fs2>yf4BGrKENc-wM+DUj?x-HcTe3`A>fEisW!1c=v%ItMX_c15`I1l)^oF5'
    b'~0v|5a@;J<$8tGd3a~s?%)DlFT)N2#vpgv-Ig5~xf&pDF@?oDS90G)oll*zvWL#0}3yrvCadps1kS~@*Pw5F|?P7j;zV*EMu'
    b'tq39RAE!JYqQ*hgVJUy52L{M-unuO{QtwC0=WyZq$W-{7kiTI&yyh>&{|EEL^3}*<q#%x)jeVI9MYJVNMy|$|2z%5WfIEl(v'
    b'O+{;5Xd&Wn~|BlZde5hN_yZ!6i`mbzQ8vM)B~5xS5QCS2%3Jd^?GJr%IW1JO!kj;J*-wUZ=qREbeSu+LsBm>)%d%%o$^Gt8D'
    b'HABqeXSn+T5zs&d1n!-|09-ZVwIfi29nPGb8OTOqC3On+q_Ptk<1nohr)8b7JQ@!anoN*663cL*t8atR;<IWF>9S6ytF0HD='
    b'DkwJDgMFP>BLMdvIyWKaZ8`;9cBDl=cC2xcVzO(P?C@==Ol*3U^X0tkDIgf|HdPQr6MdAE3+Jw+og38!tLS@+P0s?~E`d|;#'
    b'8ro!uR$rsRws&tY?kv2q$Q!|m6FA`fB%4Oh6evBK41JUgFVm-zNHQNM!;ELNgP$ra-wJFoqWuv94z<-4B2HmWkPV%v4a*vv8'
    b'X9?HJrZZBHyNFT%ZOCmV%%P3iRO_?iEOPx`PEGEsnW5c}2or2^xcwAvK5hGrENj}?-$sUs%Rzl`rF<k`2ArF`y*)>67al4PU'
    b'y&q~K$GmQDSl}uTlY`v_=SG5+l4ugq0RE6d@4qRBiWH$h~zW6d;gpVJ2?t85V!lt!Jn=?9-E$*bb05Dfu8bY=|1;{^mxjwKp'
    b'}aQeg3x}Eif78_A4+MW=0m6tcq!I@}4Q}BHYR}|I)&#1wWpg{3$=)HRTSl22kXM4@7H)r&#h>-OhJTq{-9u2M61NKh#e?Vz-'
    b'Hk!HaG7HFcAR)6_${so{xQMQ}0rAEc?v^iqS^R(_(4PHH40fUcF-Nv#{hHpEIgsqL7{wu^eHkFlNkSeQ=g2u9;=_ti<|N9?6'
    b';_KC)MEcHtrKiQtlBFd&`RUW|l(DJlSYQ$+q4m<)1DwP}#JmASuprN=71oof)`?+{acEYvY^G8*aYZyFYk4({=7$i2a&KYQn'
    b'e}T#HkZXa-f=0M*a*UIjY}+@vXGLG<GId6tmA+Yp!|X}wD05rMl6&aRCX-G0?1fHX1W!xd)G+#VriWgt>k94qtWtY{jYhMQU'
    b'kQ+sX2`WZ90~GIKJt?0yJb>x+;lsoVL5Z__dW$BE7LWwz+__1BvWD`O<w<-r}x%vwZY66&szO9pT>@n`pMi%)JHeDDN7F0P5'
    b'yvQdLlaa{pS_2j!#&mQykI^u<rZdiP|A<M!$N)ckqgR%#-y3vn$LenK_8pPhMawAUW+#wXBV1M9YcM(?jIC)_D2b?N^g>v*W'
    b'MqT`;DpL8ST{NmM`3@XU-l4c92Qpk%j`u%P5mVL{0)tOX@|o`VG?e?`1p=9AnW&(IYI^pkz?;q+E;KFQzFeO5o2oEH}Y{bWB'
    b'(L|ymIC;11wEp-O^$$eD6n>xusxA2+QGoR#T_ypJ-=qD2=0n>nfvMC-<d)IuD*Wj5`7w9J&<&(dDa=sMm1DtH9eUSewd9aeB'
    b'Kx0172j=TV3OpRio$}#mmPYd8HJ4IzZk}E_wxMpa8us-qFd4!h%M_RlcY74vEK3SbRy`*u$q7FXYZB_>Rpn{b#pzbAbhrEwR'
    b'oL|u+xBvObz5Oney%s@;?KTI^s0U%?t^;jF@;QaXPHy2o%dgp&H<xY(WnoX@8R|FVfGbc6dK~9<!&0+GThap(o?D=fSs1U*K'
    b'JcvwE~mh0R<(ipLEqpPJLO}F`oTBOJ<|bDyM1ZR$~|bbtN&!5_f*{M}0lS{k(~WnXiyZlQ*1C$xDyk_03>^yVLE9=S6a5O=p'
    b'9cTJxZ`n4<pGBdM@}<hI$cfaHK1u%KlAt-z}jTZg!msr>j?(L!<?c9{Erd)FOURk8H<CO3s7Bq1b_1W2Km&_P;2niMG_Doq3'
    b'xX(FPaD5By6^?@RG>C(H>l_ClvB1jcNFQEqlBqXG_^Ch`w&(79!?(_LQ#Jhjpd*-*NY?+;%nVp$rFh5&|%@v9D)=@?aM^S|C'
    b'q4l$P2oBdPcMy{oIjBi?x9)RKBxffap8gmVymdwL_BKTSa`8EXS^}#{sO{7W9F@DAc-`5g&(0Xhx}>k*EhXfv2+B%Pw2;;H_'
    b'HDk7ic(*c6@i|6%k;k|9F1lun{}t_DEtY<Bg)T+KZHLOkE$A!&0;oju5py+lsbMEORlL~d?hyzre1}8HSGEDgZRT{6I-IFSq'
    b'$#EPSmKztDthpJoOfw1{o|hliEQxxlB_}Gww(MAA=htPVnPKWZ<ABM+;~7#l4^QECJX+6MeZ4l!-ItRU4DPm>i-cZx+rx+cC'
    b'y7fi7K?sxo6l^%YX_DT)hXVG57WQ9^38&QOy4gk)^hd{0OXO4Da)sE|CKojCL=pvTiG5FZI1jFY&C+w%mKRhuo{b?R^8_WVU'
    b'B_f+n@&xljjVeURmNUfyr0TYF)6vKM<wvbv{SE#0!7Lwm)5*aW8Mxt&st0*K7#p*|~rv%pGG!~K{#hOiVd;Y4_O*PZ0$84Mp'
    b'zbUocdv*R`!>PoKyp*f^7msCi%B3dL3--~+;q97U=O*GhlJqhrLoiXd8TAhcCo<M~H&&}D$Knec+J<^p8h)A4>R?^dQpev4`'
    b'i#-4)AI`}XE)H~Q4D#bF6ro>R<(e-c|;nc&cdt3`nF}gD&kkmZ)r5?A;EV6&5ZxotS$J)6I7qn`W%W$$4Af>82`5}P+GblD5'
    b'<0a-(zcufY&omq<F<reI$;$wc^15kMaZ0()Mv(-(ln{4LDAnOLN!9(K&a9Sxly6iJ6Aph8p`F*v#A5<KdJ;s?^ET4XLRBD&i'
    b'Wjtfd>?E;;6Z0d0*Bz^ld*dWWGcZRKw-XM8sfls`&5Qd4!stmi2q+34{4Ng`h$vZ&NQ%~8LG;-lAiN*XBmxi!mV+Duq|A|XB'
    b'R&gFe`Ux);3pcyUo*LZ2o@f*1rmwtR#z>S)J4<{kB-*x*J<7e{)ToY}}Ri9@VN@4lXpw<)lMdTSTh~FyZrAUu5eXz)QSf`fJ'
    b'E9W{qf<mrBZxKiQvZAt#*{3eVK97#_ES`2aK&Bl^^#+p&q%8>>m_30(9z@k<Z?60Fd`R;zGR7P+(R$*orQ_Iau(2_6=*0c8J'
    b'~R2n3ijY$WVfatP5DA1MD2oVJig$QP_43sWFz)Y2de&6ZYLYL+!!u7U$mo|MRye$yZL--cEa|z$`^&R0DA(iY}dson~>UqeK'
    b'T5&!uu^lD>LaGq5`jZM5mI|lQRnU{x3Ey<Kb7a_X@1e&TRt7ip{-{{DZrSyczO!mYg%uoifc*Odw|o*Ic$H6V{$i%FRmLKku'
    b'2+v^4M#x)2dnyx~g|_G^C~d2dsN_UwC{N|nif59;5so&Rfnq{ZE{)ELykHIH5M*fo#;=F}L}8C?jB3KXGS|NlAvV^CLgp?p+'
    b'%v$5o&xoCfPnn>2US7<S)8@dn^6+>fwr5%A%csm5RUjvAJK~rMq!9CkaH8vCYsCCfPSeO}UgBkXsJF8chV~I9@nr4dCqbnib'
    b'WED0W>J4>&<}3;J!cORC6X)3O%dn0^mTARnt3&UQ-$aJBJ9H{96Nl0@p)#y)ayjdUP^6>5+RCvZSy*ZBh{tmb$+2jGPAG9(H'
    b'-0Fv4ue!dRmV~LJH9Hceh}+Z$H}j0NQv#|P%1cXUrCMiNFe=M6vaw~)uYuKS~Mj#%<$MhWi!K~r5Ia$&P<KPc9K+ob1e3dav'
    b'VT2!48CWHWRE@u@y-VpKOAq%0C7hgSw*&Ridg;Jmo`R($+8S;TTV5c?%$5EmeT>s#yS$!xJh{K_d$w!=|JJVe7UU^t%<1_Lv'
    b'fM)uCZO;jRK*coJxIr68N*kjo`+6$m{{ymI6q<X8i4`71%q9ls_jK@J~P?QR(*D8|9$KU0FxLdRkjr36Je7Q2N?kZ!Nck5z)'
    b'oILvc9m7wCpCZtF}C2v{)6~(bM2YFqz04j=@U=DIWW&vav&6Oau#|o&m6_9ag*#U|{J<x@ys3?AFrCmL`Y)oA<`S<tUX7cg+'
    b'5H(#pTuMzh!t~4N_~Zp8yZh9hVBmii%l0w&7*}qfSoR->Z_rjuucJ{eHyk|-)1Md9>zdRbuYSJr{Y%75FtSeVaIXD0yN|m4j'
    b'|M5}-<MJK|G|E;@sob-*os%{S=Ujy=zoSDgZgS0Dn><B!A>w2DOay(e2DW}AaO$e3?jDTtKAWD!-t~s!I}Solufug_Wq4CoC'
    b'89z9ahiTh9g)IH>hRICe9s)ddSudhz}bMr-t(hHvaA^wz>LU!fu8koCBI;mVS=^^&+os$G$(Q<w1~+)$sG{<``CIPt5mk)9E'
    b'6O?L%+l*OPQ7c;LtuH?tWVwow}7((@-doa;*FNaR4ivpwU)j-H@22Cg+J<%Pp(3PC(49&p|#Sr*O}qsOYs5JvdtKo{cPN5r6'
    b'KP(nmlv0X2y>40}v?mlxnJufTq+>g`x($1soN{}|Utb$r7FLzQ=we*H6supJ>)Z2@OwJh)NULvyd46LUy4zm3E2yj$ro=tn)'
    b'Fl80(gw2%q^;?4jul2_**>@#5M|2**{h9NEx7Hnp{C^Oxth!h07EM9zrKzYJF&BBWUP&8Z9S*84KV;R?-|=%u^<%lmUPujQ='
    b'6wt5xo$cWyX)}gs(6WhE9@wGrcXJ~N@J6lcOIeqB2PLhMACA)t*RtK;sft8{=pS?8pItH(Yu`YaJxAtQnIh?o7#kFs~Gewij'
    b'RselA^n+S>iv6-t3Em*RwAE^kP{dz51_)@8L){p5E>*=&HqTEPXcZtvi>cv*l3}`gL!X9{+T>XZX|c`0q0eT^D;x<JEpQLw|'
    b'r7`nf(7o#e&Bi}8aLodnC8rC)iPqLY(9Z%|h-eW*dleu5L6s!yIjQ}}%H{zrxHZ}^Be7k|HY#IfxwbyU)R+WCQD9$^E{$=ct'
    b'v|LD?F-T&P9`QSJtFLvj~XUR{D18k`;x{1brxtG?Ry_0=u`>3*HbsU5e!o!Hn=G*oCpH3#`q{gowR|U?Z@*hAq+uhxb)vG^y'
    b'AgwaPoH@$dnuPM8CZibIhRm5A%X$RV7_>gmK`}H8r;Otm5sNEA576XjmLVKwrFf&H%A6&=uwx)sr7RW(ko7vobNC}9hk3t8z'
    b'2NUj;-bSCZE(U6S<B3+NG*X{##axO@$j$GZ%LNkqHUyY&1kr&KAj<@pl9yNC@A8iJ5W9K2y`~}?LK+?>6^KC<2Q_}s*lL$@X'
    b'Ey%{Wkk$65#zvZ#ye4DgDf*K><Q~<sZqCC7_cqOhw-Kc9tHKLiN~uhHgJ7W=)trT2s>9jFoDB6JNgv$f*pSjt?E+gzF<2`ef'
    b'Sa+Hh9J^q<*1Yag19g*am<MbLD8z!nfznNQL6_s!(=6&CAr&#&Oz`%k8oWeEK!X+J#}<nyxjFPPid*SGPU0w?>=wEx-hvsgX'
    b';zVYD4Zx!Qge8%fG@%Wz|mz;6#hY=yn_>Vz@jeVWN+SPyN{tKzuR}atc&&8gpH6QG8(m$l=wpSPp#tm>*)QvxTkxgP1eI(lU'
    b';Xu2c@s*`5{k`i>*IWOT<M4y+04=o+r9_(ctlz!9-8w<}3E&46C0`-~P1o2Yl073lARyJaP6aC#U*?0AjxQUObvG-YyBP><a'
    b'bm8hhn36^7gDj~#^=;k-?5I>-KIB3!Apcz?Y%^N7SWKsej8N7&mL0a@u|fIYJ5`hQ{gLPs@n<`71>_SR!|FHV@5iyI9t(&3a'
    b'M1;@oBrx-p<Xqd3wuN!|S+Vd2J|4h^l0;lm}-VO-etzb!d>VZK92xc-pIi+0_7wbgQ`8S)D#uwTPj+?^Sb$ktVByaSUulb3e'
    b'c4%UC)NE{oH{yvfk9He;XOGPb=m9WNHovg%%)evuVZqJ^u2X2{t#=T?VQc6DIt<L4U;EQ)?UW{gJW^Z_*eJ;oMd+e6dwxgZ>'
    b'ecs$d7Hhik7U{)hv-)2j>{u^PkI+*pp+4y0`-%5`Z%FbS_hcR^cX|LFD`)#3Q-<d_L!`5M?3uRuY%~vRPCrjuHb-E-7MSXoX'
    b'XW;y{sPs==$<kl{B4>jLE?i1x4X6`r_l@ki1g|lvA&}0Me4ykP&<kLQ7oL8xEmF|Wyvl@~4Da;n!d-EfQ}R+S{jq#>GaIEf9'
    b'ggAyq62vS%75{%Q{}IF4cA}eZwwkybf&d}d0)B6j?x7$^7Gt9ZHuX&+61)?>O|4ayXn+|mqpL+u2b`#6}=j!0$CN1AJK*3^p'
    b'2tr>!DNcv=DvwTAi9$U)U^qxl|1)$fqNaiu^~AlB^vFRFbv5{zCF}ychY^PuQU?vHtdFA7OuY##@MO-ooMV1UAEN_7aYkL58'
    b'^OAskG`Zfvz(IMyZ_@{+r7D1OSQrWvwr9;Q3eR<Z-x9Y=7|X4+!V3x7TLcm2Khxc^9$P$#SoW1AoNT|#c^!O6NF)$P%h7qU~'
    b'&E`AJ%3w?~6)WZR8a*CDr^^L3u`zrD1?jQ_D;r6W?FrZwk%%W#fyQQAZsYqwP*cdcju3n=5_fVom+gloa<Y9lmUc?1IZ*pbN'
    b'YWPq<nj3>Y;zucG92*j^%e1Q5Ks#&}6^#!=z<*KG9-`4_^{JglX%CDD=8x0pul4V^q5qGj$ph)XIQfa*bXj@}_og4!hw>+LB'
    b'tR~*edvFm6r-P`(byTVzYFa`7jmH&Q9@)GYv!o=-rj53*Y`|}7A?M^tMP=%dYdOVz5!<QXPjI>8?d^m&2q<0thP;Aa_XzmUR'
    b'8|jGvgU@a_!>(nEow8)`K}!$C3?AzO4%qHeK2~Ns|qiGd*O{Wtwc5nBpm~5ll9Anx}<iLp(m|BLAi27&MC3b4NTo@6e^Rtb}'
    b'80$28<zpjN^FRKGs~xAg84*<@bpN#H6zOPHp`mtzg?v>2|7$vwpr!4a;;Eskix1H5a!i!Icd<tP=ozQt*Y7xm(}eK-c05j1x'
    b'a)G!^T7deE&b&XtpDWGpA@o2ERt1i)1XOPCh{!HzNp8F=Dt|caWZ)IKeb4}hEfA5dN?`7L6mTD`~&P!rTdexkSMX9WE=6ysQ'
    b'I)wd;?BA=#26CUoj;jsS2CmU6NZ<Da8)_(G(ELM})3dK1U-wEQpnrM^B}7$Zt-vn-9hd*kz3RU+CsRFso_px7+J6Vt*lXgyV'
    b'{7@<;Y7-R$K~IrrpKVsD4|SP8CIB_b}%LP>PV`#*Jlns^$EP{wFQh`<Ejx#99~^biJ1JTVXpr4SeR#I+o|tRSI3FeT8l+rTM'
    b'#9>`m3;IJ`r9WBfL7qLfhWAS7Xo^;0@>9?Xztcl5#R{oZ0`w+&7=7iPd(Vud(5$-*FI1{={{<PMN1kDAhF?<#orOgke=mxR<'
    b'Kj_4V)5FlD}j(#m*kkB*BS(J&o{FEv3V-6gvAwk$`%-d_2CET8mb1E~6JN}HYzf7-@ay0@|Kd={^Up?tJWydx|5Nt$H0gpmK'
    b'!OX8_Wl~e*XpZbrzx&S9YyUl%q9UG5*ITChrE3&#h@l98f0t=1N7ZEqd_A`C+_@1@OlyD1p;6q){dk}6+sWL`JIqD^$#6=(>'
    b'B?ZS8cZ+I2eA@aw$1Wx3X5Buwd0H25JR)B~7egXLpz|FSwfcW|@dZHxc>lj$yayY^xr<-2_Wz=SPcTt-Tzu?o-vd5UqlY63T'
    b'yU=7B3dK5SmmzZB5HO~a1nVvx#UDrF1{FpUPad<LnFbCMUOOM9Os_z_-m0|OHHn+Cf87ttEtJA)#Qq5a<rNp^<N>ER=;_)m|'
    b'R;YccRHtDAAgD70;(7cRjUrU?NR^7F+0w`JDY*jV9N_|93R=F4c99#*pnd<<4a?Z#qB@quoiSFl5vN4F3FA16eZaY~*V@(+='
    b'@u<THHZrHs_$OS^f{T@r)FqU#kxD^$|grzv1+o;DoUbl=P?L~h5CaYhmCC&{9qJI7}gZuz|QQ>I4bBD>z|OMtUqDvryKQ!cb'
    b'F7Gw24IKhIx4xVwW)B0}sJAL)lx3^;{pTXQR@L!HD9{AibUY#uVMjqI&baqs%z|i;hh9$W^aBbIfh+H6Ta)78T4s(v~y4m7_'
    b'4QE}+1IIl5)3DStg|^BR7d@f-Y@2Sa=uRmObXBW96|T|wCiKm+&iLM?#Rn=QZUJ+WAPAbExbvh-0r3f$SW;w2_hgAS5^wrLU'
    b'Xn8oA#2rmV%Z$lXS!(ojw>9$6)UvWNiPD^-W{VY^-c3pLhMfVx!60kxj|g4>&OaU-Y1C}zc^)7@rHk@?rMNz;N$2L#pmdw^J'
    b'!hP?reL=@lQ_zqX#4RNuyrB9i<d`LLa}_u~%22%qjk}iqfqc*@n`Jye)n8Sz+W*#*wv#5~D=|88Fj`s$vb-LlyO}X^2W@(ko'
    b'k0(d~mXun@Qx_M7hPnCh!b@WZKI)eruRaj5w-Y4-=+u&9qk=3uBFJb1x*w!ws=m)Wc#m4P_Ur%?gw;wl`mqsEvosnKnmha4o'
    b'>uVYy+U6frEhlvx1BiHphZA7$&x&lZT=6nss7-1>VKz9mEV_i~a@OwNV@uZKOm{bQziN|=FgP3vQ+rDhp*%*5;x=^i}!4F=S'
    b'Xsnn-JNFSx_bF{JfsL~U!_v?1Y8dvU-J^!RP3vT2uy<&VErU&>*BKdXGVQY<gMCDs2xTyw=U}!PHXEEFP{8yxLwiFFTSv188'
    b'4RDE>7s_k(Ypv4Oy?~5C6q9nWJNc$%3xSMxKIh}R>17Dgs^^Ct9-Yl6xQF=g=Ok}1rx_N*!a(b#n>xwG5ugHoi}Mt<pSN~AW'
    b'^x0K&}q{r-EYa5h%V&G__NR7&2$~<+S{)TSwN6Zy`)s=+^sJYCt7S4B;@1`6H?+FEdj9$Q;q|+~O~i!q{>MY_<kVhx!h~m|M'
    b'dz0v9ZQB*H7C@uchgKEVi{a}~STms(}`ujxt#oNiaUO@a})8=BlX)P5Npaw}3x;HYI8#qaKod*=kzEI7Zb<Mc7s4Pe;}s}u5'
    b'|n#|BVFxgUZ%(G)a6QkuYY7OjjkX_W(TWJ4Pqr9pCP5Eycu)~0Yl@Y}Ox(-S<nua`48{FxD>Q4Bm*%{S4;jhbPwqV$!A;%52'
    b'Q(YRg7rGF(6PbJqTO2Df7f^k7oa(#Lw1(a|hWa$Xl)}o^Oovy*gBWy+sEypeVVxBWyWW*%SUGKsv23giuW5|&{H5K?dzNnWu'
    b'LQwfc!+$q*m>)tYThCAVy+0YmC2Ug_%P24MsquUx4ye+H;;EighE!t(64{Hnx3DX6u0)RST}079nA%(ustw##s2H*c`28FpF'
    b'5J%%Z0ypje6v%x8VVFuXp)0pP9y~PgM1o=-b~kw9HAGie5`h#&katoGN$OQ&j^!!|Dv0f1A*WN`5P0-rfU`>hws1v(BNmHts'
    b'JxPgmdRE@beyS#qO<U0|dzT`u<gcoEaPis^V(7Kl$rqfHv+7|RtrQ2vn6@frSI5<2EPhb43z`1TSqdH+&kx{=gSoWK@6fa#K'
    b'Oac&9f_9qz$eirs0iZbTq917q*LO&1iF<EX&I2f<~NAUP6NxTJemp)k~z@u#Kr{^Ss@muGPa{MCHJXuXgHBPAM$a``oKmVwd'
    b')#WEAP}DOMSeD_|?Ddrg6EpMgUfn<c<yx3eR6`dkM^y%kEgT3qIrh8Ef_$%G{;+^KVF7bVff<8^9|guZj$TQQ>4!0|$T8R~r'
    b')4}})+WJtX2`cShJ|Q>1x&3hbBto81lFitx6LuA<ck|GXP98vvcrYBzcDfPdaeMd#l;l>Rr}`zK(*IL=OZgdiUptYP56tRRU'
    b'dk0{1>Z!KAxDz+Sa`XtvHh>a%pt9*d(wYejHE-2vWk=CQc%P7(v;?j8{4fybo?3+4A+o!5u0SNqekrjre!Zx@C9)&8Jv0%6M'
    b'9w+F1`L)7`D*<jwKPxp&U*`SkHX)_vi^aF`YO?zD2O;|pDqu>#0FM?4_L(hg5-DRB5ngvpk}v|@JTPcB>?7U3Dv1M463<1EH'
    b'PdD_9f?AV}`=>vsw!+$my#|0?nW>^gn$62>NDEfn)yuUKY1EIs}0*$pL<9+vbXc!_<TpB?o$24{Aaq4FeP``O3``x9f@5V>Y'
    b'j8<DqwHk@$bY*A-kKjj)HrIX2Jue7*EFHT%#tH=?lB%P(V22NNQ7taAJNw6}(H!^|oP=qgR^VoL=l8dtxs{s|zvuH_rNCak0'
    b'lHp3v^?WbnU!>Q>nB~kWzLqxZrO4gaS9P09ciwh%~a5s<19sP>pqS2E$R`ThEQL}pY=SgL_>WR43s|)YiW2|-dtbl_nm#pQ}'
    b'OM;msWh=VNW?tKb8Q$!5-2@-`Q;vd^=Xwp5<un!MNTz#q)kq(B78Q?u1Kencbz|{!1fKn`PZTvG&cnc$_vu*DFUDd+2SVhcj'
    b'VO?lsJI3z%Q@wkrNJUyRXN&m9#;_n1mhVRU!Ucoilas-VRf9CmEI0@IS>++xgV4f<S)G1%v!nH+;3mF+FXgvQfOB0R>u*Hy|'
    b'qAizvkTk8Y=)|f1Ty!6uF853h~><X4jIX=6BrIK>r21~U!#V1u5>7aHlz1gS9wq2Tv{EVg|mr7KUXJ{&N<9rp_ZJ(whKd-6C'
    b'Ws;R-TARs|V>K0d*b!X{6_fSLt3DBv_045@CHWPkBFEX4<W@*UUVv2O<T6U~2&5t(a8r@<A3!Sd45T984C2W#_GXmMV;ec-J'
    b'BOX~jtP6tahIwotjoEsAUf8koLAKFLSY~~jN>KCWcm=@%Cp$`&i918sKxAKsd;w}d|V6NGsVRvTwLNGz$Kca>k*+5{CKzFC4'
    b'5gQemuL)#kwdze!P0%)%`nfez<z$(0D67_<81slN!tu1jGo$7WmI?{2UEAr2qQ2U<OaXR^RcW`K`~Nf)|CeUoRt(in_+8qB3'
    b'4REH$s4imD}65K(XT)3yJ5J$dTYn)nQqHl3#q0jBr?LT+c*citIwg}g9K*RGul6mrT|I-}fR6Y^1P0)9(KMY<PKeg`47q^_8'
    b'}6)B>kTDq{j&nw0ri>_A=tqj|Y#KR!Rj#{&=-pugG*QA(l*)6yLlV6F}>54GgmyGA02$NnsYa{bi7>5VL$C?sz-3y_BR5hlk'
    b'DaUFinBz8&D+-JwzFwE7z#k6tPO*T$y?D}QP84HEV3k7Q{{;!Ain03TM#(T}CB`g5QVc$-S`Z`0U>~7%NP%f(j3YS)6-x^{k'
    b'P>5*dl?gBZz)+nkUnBJitqGKp)%!fL3Q<D;ka()3bg1bu0V^Rt?u(ci}u#8K#L6B6=;!GhPwhS$|WNg9rKYku0*m%aV3(K9P'
    b'au5OeAY>i>`-<hR4aQX+8e;6#VkRv^EbE7v=9piLpQA@G1L%HDfl@_Y7xBBD=2HEYM@}`01XWSw(4;B6SXV)v?ZE#j7JITMz'
    b'x;GWch;{sf#Sq%T6D`T@Xrtg`dct>{VRkS=HD5HHxuIw#qRclt0oY+qV!x{(qrXTt$~xir-{C5{4}XDrilHPeNjezfGH9pa7'
    b'#+kcbZ(%@}{<q~t~t1}EQx{e}+(}C$m!M&XBN}r}5G|dJ(L9E0Y9GznHt6tjbO|_P!K*1jCW%NUD2}OPti)o9}7U+@bue+aT'
    b')Pka(ZpCY^52d&gg<`6%eLaR_#7)40HVV@HxU-ETyYAR()i=i8QP<<(AhddBL>yE{56=46Q>Q4YA1kSIgw$#pbPZ&wI1ltK4'
    b'-wVyFJ4vMou{HJLQdWkx=l-|?UYpXjgsp7y^4y^;~Nrk<y25!zrU$5_D<+}-O#!Mi4}XXVV5Rdn%E%`a9wa0+y&?0Cgq<7kF'
    b'j?_*Q<wCSM89o1vJ)VC+)&Hg>%S9Hx4ZxR@NNn5E*BewS+5_o2yvEX$S4ra7CwGEa8?Y+r=K-N!MHMGiyKn48%G0{X)8*G_>'
    b'EA-fx9PTz_l0W1g09S8G}6kNidD%=$O;=HX={%JJhRCMp=E#010;sobO#=jFJcv95BjlvosnPzVZ%MfK3pnssW@)DjPWu=#9'
    b'J;)uAl<D1*$cd0ld1@`g9w*$mD?`hom&D%nyZ>8g+v9p?sd5h}Y5D&9GOh$TC;i_yzZlgmkx$lt=UOH;_c*QW!hZ=-X;CFxL'
    b'{W>LsTg(GS-hH59KLct8UB%lYi#J#m?j?y%yP&1ug|-{W!4!Yhi|1v57IZVY1_C<&n_PVj4-4W_p9x&XfO32%tN5ie2>Il5H'
    b'vn;YXTwGY2bFcD(n5(d95^`dFiRoOlLH`fKDn;z55VA{Lf(ADF)lEGDJ9Wc<oZ^6w_jKqK;#&5-4Qmp3_wyo%Oin{sbdfWB&'
    b'C@jPOhKfkd&<ec<G+yo*pB4`Z4Z{D8GeQfyvpSZvw5<5+WzCtpr=Xo8Y(!X!*V5$}<qTi0jRTj58Z9KXG>$N3P6+$cx;l1J;'
    b'P&0nnc)|FZP#>^|h<vq3`lhsX_#m~tST!@~qQjh}Hal*_k-ostlMBv`utUCx`1_#uFu2+eJ-=mW1;4sRYUa?=DHEam+=ex+M'
    b'11TF#lZT|^ZM0U%Z7FD<=1OCXyEU%j=SrPa(sj_gDS>q#EkV<^aog=?JM6w!Inn|sOmt?D9@nGpXb?f<*-0Y;|>)v96RmP(F'
    b'D6VD<wI)aPd~Xw2@`UlrY?XUY`GJk<BSglEzW*PEytMZ1u3;v~=4V&F-oasiFhPRiLb{MHqzmahGE2FCp6^0hMaH5Ag?rlCa'
    b'Q!UNYS<^6<1QuV-n|_6)6_oE;vTZa{%a?DYIyfEd=AJa)5JEr8*Eyp%JMh;*54{pI~Zscscmz!iqu}RjJ#cvM<&khQ?sN;nK'
    b'o1CaIiyI<hE``bg6)EA#yW~+(yOEvaJNjyEcG~@4+;&|1AI|&SDk6;JfX8fUKvSs?Y_gi4s`_AZsd-kpNjriEIgU#%h)VHlM'
    b'SUK=*Tk&4I8C6YqBfx*s6ywpRfIfVa|2B@pZj_Looq!$Dl;OW_J&txE)Wvxcg}fg9K@)!66@_(Nh{1@JZC9dfz4qG!GY<Kkq'
    b'5V#lx!0C$y^14F=uSzGC?7`s5nqJ5-L^ECzTEcqi9AKe2uVrTSF07rmbWTIk****ZTc)F4t=migt?+#Wxy0wX-da?^?85xTj'
    b'GTP$`-QS$E^+ZBSZeGUC(?2hK?IB-LA5<T)<`#F$oK1c0EU>)n`4@UwMQYkS535LRrOhgmKFzB{Ci_`MQfU{8kaxCB8qho<$'
    b'ipkR$%vm=o0(C{9iC8+dhu3JJ~^gj<5hv$=%#wL`3i^xYUDGlT2fk`Bgl<vBsj@5R=p&XFUkp10bvNh4<#5kzX}h&vJ<M41P'
    b't{}p@K@J{ShD&UJ!C#4!Pk;FYzmK$dpCREFy~>+M=u?wL4v{BDL&}R*_n=q>nsGRqFWqPAY}_QdMu({t+N^!<EtyP#xn#S+Z'
    b'3Z%%oN70Xl^sPpFXt!InXde2O5`)X4X(-qRb5dXfoc&$FDs<@PmbrA5Z&JS}O)!_*|Gwh4C9(*RlY+ME8}w_b$5yKi`_7q?K'
    b'6YtsX1q`Z8LEF!O#vWUzCLB^EGR4T=(0(pQIFQv$f!<oRk(a$XtD7lkYKH?$jy|Nu&oxb7lm88sqoV2TdeE<2dhVGnYw-Kj3'
    b'#=Jg56WRlKuJ@~E5jjS)h^(4n5lKH=g&d<<L{`nPh;-YnSwxP}EF$r<lkb`!jb}f7-2{oB{T(tv;%DC}XM!}I{R}ceV*i$+k'
    b'l;#WHT_K8o$@9~<JrZsj|%w;<%6w2QqNW)jc4nrLFLF-7`25IiJzTP!31eM+i--CA@Q@fAQPnV><AO2@$A9K1lfVM+A5H`OH'
    b'^uvRiwJOkd~36a@`X5b|HCWENWc1eq!yh%DavBU~(ayLiRW58W*xyD>r__@f$fQ7Y=Qn*f~gvq}(mmwX=vUEQjk`MQYh&-H_'
    b'FOU*KkWgnVEbsdcc7JnhaR)7HP)u}Y9Vuxg*V^nu_$6f%3+qhKpkiaL$B2_QfESExcJ%qgMlU}y@7RU+#E<RJB^0ls|`)W}`'
    b'3#^=hfmXYA;Zz+LwMVrN5ABXbDwE&4jXrQOHjA`XrWjiz%*$J|6Ds1iz)Fwf2OAGe2dI;yVZErtRGuR$brT5o##N-w%QdYi4'
    b'7Lh<iQzLVsCPjtJr1b3y<N?}j;n{PoIJrv7>zq0kl^(S0I*a@5SszJH*X%!O#r|`NnYp*m9sF)$w@_}U`hdXqxX6O>*vFer-'
    b'O9>IJpJR;esWEYTW?ySkiT<epx7*NO0cp2fY&<(ej{!%&R$>jlx7WCH9@n6EPGkAhQ#NG&5^HCy1P03YlL_NRp~zYHx5}I4E'
    b'CG}Ky6v+odg;QG{83)wpC)(NAPoqnLfLjk{f`xd_~P*ju17Ew-Oj3aTMmuvsR6_h{O@RSfsOge&zARoZF{%ecX-pHwW&j-=W'
    b'5<ft@SsD<(b$apj&dl?lX@GYKxA0e~Iwy}lLL0;{XpQyhUdHQ8DG=w{UvM8XGkFhizd{ajo6`mSE(JOi6dg=!k?0o#HCPSvm'
    b'01LmV6f|XL+ZM=RTa8*Cl6$+6gpMV=kIi!1oy8{MO0J?fMZwER9?7g7xULu!qRG0PS(owNi7^mWUoBv9Nxxc}CEJ&V?T{FB='
    b'&A!O6<}VYql8v+yNh8}4w7gBw@+3l(?YO!(UnQ>u^V;otBHSb3fe*n5xeMjtUsR)x5{4?K%7I5|3(F(<GGJ0w){G^ACO766q'
    b'q`#DiK+so6U}GA$@)MdSU$9gS_^M}q;Mq&8#w3Jt7-XJw~nlNtCc&mCO0v($0k~NkRarrhrDDN`I>TFsYVQ3cLSBk8A5xApa'
    b'hdik{hW+0`{^@3G@Q4=M9y}K?Jy63A7#Kn60FA2BvJA61h!mNLOyE61<ei1w5;j_#_d>ptK+*5*)1hObPTQzIA!gO5_W`gFy'
    b'*&J1f{x2@8ljxzq9%vAYu31UNdWJ94Gaqfk(y$n3kJ779P%*I{u9ApAKa*sAFIl@e$t!hL>aCGtsf%hl>uKR}Spl|UdF>{j1'
    b'$13~t*%Cye7S#{cY-YV0&<ztm;O|;6iGRs(XLYZZiX%$oxB4SZfeoq_o+_X){E+yq=-HiX^+e!UoPAQR7&M<37!S0s?{!>98'
    b'XNwk^gyC#o)Vn106Q-S0Y9z_mFUsM?<CtoxgY0a$a#73!5gh+eub(6t10}Y9|7bZ+pQ=M)Dq!Nx&>mdHDH*)L@Xj(?sxP_t0'
    b'~w4UHB^8=njJ=7ezO1xPW(M8T1j$kf-eHua<&M*2ptu?XGn&?bI(X-2EN_<d!a~R2TbI<9^oF|Rfe9D%&tmT<UO>G))Q4cAO'
    b'p_yWPN<b-V)&sbr#GHzk!_6Wo=v0GU7e*An#kaUf___NAgWO8BbyRZ0V<`^`Y2<N+X>I4+p#m=J@)a<-Po>4hGX8gE+dDC96'
    b'^9BX|*?N}$Az9-O}fR^2t^s_|814xa@aqZUC<!ul}6=Rbkp8BeqX`juvq1)Ge!>-v>0V!b=aUy-d}d0hBG@Sd8TyXQ3Vd*XX'
    b'GB*;@X;kRGJVgT?w1ILb610KpxO)Uev$hm>Qfkt~8`NWI+eN7PutMc4oI7o~z+7)xvToG`FS!yH@t^+TsfD5Q4>y{k&Gc9RV'
    b'KPmO5W%sH+Q!+)kD^H0wsT0`wp1*65OvbDF>=#>4+{((&OHcS?-IT}6Fl%x%eoYSQ^T|(Viw@wP*f_DRUB2XZ*g$RYZhTl)q'
    b'U+wteOCH7cL8v)@C4H?Ueuf<Y1K33Ons3Ig$9!~R<T#5oEtq)s0PZDV$n%EJFIdEznIs+VSy_?BK57dNgo%XaRMbGstH=#P%'
    b'zaZHj48G(;6w5Vw7#IExtBiWXpjeGNubONkB#d+S2p*8X5NafR$7O4T3xBq7VsnwV1V^HG8`Dx_)h+Q2vMA@io7h`WHd25?H'
    b'N(87;whe069Y!g{<0;MzugQkFde2gxa19}cC{Ln?Xu)*4I4Zn=PwL(J62SB(|<s0osso2r+oMjj_k@|aqc^BdGj@B(uIX{T?'
    b'gEh-!B;8J@sLq4Tva@XG=t9i>mi2NJMvAkg`4qnR0xV-PP9^O<87PY+vxG86<cg$db|DXnTCl4Q`1bUFgE?2!J`-0r^8+d(3'
    b'Yet~~msBd;il+VY6xck~-3owI2NfU8z5C5e%_4lf%RMj#;<UTvIi#cvL>7@>B8$kSZWfW#xn)LTeHqNRbE_=^_mLG9gniQBb'
    b'J|h)=9ls#b#Bc^FFtfBH9zh8ft9bfunYFdZBbmE7)KIi?qong_T6j8w$6UJwP=LCDOcaFf85<Vx@akV*cr5@z3&v7@xm}e=Q'
    b'nW%O~g-2=z>TwdXK(2j_gaZsX<C~QUAg{(Who;<dZ0#d}1^-JZ&~dgFMk|%+X85T01e?`-WJhEJWL;13PVq675-`H*|BK<4j'
    b'*(E#m|_v4Im~@TX|&<GbK3r)HWK*VVbXGtbkh@x8&#88j3Z1-;`IP<t@!p6n{7qiP5+0M0N)!_zv+9;WDEaP#`6Xmm>8UnNK'
    b'H6**u?(Lh7_jw!lqfyfLdLw_J#O(p2z1tQ-tQD6Gk9!#C;NVPjLPGEE}b98=;Gw5kfaeGfE&?|kc&z;NtEzir`?E}5c=X^o-'
    b'o%lV=Cv*v5*86toXiS|Lfuzu2=!`8VZl>j>T|Kemiy=*=dvROG1vgpq`qF-WB74iwGr|wJ^ATr8Yk$&GZx*raPYV>y*a$*P?'
    b'NBy3#0Ht{WB}H8k7gN5r`6W3&wHX?m`AC~O$L2^n#J~`*Nb6Lf~qp{2E>-6yxG>Xu1{Vs+#uNZAatRiQ%inYkGFGb+Rti((o'
    b'pE27^U8p{3O^mOG*&f`el|@W8uM!`D!So!|7*&1*%#t+5`(U+$M*%5dtF2A7)tKU$esu3#P+bC$MY&o9_U`%EM;ZLtvC6C;G'
    b'x<lu=6Ez9!gi;-y7cN`o<(5o7}14sJZw1Un3}#0WLkHyO%@YO6gJU`P8}p!_WPu@PIvpYkJKQ<CK+Bd!A;)t}~OgW;{CCnV6'
    b'kZxLe_o%>jwP>;Zhjh~)%jN_Ajzgy?2B)y}RH6Z90>saLVrFASq9Zy?bvx-zM&z}<_Q$7~)7`M)g*Z`6#EBpJ&I^4a{@L4~c'
    b'x|N=vo^W#K^ygzez<S>v#Wjd&z)K1FIcc{q9ow~L`WwCKNY{F)6q31PY=m<)ibRs19&)lqVfnSTvo*Br@ir%GXxb`oXKQFXe'
    b'VnbKZT3Kl9gkmyx{prV%eXLpgiLqG)n?JQj85jeZ&Z~Mc+Pm5*FZk2HGw@}RRfiPCg6B?3pG$AJo3@mN(~q#nj{TX)(8g;mS'
    b'Cv{3~#MPTB-q}f)NJ<Wew=!J=#)@XieabsH_nnYAj_9lq>L0RMxP8C3C5z8l^;97-fx0qAi@V229fRlBF8|5}1b6HQ@SR!Ag'
    b'y&T!CFhSp%+7v#r#qnknQB@)~|{fhA@>d5w}(<dKo)oT1i9=eSSJdD)gZoNt9XJ*Vv}u*OB5=hU+Di?gf2N+(yG>~T)6YCCH'
    b'=w>tmW&M67t=T|G3O8^DA8A+Fq?^-+kjov~jBNjb`;%dayu<$);RzKVYRC06V0{(?Sz8rP|{{x_FnB9j{0or6-Kp8L=b#SeT'
    b't~JrMCc1#G(c=QTfW>QKXB1Z^ri`M3>#FOj>+0X+YAouC;;P0}b%Im4P%e}U<wCho{{c#&m2ja7QL(7I#7|-X)2PI>xlz*6@'
    b't)4s&|Yx5#&ut3YcPRRtkk$u%Gnz50KCN-8DY-WpbiXJtC3U5*%~<Qu@g1&Ydc#*TW`6BVbE-5wZ;<8eb1~$3nNfPM~gKY8G'
    b'(il*eup?H*CL8Sgb)Jkezh5Si@!nKNw`O2I_==U-Gh81O1Huylk~bbHiP<q{SK}9Lxl(HR@m&qSRoEHP8}ZD7RLl5<X{{S>9'
    b'p|WSq;HWwk~)c0$dqYOw}6SGnA3ji5X16f>(KO0sQI!}q$gHQ=#oi#0ssovi_*9a^m6cFfrt=uxL@z~e9$YqWE^2HNIyjR%~'
    b'rfmS<Rqh>x=BNp}5;_AfI0x@m0lybbtx0J3q7yRWNzB|FCzVK!NSHT4~^pr0gTgAcT!Es~l8k1#f8lY|CUu^~jZUo%L(sXy&'
    b'VBk_-0At+R4~d)*dxMK7fcym`Qtu+3Owh0V9ph?6;PRdc;!1^qgAv(A_zLI{NCg*!F`swY_-VGE_Q(dIi}dJ2At2~SP93^oB'
    b'S75DlyHi5Q{SSO=a~Tj0)%Qu*)TxJwu5q6^Z{L-*N7i%l|g%54S-&lQ$*Vl7#{;hj6Nki|L!I}W>X*u(_T{;i|cb|wnp(%|7'
    b'vQ?>E$8$zN<bLG-i%U|NR~Vz8auHdmX3I-ITg@)Rb~3UV==@#{irdY=-tp6HG;U0mHh#3++O?&{A|P8idYQuEa#CEH~hjACB'
    b'M7%uBs?VA<R41QCb>USv2`_ND>!ksi-Ck_D`9DumRD6LMaN>6)gQVLE4PW|*qd7|;gBZNFxU8BAS1_*#=N&w$EZrk(^CH+cB'
    b'wCdtrX>-dv_fzr@<I$&=<d?K5KpVzYLOZxS^`SKGC9wker3_`h`lMSIK2u2z>7(@b=hPee&!n=RwK33kx%6Gx`sVD=*TUh3;'
    b'^p~RFyNxy(Kj?vPq~maGlTc6pitQ);?(BF*)$W>O(8K2Q%hEh8obSiXG01bgDc>k8fuk7yle1-DNxsR;5BzM~$)v3Oy9o!DP'
    b'iXIB@Vw{Hky>?YDR?Fc?0DUby}F?H3A9ANMR6&4DW_Hq4pKwCUL*Uov=99h&?<*%!N0x~+JFspkk(EDt$2fXKYTz474B><Zx'
    b'KOXR@*HAv|PGn=tOvVX~$5{@b2rxP&)`Tm4Q{leRD-nc%u3-<543-P!KkC3uu*t0w_q3^$2L|p*+-1_M%xZIz|~D8YXtML+B'
    b'a@1u+omtkXL<XbahHZyg8iBwM+b{h7Nu@vh<4TR_&XA=Z0qh<XfwWNx+tCL@ciyu;1LYdTJ!(n~mAsgMu_i#wF@2<x^+GGWS'
    b'RSe{!(l2{8+chRBuD?&biD&ORg8BHZTs}UPBHnWqI6IMGys~(!F`0F^rU$edpRC8^g{!5Oh=G{HBW`sCUYb+X!&ey0!N3L^g'
    b'^2*Y^SMTO!-9EB<TvKV3gNjpWUVG(DVOWNs8GP{Gq!IjG+g}s*)TUAl?pawZ;G=X#wSMvdHHV-uR6k2GPL=}g6OhjezUdL}8'
    b'PsM$zDQ9E3<fvb=+_=1vgBEO0MDHSLd_&Gn?R<C-dKDjmtYifqWQ!DDd&+5Cu}vMmCe;7;F6?8-@zuUKpylk%eJXB5gz2aBk'
    b');s&9pcIeDpF0Zece%va*ZQtxC#1t9RUQ^&R)KU)@J3SCtX>prDW(1;43*3&~)tssuiwvOORaIkze9)GHEAda(qyD2Jrxg!0'
    b'e~IF}+u6)znI&;y3MP5I){sFL=O>MdVbghO@^Epo#wWqSj4bN_scKr}GNA`rE@WD$t`KN3gKO`g-14b>F(7MH-{k59UK3OlL'
    b'l&>1_<+{w;QxpH#*%+Xy+Q!IKE&!RnAkN@Vt^|buV+s8Idc}%LQt}`=*dV$>UyNcL(h2;WXxsOkz((8`!+w<RJKK(T*>-~m0'
    b'&plGnKg+<2wo-;7CUN?_FDM65j$uq12QRPdS>7w8<!5jszYcG=fw?#f2al);21`M8$F;{m<zB}7RL|h{=pZKo$c~C8kjrNsS'
    b'HNV1$LvGE>Q`)dEDI(Wb+jAA`|8ffu)k2f1uRA{GwhERb_X+G0~qQ@^f)1enGB1bL;*pnf(1_9(aJl1r2Ois%vXoX+VMwLoC'
    b'ZD9QPnfBuYtiC1|&Jlj~=pXtD4S@9ylH|aeArhAdf)-W)p9~5x%BJInUtOPqRcGPbEy|Om*XZ9?Z8k3#oh_%6W~@>r&je9yC'
    b'wsE#W=ya}n|?tQ4@H{VhcNvF>b^KX#LeyB=-d`u0#_Mt*kki7g*K5y(i<qtW?@isDdA)yI7wpPH8(=Ln*cM!D!!|Bf={(^QZ'
    b'eVK7I99Bc?n9RR;+C_`OCsVIgqRJsgTQlA%4a~D1q<x{dst5F-D<Ee+)w6c(Th!yl9HJeXJn<n#PV5yB%)MT5Ax(%tQ^Oe+3'
    b'mDI^D>itEHMPnFKVf2tsww%10nwN3w!tUi$2GsT7Sjr1rZm8@%Q#!*yqV3K|<S1b6kx97(Q&*ZkhhTowOfii$a|{Xpm^iUzs'
    b'Fz1b)wZJ-oTf2Gn4$}C$6n>79R&n)P_`4PGUZFo^fXky`!VuJ?UZM=A^vB-_Y09=CR6&E?K4JqtITnZc6_^}{rrAw>cKW~ez'
    b'(Mrp~<VgMBdGM2ly-vl?mCip@1dZ*bIXjr6K!-m}|6YJ8H<nWBfqs!LO9nx{UnnCulsASt`ByCn;I2uIVOAgcK7=+?X5}o?O'
    b's`#k6H5!RIvX;CRX&S&HZaR~VS0mRR-9<8>oTxqF7Td?$fj0I4)HY{@HYj`;$aV$S=SVvZT&hYXW9mn^aNreinqNv#rRb2%)'
    b'^b$aEi^#?EC&dg7{ac<Y_(Xl|@inRx$xW<heOT6wxWx1&LT$TQpm59=KzDcEL{$!;D%axu5T*z`IuzS30xe}Nx7cEx;mallr'
    b'm4<WsJ`0sVF5_dCD~%%b1C}cRlgY1^D}imukCrRF%_~~WD*^Y+MV2c~<(aH`B@o&1J<FAd>YW6&G_3@(j`g!#38W}$XSouva'
    b'aFZkiD(82ysTDo%NEQ*vr1Kjrf8E&z^8n&)k<E#f#`9ol|V%E{L&UHJyjr@P0C8P@le0=tc6O?Y0i{5SEc`Tr6`r1X05Bz->'
    b'y=uy@K$(GItvM3!y65Rl`-oRl`yZRdLn$|F7X1yRI6p8uxmQSbGFI+OSSTPKdG98#?QU)3-A6({G*nVdjv!CaH`NYCN5F&%6'
    b'3nLsf-#yTv|Rtz{KL*UD|dVy*l`Hxz6up^c!%Q@Ki3m)%>rkrNxBpI~aV$uVWAnY3$7X}W3mzT7a}GrZx;^x6B1l#>rU#jRa'
    b'vPjuYzkT4h2ppMM%f=*k0JK^VmgU&Gba~y4*4TKJ>B;Q$8&|3L*nTDwitQz@-xdZ08oW(W&3_vx~wS$bF1(Ccn6L<&gR$W;W'
    b'Z^v<g*{Ss7{4mMZD79h^`+mYxyG=xM2+;N1$=`!d@fB1lk<Z!KK*k{P$t_?q-0Qe<i@U;<-#E=F@NyHUI|pj0+m0)s-B%+Mb'
    b'ytSPDl5UH`Hx@hwt{6Am)+dw$BA^cuz;jvzcW_N!qF}4N-+HOq|cw2446jzfO*PfSdQRbiK>_kemMQh^PeY}V&y@<8A%jB)E'
    b'FNvs(b~gh6`+UO~Ec=AiE$t@*gZRB@)sJHMPe23hDvMa*DyWlQ38+X<;xOTV~Ho4Z}Rc8oopyGrB~34z<fQT`aO<owWC81-v'
    b'uzGkIz+FHttmPB#@bZnPIpi|~!o8f(kSR{oBAg%y5lr;;z4&SXRRB+O`RCdIfl96tNUGf9~RnYT~>ID1%qUhIjrN1?cwm>Ag'
    b'(Dfiad18d*v#3x0S@22uLc6YamEi(1CvyRmYX82gfYT7R)o!I@Yw>hy>9N`2u*<UWpdROTAE#+o7MlJWYf%zE^n8?Vj0oy7F'
    b'GLffYyrA|b*#4Zmog7;iV8@wYqXp8B3|kLiUpK)%#W@ekv1_fjLmTVu+uCBkc~yAy8)`g^{*&YE&yU}Yw!dP&&9pp^&$qY8A'
    b'M(F@#GLQs-adbD{o4-*tN7U-Gq&o&y0CvSHr8Gbov&Vrc%$2E_MJ5U$5RO@IeF<fj&AyNpddm;iT3a9=8x+feI-EdCP0;>;n'
    b'r}Pw#v&IPFroWhNA*Gsc?6K7~Hu9FSn@{TEZSsx%1?B!J<%%OPow8Z|rXnCVQM*etn#;!VgkuB?~5kZEt1&6N~&LC5}Ywm`@'
    b'XYJB(ZW%b8o5oP-OHHoEoPC{@e+L|`rARNUNv^~+W<=v^50xLS9FaX~jUOE?&yZ13=Tf$mJZU>r#5`7-&mBP<T+L|~MdYb>r'
    b'k!97f1Vch#YNv_luIz8z)a6*UZ0=>_3I1sIp#5bA4w+q-LXX=MMJZA{n&mD*y*&jCa^{VvzSz$ZR*R1tN717@9z!82NOy*%X'
    b'EAjn?+}3cDyRo2u3#FpzH0*3mB*Y=q1BBQ}{kIR2;R-jlQ+8j@$Voc1aDcy<|JFx;)T~!iIY;eLt(q#xwz3Vo4W01Sw>wYVD'
    b'r7eoggR&MX2U<*becH~+FY<X{Z4pblnX%=xJI^tWn`l=@~Kb981(*KJ~Y0jkkh4->47Db%X%AD4}E#xhFR|n=~9PXsN9J1@7'
    b'AhUy2O;0wzVPR$M>?U7hwF|-};%X)cCaXc2Bc4T~~w_6!HQ8$KP9j{AyZW+V%Y_UvKHoA`f8|TGw@Se<poioo;n~f!ZU8+LA'
    b'vH+6QVXC+`h#Wba}1JkKRQSpCe50KF{xWTj&d>tUvwl6^Me)6+j}7VH(#2WscFryR%!Dd2IuLO%nxP)Bu}1I3NPjW2~q_nLA'
    b'VS7Wz`=twb>IX&|oC=db1T>Vr#II>6u!wdq<+%Z^=33LIBccPx+8_dhD6mm2BNkHq@Ql@TpOnPvLwxP`5vm2|)m)^5O@r4x@'
    b'-qXSHrpdk?$aM~{|L0}xNkot=ch(Lh>mywb_W&m@p9B34VyEE%v*4s_VyMtWg2UyvhU#0aSsswb`OG0Y_H^2mrlmd0_kuxsw'
    b'Wo>LrWUjgx>*yYwM-zmAdf8ywHvK3_5DGr`y0YAJdZELz?%>AY_$DR0jF6MDpYJfww0EDlc&oAxCQn8XzR)3?EH)y2frClA5'
    b'SV==Nr2M!YGD_D<BLmu7EH+&=nBI6%Yn9;J+>)jJ*juU#U`Y#9EKa9fwa{{p+FASCX@HQxZ;Zo$*p_xl<4^l}#*d2GO*;kDE'
    b'fYf}y4mEwiR61bC`QA<6CpQn3HuPc{k<aQ6zT`}FF3&UXW$cP7DfMyN%KM2rLF9g+HiF2+gJd}+j;8K$#!Pyu6~r&d~@@TMb'
    b'o$y8mR@Z!J+ZfZ#KJnm~4NdDq3HWNr;IoZh+V)!ViAXJ<X2_!qp6e37%;O<klcF*^Z^Ugn<8sb?)RLYSuNs`XNVVDW{r8j$i'
    b'-^l8brK=h=?b?(Euro&(4~jP+MGO9nr(#OGc?H$z_Ac<VSP3EG@`x$q4-Yd)79I~$$ZbO{CxdJUQ4Z?<>j)=Tr7nGtX{%D5-'
    b'&*kV`J3qlc^TJ_Z<{@;xd+A2nxgoc(GE5t3b4=+OmR|8fV9CqgAzGJvxqEx%PMk~W)b;7zC|P(rdp01u31C|Cs{?#)hr^L7F'
    b'a~OAJi-&U(hTf%OqPxinO{yB-u<RsF5EUy46z?)kt!q4sWWF#Gr&MBGW2ZMZShCB2Rc&MYcm0k;{=q<lS;sk*^?&$YUN>k*$'
    b'$M<Pu~NnHpvl`7*MIJZiU!Y>8yZSbK96Un9DPl;fhuh^U+rD`%tVDWZ0`-B`hIL9~(^brei=G*BN@Q}9smMe)%{4g|KBQ{|B'
    b'qX#1Stj?j*36wnQD#r=$S0|M>Kz^;@vr~sfB2>HE@Gqw`oXFwUXkx$e_fIthh$^$8Yq%3qtmVnoUI~CC#r&<Ma>CL3Tlqwd1'
    b'+7Ta%KoCbj1k42)y@o4**^i<{<WFNMFrza<K18E;v9t_W+<G7>%VszEctlk2z;~2Dpia*3qy*ZDKm4so6%d6JC(Pfylmb^9G'
    b'BT$tfiNcEQ%az1J+X<@Rsm5U@iI8=uL7caWH-NB3543CR|^?xD_4+Kl^Vtsq!lwVSCCd$kXHSoD@ZG&ME^^JwAx#v^Rm1~VK'
    b'1ybo0@m$k9kjc$(Q;f_8&Zxu%N_Ib_KK@eSG4#2r0B5YrwivT>|aGo4PKA3!&eLdSa`&Ok|X2tV5H7B+!*z!aTzsUI8zS5kf'
    b'PuA-pRX{%33=C}G^d;Y@o_00p6hK=Ku0w@PD8_^fe^Fn<C~heEIq>5khx^mnSmfnw5+gVK`dTGq1xLcgG(3kb9hub_~5BenQ'
    b'5cXi@j_gZg(bPvnzN_kE6QuY?iY6I6=(HH<sy|2m0DwgGoOXp0p@v3Rd9}e{>+j*J!ED)7DL6)I|Ec1bFV(!wF=PsAaNqE+i'
    b'EcRMWDJSee2b$a)so<|=z9x!?n=gAH<&LJ@sCDPk@=}g2=xxHamBj_U|Ddt<wkW<*bfsOUhWmH_kr3EcCuQbF7sLf|LH;Zx*'
    b'4_!lw~lTt=U&9+;TBLt3FRGEeOG-~eOG-~{eOCWCyJ~7{ZKzPDj4004K6aq@A*&eqMzz;)xG!Yx{9mZH|75Td?nj)'
)


if __name__=='__main__': sys.exit(main())
