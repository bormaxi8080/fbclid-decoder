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
import csv
import io
import os
import tempfile
import base64
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs

VERSION = '1.24.0'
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


def save_report(path, text):
    # Replace the directory entry, never follow an existing output symlink.
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)),
                                     mode='w', encoding='utf-8', delete=False) as temp:
        try:
            temp.write(text + '\n')
            temp.close()
            os.replace(temp.name, path)
        finally:
            if os.path.exists(temp.name):
                os.unlink(temp.name)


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
                message = 'Для --format выберите json, csv или markdown'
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
                         help='Записать отчёт в файл' if ru else 'Save output to file')
    options.add_argument('--license', action='store_true',
                         help='Показать оригинал уведомления и лицензии Apache 2.0 на английском'
                         if ru else 'Show attribution and Apache 2.0 terms offline')
    options.add_argument('--redacted', action='store_true',
                         help='Вывести только обезличенную сводку' if ru else 'Export structural summaries only')
    options.add_argument('--input', metavar='ФАЙЛ' if ru else 'FILE',
                         help='TXT с одной ссылкой на строку или CSV со столбцом url'
                         if ru else 'TXT with one URL per line or CSV with a url column')
    options.add_argument('--format', choices=['json', 'csv', 'markdown'],
                         help='Формат построчного отчёта' if ru else 'Use analysis rows')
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
    if args.json and args.format not in (None, 'json'):
        p.error('Несовместимые форматы вывода' if ru else 'Conflicting formats')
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
            text = serialize(rows, args.format or 'json', columns)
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
    except (ValueError, OSError, EOFError, csv.Error) as exc:
        if args.redacted:
            message = 'Ошибка ввода или вывода' if ru else 'Invalid input or output'
        else:
            message = ru_failure(exc) if ru else str(exc)
        print(message, file=sys.stderr)
        return 2

if __name__=='__main__': sys.exit(main())
