#!/usr/bin/env python3
# Copyright 2026 bormaxi8080
# SPDX-License-Identifier: Apache-2.0
"""Offline FBCLID inspector. Python 3.10+. Format research: Ryan Benson,
https://hindsig.ht/blog/decoding-facebook-fbclid/ (2026-10-08).
Field registry cross-checked against RyanDFIR/unfurl (Apache-2.0).
Independent implementation; no network requests or authenticity verification.
"""
import argparse
import base64
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs

EPOCH = 1704140976
TIMES = set('clck tdcp tdex tdsv tdsh omcp omex ftsh igrd aoex aosb sscp bocl igdl ioex'.split())
TYPES = {**dict.fromkeys(TIMES, 'timestamp'), 'tsaf':'u32', 'adid':'u64', 'usrm':'u64', 'pdof':'u8', **dict.fromkeys(('brid','afdk','fdid'),'string'), **dict.fromkeys(('extn','srtc'),'map')}
APPS = dict(zip('2220391788200892 256281040558 350685531728 6628568379 124024574287414 567067343352427 905593853150754 936619743392459 275254692598279 409962623085609 173847642670370 437626316973788 514771569228061 119211728144504 412378670482 436761779744620 2094176354154603'.split(), ['WWW (Comet)','WWW','Facebook for Android','Facebook for iPhone','Instagram','Instagram for Android (Analytics Only)','Instagram Carbon','Instagram Web','Facebook Lite','Facebook Lite for Web (WebLite)','Facebook for iPad','Messenger for iOS','BizWeb','Power editor','Msite','Business Manager','Ads Events Manager']))
EXAMPLE = 'https://example.com/?fbclid=IwY2xjawRHIChleHRuA2FlbQIxMQBzcnRjBmFwcF9pZBAyMjIwMzkxNzg4MjAwODkyAAEeSrOIwedpPOsVFYx6K_0LJNBn9kgA89IDYJ4VuJh0BY0MG1HG9gKq1gjYbuU_aem_LrxkLDAS8wyPt0OpHXlIqw'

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

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('url',nargs='?'); p.add_argument('--example',action='store_true'); p.add_argument('--json',action='store_true',help='Machine-readable JSON'); p.add_argument('--output','-o',help='Save output to file'); args=p.parse_args()
    try:
        url=EXAMPLE if args.example else args.url or input('Full URL: ')
        result=decode_url(url)
        if args.json: text=json.dumps(result,ensure_ascii=False,indent=2)
        else:
            lines=['URL: '+result['url']]
            for r in result['results']:
                lines.append('\n--- FBCLID ---')
                for k,v in r.items():
                    if k=='fields':
                        for f in v: lines.append(f"  @{f['offset']:04x} {f['name']} ({f['type']}): {json.dumps(f['value'],ensure_ascii=False)}")
                    else: lines.append(f'{k}: {json.dumps(v,ensure_ascii=False)}')
            text='\n'.join(lines)
        if args.output:
            with open(args.output,'w',encoding='utf-8') as f: f.write(text+'\n')
        else: print(text)
        return 0 if all(r.get('structure_valid') and not r.get('warnings') for r in result['results']) else 2
    except (ValueError, OSError, EOFError) as exc: print(str(exc),file=sys.stderr); return 2

if __name__=='__main__': sys.exit(main())
