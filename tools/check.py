"""Release checks. Never log matching content."""
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote
from hashlib import sha256

# Only allow the reviewed, synthetic example.
SAMPLE = '96c59d6ec008e84fa7851174dd3dc365f3ce0329b84f7d50a3880770de0fb96d'


def check(text):
    for _ in range(3):
        for token in re.findall(r'(?:\bfbclid=|(?<![\w-])(?=(?:Iw|PA)[\w-]{25}))([\w-]{8,})', text, re.I):
            if sha256(token.encode()).hexdigest() != SAMPLE:
                raise SystemExit('Possible click identifier in publication inputs')
        text = unquote(text)


if __name__ == '__main__':
    from knowledge import sync
    sync()
    version = Path('VERSION').read_text().strip()
    tag = 'v' + version
    if f"VERSION = '{version}'" not in Path('fbclid_decoder_en.py').read_text():
        sys.exit('CLI version mismatch')
    html = Path('fbclid_decoder_en.html').read_text()
    if f'id="exports" data-version="{version}"' not in html:
        sys.exit('Web export version mismatch')
    latest = re.search(r'^## \[([0-9.]+)\]', Path('CHANGELOG.md').read_text(), re.M)
    if not latest or latest[1] != version or f' · {tag} · ' not in html:
        sys.exit('Release versions disagree')
    if os.getenv('GITHUB_REF_TYPE') == 'tag' and os.getenv('GITHUB_REF_NAME') != tag:
        sys.exit('Tag mismatch')
    for root in [Path('.'), *map(Path, sys.argv[1:])]:
        for path in root.rglob('*'):
            if path.suffix in {'.md','.html','.py','.js','.cjs','.txt','.csv','.json'} and not any(
                    name in path.parts for name in ('.git','node_modules','.venv','exports','reports')):
                check(path.read_text())
