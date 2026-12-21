"""Build a fresh public artifact without publishing repository files."""
from pathlib import Path
import shutil
import re
import tempfile

source = Path('site')
target = Path('build/site')
target.parent.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
    root = Path(tmp)
    assets = root/'assets'
    assets.mkdir()
    for name in ('favicon.png', 'lockup-on-light.svg', 'lockup-on-dark.svg',
                 'tokens.css', 'responsive.css', 'site.css', 'theme.js'):
        shutil.copyfile(source/'assets'/name, assets/name)
    page = (source/'layout.html').read_text()
    version = Path('VERSION').read_text().strip()
    standalone = Path('fbclid_decoder_en.html').read_text()
    def extract(pattern):
        return re.search(pattern, standalone, re.S)[1]
    script = extract(r'<script>(.*?)</script>')
    (assets/'decoder.js').write_text(script)
    base = 'https://github.com/bormaxi8080/fbclid-decoder/releases/download/v'
    page = (page.replace('@DOWNLOAD@', base + version).replace('@VERSION@', version)
            .replace('<!-- language -->', extract(r'(<select id="language".*?</select>)'))
            .replace('<!-- decoder -->', extract(r'<main id="decoder">(.*?)</main>'))
            .replace('<!-- licenses -->', extract(r'(<details id="licenses".*?</details>)')))
    (root/'index.html').write_text(page)
    if target.is_symlink():
        raise SystemExit('Unexpected build symlink')
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(root, target)
