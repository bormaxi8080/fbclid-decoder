"""Build a fresh public artifact without publishing repository files."""
from pathlib import Path
import shutil
import re
from html import escape
import tempfile

source = Path('site')
target = Path('build/site')
target.parent.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
    root = Path(tmp)
    assets = root/'assets'
    assets.mkdir()
    for public_file in ('sitemap.xml', 'robots.txt'):
        shutil.copyfile(source/public_file, root/public_file)
    for name in ('buy-me-a-coffee.svg', 'favicon.png', 'lockup-on-light.svg', 'lockup-on-dark.svg',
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
    def read_history(filename):
        releases = {}
        for line in Path(filename).read_text().splitlines():
            heading = re.fullmatch(r'## \[([0-9.]+)\] — ([0-9-]+)', line)
            if heading:
                key = heading.groups()
                releases[key] = []
            elif releases and line.startswith('- '):
                releases[key].append(re.sub(r'\[([^]]+)\]\([^)]+\)', r'\1', line[2:]))
        return releases

    english = read_history('CHANGELOG.md')
    russian = read_history('CHANGELOG.ru.md')
    if list(english) != list(russian) or next(iter(english))[0] != version:
        raise SystemExit('Release numbers and dates must match in both languages')
    history = []
    visible_releases = 10
    for index, (key, bullets) in enumerate(english.items()):
        if index == visible_releases:
            history.append(
                '<details id="olderReleases"><summary>'
                '<span data-ru="Показать предыдущие версии">Show earlier releases</span>'
                '<span data-ru="Скрыть предыдущие версии">Hide earlier releases</span>'
                '</summary>'
            )
        number, date = key
        url = 'https://github.com/bormaxi8080/fbclid-decoder/tree/v' + number
        history.append(f'<h3><a href="{url}">v{number}</a> · {date}</h3>')
        for en, ru in zip(bullets, russian[key], strict=True):
            history.append(f'<p data-ru="{escape(ru)}">{escape(en)}</p>')
    if len(english) > visible_releases:
        history.append('</details>')
    page = page.replace('<!-- history -->', '\n'.join(history))
    # The hosted version disallows inline styles.
    page = page.replace(' style="white-space:pre-wrap;overflow-wrap:anywhere"', '')
    (root/'index.html').write_text(page)
    if target.is_symlink():
        raise SystemExit('Unexpected build symlink')
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(root, target)
