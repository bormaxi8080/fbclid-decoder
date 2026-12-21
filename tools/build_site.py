"""Build a fresh public artifact without publishing repository files."""
from pathlib import Path
import shutil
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
    (root/'index.html').write_text(page)
    if target.is_symlink():
        raise SystemExit('Unexpected build symlink')
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(root, target)
