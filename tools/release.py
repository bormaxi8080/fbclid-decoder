"""Package only the two standalone artifacts and their checksums."""
from hashlib import sha256
from pathlib import Path
import re
import shutil


def package():
    version = Path('VERSION').read_text().strip()
    changelog = Path('CHANGELOG.md').read_text()
    entry = re.search(r'^## \[' + re.escape(version) + r'\] [^\n]+\n(.*?)(?=^## |^\[Unreleased\]:|\Z)',
                      changelog, re.M | re.S)
    if not entry or not entry[1].strip():
        raise SystemExit('Missing release notes')
    dist = Path('dist')
    dist.mkdir(exist_ok=True)
    (dist/'notes.md').write_text(entry[1].strip() + '\n')
    sums = []
    for ext in ('html', 'py'):
        name = 'fbclid_decoder_en.' + ext
        dest = dist/name
        shutil.copyfile(name, dest)
        sums.append(f'{sha256(dest.read_bytes()).hexdigest()}  {name}\n')
    (dist/'SHA256SUMS').write_text(''.join(sums))


if __name__ == '__main__':
    package()
