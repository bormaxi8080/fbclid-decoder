"""Keep user-facing documentation navigable in both languages."""
from pathlib import Path
import re
import unittest


class Documentation(unittest.TestCase):
    def test_pairs(self):
        for stem in ('README', 'site/README', 'VERSIONING', 'CHANGELOG', 'TODO'):
            en, ru = [Path(stem + suffix).read_text() for suffix in ('.md', '.ru.md')]
            with self.subTest(stem=stem):
                self.assertIn(Path(stem).name + '.ru.md', en)
                self.assertIn(Path(stem).name + '.md', ru)
                for pattern in (r'^## ', r'^### ', r'^- \[[x ]\]', r'^## \[\d[^\n]+'):
                    self.assertEqual(re.findall(pattern, en, re.M), re.findall(pattern, ru, re.M))

    def test_readme_links(self):
        for name in ('README.md', 'README.ru.md'):
            text = Path(name).read_text()
            self.assertNotRegex(text, r'(?m)^@(?:contents|\d+)$')
            headings = {re.sub(r'[^\w -]', '', heading.lower()).replace(' ', '-')
                        for heading in re.findall(r'^## (.*)$', text, re.M)}
            for href in re.findall(r'\]\(([^)]+)\)', text):
                if href.startswith('#'):
                    self.assertIn(href[1:], headings)
                elif not href.startswith('https://'):
                    self.assertTrue(Path(href).is_file(), href)
