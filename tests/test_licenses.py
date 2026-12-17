"""The two standalone files must retain their notices without adjacent files."""
import html
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Distribution(unittest.TestCase):
    def test_downloads(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8").strip()
        self.assertRegex(notice, r"/blob/[a-f0-9]{40}/unfurl/parsers/parse_facebook.py")
        expected = notice + "\n\n" + (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
        with tempfile.TemporaryDirectory() as folder:
            script = shutil.copy(ROOT / "fbclid_decoder_en.py", folder)
            result = subprocess.check_output(
                [sys.executable, "-I", script, "--license"], cwd=folder,
                stdin=subprocess.DEVNULL, encoding="utf-8"
            )
        self.assertEqual(result.strip(), expected)
        page = (ROOT / "fbclid_decoder_en.html").read_text(encoding="utf-8")
        body = re.search(r'<pre id="license-text"[^>]*>(.*?)</pre>', page, re.S)
        self.assertEqual(html.unescape(body[1]).strip(), expected)
