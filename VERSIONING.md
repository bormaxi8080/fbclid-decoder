# Releases

**English** · [Русский](VERSIONING.ru.md)

VERSION stores the semantic version without the v prefix. Version 1.0.0 records the existing HTML v1.0 baseline. Use a patch for compatible corrections, documentation and example changes, a minor for compatible features and a major for incompatible CLI or output changes.

Update VERSION, the visible HTML version and export data-version attribute and CHANGELOG.md together. Run `python3 -B -m unittest discover -s tests` with Node.js installed and check both single-file downloads. Publish the commit and its new annotated vX.Y.Z tag atomically. Never move a published tag.

Keep the standalone Python VERSION constant in sync too. Run
`python3 -B tools/check.py` and `node tests/ui.cjs` before tagging.
The Release workflow verifies annotated tags, packages the matching
changelog entry and publishes both standalone files with SHA256SUMS.
To verify downloads, place all three files together and run
`shasum -a 256 -c SHA256SUMS` in that directory.

Update CHANGELOG.ru.md, TODO.ru.md and the corresponding sections of both
manuals together. Keep release headings, dates and bullet order aligned.
The site pairs the two histories by version. Preserve the canonical license,
NOTICE, command names and machine-readable fields.
