# OSINTech site

**English** · [Русский](README.ru.md)

Run python3 -B tools/build_site.py from the repository root. Only build/site is public.
Brand baseline: osintech-brand 1.16.0 (ba08513). The two lockups and favicon
match source/approved.json. The CSS files come from design-system.
OSINTech branding remains the property of its owner.

Desktop: logo, navigation and theme on one row, followed by the decoder,
report and reference sections. On narrow screens navigation wraps below
the logo and theme. Controls wrap in document order and results stack.

## Publish or roll back

After a successful Release run, Pages starts on main. It checks that the
release tag points to the tested commit on main before deploying the site. To roll back, open Actions → Pages → Run workflow, select
main and enter a previously tested site tag (v1.7.1 or newer). The job
compares release files to the tag, builds only the public artifact and
runs a live smoke test. This leaves tag history and releases untouched.
To restore the newest site, repeat with the newest tag.
