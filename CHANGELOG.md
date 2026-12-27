# Changelog

**English** · [Русский](CHANGELOG.ru.md)

## [Unreleased]

## [2.44.2] — 2026-12-27

- Add search metadata, sitemap and isolated Cloudflare page metrics to the hosted site only.

## [2.44.1] — 2026-12-26

- Add OSINTech project navigation to the hosted decoder and update public links. Offline decoding is unchanged.

## [2.44.0] — 2026-12-22

- Build reproducible DFIR ZIP packages in the browser and CLI (--dfir). Include input bytes, provenance, decoder and knowledge versions, a URL report, transformation log and SHA-256 checksums. Support redacted summaries and offline verification with --verify-dfir.

## [2.43.0] — 2026-12-22

- Extract URL context from text, HTML, CSV and encoded nested links offline in the web decoder and CLI (--url-context). Preserve original and normalized links, parent relationships and repeated UTM values. Add filtered JSON and redacted summaries.

## [2.42.0] — 2026-12-22

- Prioritize anomalies with 28 shared rules in knowledge base v1.2.0. Show automatic web counts and filtered text or JSON reports via --anomalies. Redacted reports retain aggregate counts.

## [2.41.0] — 2026-12-22

- Find duplicate links and tokens, shared brid, adid and app_id values and overlapping UTC ranges in the web view and CLI (--correlate). Add filtered JSON downloads and redacted aggregate counts.

## [2.40.0] — 2026-12-22

- Verify all 17 original application IDs against Meta Graph API and add five entries in registry v1.1.0. Check the dated snapshot offline and show token platform separately from registered application names.

## [2.39.0] — 2026-12-22

- Compare unknown byte remainders in filtered web and CLI results (--inspect-unknown). Show offsets, frequencies, exact duplicates, shared ranges and consecutive patterns. Export separate experimental JSON with optional redaction.

## [2.38.0] — 2026-12-22

- Embed the shared bilingual knowledge base v1.0.0 in both standalone decoders. Browse it offline in the web view or with --knowledge-base and optional --json. Verify registry consistency before release.

## [2.37.0] — 2026-12-22

- Add per-token timelines with UTC, optional local time, intervals and collection-time comparisons in the web decoder and CLI (--timeline). Flag future dates and boundary values.

## [2.36.0] — 2026-12-22

- Show interpretation confidence, evidence and sources in the full web view and with --confidence for a single URL in the CLI. Report parsing coverage separately. Redacted CLI output includes only coverage and counts by level for this assessment.

## [2.35.0] — 2026-12-22

- Align parser warnings and URL port checks. Show diagnostic codes in the full web view and with --diagnostics for a single URL in the CLI. Detect repeated fields, Base64URL anomalies and trailer conflicts.

## [2.34.1] — 2026-12-22

- Add a synthetic regression corpus and compare Python and browser results against expected outcomes.

## [2.34.0] — 2026-12-22

- Step history shows the local date, time and time zone of each change. Undo, redo and navigation preserve the original timestamp. Older entries without a timestamp are marked as unavailable.

## [2.33.0] — 2026-12-22

- Browse every retained movement step state and jump to any of them. The history highlights the current state and shows all six values and changes.

## [2.32.0] — 2026-12-22

- Preview the next Undo and Redo in the movement step panel. Each hint lists the affected mode, list and current → resulting step, including multi-list resets.

## [2.31.0] — 2026-12-22

- The Undo and Redo buttons in the Alt+PageUp and Alt+PageDown panel show how many actions are available, including after reloading the page.

## [2.30.0] — 2026-12-22

- Clear undo and redo history for all six Alt+PageUp and Alt+PageDown steps without changing current values. The browser asks for confirmation before deleting the history.

## [2.29.0] — 2026-12-22

- The browser remembers up to 100 undo and redo actions for the six Alt+PageUp and Alt+PageDown steps across sessions, including resets.

## [2.28.0] — 2026-12-22

- Undo and redo changes to all six movement steps from the shared panel. Each reset counts as one action, even when it affects several steps.

## [2.27.0] — 2026-12-22

- Each of the six Alt+PageUp and Alt+PageDown settings has its own Reset button. It restores the step to 5 for that list and mode only.

## [2.26.0] — 2026-12-22

- Reset the three Alt+PageUp and Alt+PageDown steps for export or profile merging independently. The existing reset for all six steps remains available.

## [2.25.0] — 2026-12-22

- Manage all six Alt+PageUp and Alt+PageDown steps in one panel. Reset all six to 5 without changing profiles, selections or order.

## [2.24.0] — 2026-12-22

- Export and profile merging now have separate Alt+PageUp and Alt+PageDown steps for table fields, report fields and ZIP formats. Both modes inherit your existing steps.

## [2.23.0] — 2026-12-22

- Set and save separate Alt+PageUp and Alt+PageDown steps for table fields, report fields and ZIP formats. Table and report fields inherit the previous field step. The ZIP step stays unchanged.

## [2.22.0] — 2026-12-22

- Set separate Alt+PageUp and Alt+PageDown steps for fields and ZIP formats. The browser remembers both for export and profile merges. An existing shared step initializes both settings.

## [2.21.0] — 2026-12-22

- The browser remembers the Alt+PageUp and Alt+PageDown step across sessions, separately from export profiles. If storage is unavailable, a message explains that the change is temporary.

## [2.20.0] — 2026-12-22

- Choose how many positions Alt+PageUp and Alt+PageDown move a field or ZIP format. All export and profile merge lists share the step until reload. The default is 5.

## [2.19.0] — 2026-12-22

- Alt+PageUp and Alt+PageDown move a checked field or ZIP format up or down five positions during export and profile merges. Moves stop at the list boundaries and undo in one step.

## [2.18.0] — 2026-12-22

- Use Alt+Home or Alt+End to move a checked field or ZIP format to the top or bottom during export and profile merges. Each move takes one undo step.

## [2.17.0] — 2026-12-22

- Press Alt+↑ or Alt+↓ to move a checked field or ZIP format one position during export or profile merging. Focus follows the item.

## [2.16.0] — 2026-12-22

- Use Ctrl/Cmd+Z and Ctrl/Cmd+Shift+Z to undo and redo selection and order changes in the focused field or ZIP format list during export and profile merges.

## [2.15.0] — 2026-12-22

- Undo and redo checkbox changes as well as reordering in browser exports and profile merges. Selecting or clearing an entire list counts as one action.

## [2.14.0] — 2026-12-22

- Undo and redo field and ZIP format reordering in browser exports and profile merges. The site shows the ten latest releases by default. Expand the earlier releases to read the full history.

## [2.13.0] — 2026-12-22

- Restore default field and ZIP format order without changing the selection. Use **Reset order** in the browser, `--reset-order LIST` or `--reset-order all` for CLI exports, and `--merge-order NAME LIST default` during import.

## [2.12.0] — 2026-12-22

- Use `--order LIST ORDER` during ordinary CLI exports to reorder selected fields, redacted report fields and ZIP formats without changing the selection. Existing commands and profile files keep their previous behavior.

## [2.11.0] — 2026-12-22

- Reorder selected export fields, redacted report fields and ZIP formats directly in the browser with the ⠿ handle or ↑ and ↓ buttons. Previews, downloads and newly saved profiles use the chosen order.

## [2.10.0] — 2026-12-22

- Drag selected fields and ZIP formats by the ⠿ handle in the browser when merging profiles. Mouse and touch gestures show the insertion point and scroll long lists. The ↑ and ↓ buttons remain available.

## [2.9.0] — 2026-12-22

- Reorder selected fields, redacted report fields and ZIP formats when merging profiles. Use the arrow buttons or `--merge-order NAME LIST ORDER`. Preserve the chosen order when applying a profile and generating reports.

## [2.8.0] — 2026-12-22

- Choose individual fields, redacted report fields and ZIP formats from either profile during a merge. In the CLI, pass comma-separated items or `none` to `--merge-setting` and preview the result with `--compare`.

## [2.7.0] — 2026-12-21

- Merge matching profiles in the browser and CLI. Choose saved or incoming values for individual settings, including each filter. The CLI accepts `merge` and repeatable `--merge-setting NAME KEY SOURCE`.

## [2.6.0] — 2026-12-21

- Compare saved and incoming settings and choose an action per matching profile in the browser and CLI. Use `--compare` for a read-only preview and repeat `--conflict NAME ACTION` to override the default.

## [2.5.0] — 2026-12-21

- Choose which named profiles to export or import. Preview conflicts in the browser or repeat `--select-profile` in the CLI. Use `--on-conflict` to skip, keep both, replace with confirmation or abort.

## [2.4.0] — 2026-12-21

- Transfer all named profiles between the web app and CLI in one JSON file with `--export-profiles` and `--import-profiles`. Import validates the whole collection and asks before replacing matching names.

## [2.3.0] — 2026-12-21

- Manage local named CLI profiles with `--save-named-profile`, `--list-profiles`, `--use-profile`, `--rename-profile` and `--delete-profile`. Replacement and deletion require confirmation. Transfer settings to and from the browser using JSON.

## [2.2.0] — 2026-12-21

- Save named export profiles in this browser, apply them, rename them or delete them. Screenshot mode masks saved names. JSON files remain available when local storage is blocked.

## [2.1.0] — 2026-12-21

- Save web-compatible v2 profiles with `--save-profile` and load v1 or v2 with `--profile` or `--load-profile`. CLI options override saved settings. Redacted tables and visual reports can use separate field selections.

## [2.0.0] — 2026-12-21

- Breaking change. All formats now default to full data, including PNG, PDF, ZIP and mixed exports. Check Redact exports or add `--redacted` for summaries. Custom fields apply across confidential formats. Profiles remember redaction. Screenshot mode always enforces it.

## [1.29.0] — 2026-12-21

- Save and load web export profiles as local JSON files. Profiles restore formats, fields and filters with redaction enabled. They exclude input and results.

## [1.28.0] — 2026-12-21

- The Python CLI can now bundle JSON, CSV, Markdown, searchable PDF and PNG in a single redacted ZIP with `--zip-formats`. All entries share the selected fields, filters and pages.

## [1.27.0] — 2026-12-21

- Choose any combination of PNG, PDF, JSON, CSV and Markdown in the web ZIP. Every file is redacted and uses the same filters, report fields and checked pages. PNG remains the default.

## [1.26.0] — 2026-12-21

- Export multiple CLI formats in one pass with a comma-separated list or repeated `--format` options. All files share the same filters and fields. Including PNG, PDF or ZIP redacts the entire set.

## [1.25.0] — 2026-12-21

- Export always-redacted OSINTech PNGs, searchable PDFs and ZIP archives of PNGs from the standalone Python CLI. Both languages support field selection, result filters, ranges and odd/even pages without additional runtime dependencies.

## [1.24.0] — 2026-12-21

- Filter Python CLI reports with `--result`, `--platform` and `--token-format`. Both languages preserve machine-readable schemas, redaction, original row numbers and input-wide exit status.

## [1.23.0] — 2026-12-21

- Filter web results and exports by errors, warnings, recognition, platform and token format. Select odd or even pages of the filtered report for PDF and ZIP.

## [1.22.0] — 2026-12-21

- Choose PDF and ZIP pages by entering ranges such as 1–3, 5, 7–10. Ranges and checkboxes stay in sync. Invalid entries prevent downloads and repeated pages appear only once.

## [1.21.0] — 2026-12-21

- Select batch pages in the preview for searchable PDF and PNG ZIP downloads. Original page numbers and order are preserved. Individual PNG downloads still use the displayed page.

## [1.20.0] — 2026-12-21

- Preview redacted PNG and PDF pages locally on the website and in the standalone HTML. The preview follows field, page and language changes and supports actual-size viewing.

## [1.19.0] — 2026-12-21

- Choose which of the five redacted summary fields to show on PNG cards, ZIP pages and searchable PDFs. This selection is independent of JSON, CSV and Markdown exports.

## [1.18.0] — 2026-12-21

- Select, copy and search English or Russian text in new PDF reports. Only visible redacted labels and values are included. The OSINTech layout is unchanged.

## [1.17.0] — 2026-12-21

- Download all redacted OSINTech report pages as one PDF in the interface language. Both the website and the standalone HTML generate the file locally.

## [1.16.0] — 2026-12-21

- Download all redacted OSINTech PNG pages in one ZIP from the website or standalone HTML. The archive is built locally in the selected language with page progress and neutral file names.

## [1.15.0] — 2026-12-21

- Save a redacted OSINTech PNG locally from the site or standalone HTML. Export a single result card or choose a batch page of up to 20 rows. Both languages are supported.

## [1.14.0] — 2026-12-21

- Add Screenshot mode to the website and standalone HTML in English and Russian. Hide input, show structural summaries only, enforce redacted exports and ask before revealing original data.

## [1.13.0] — 2026-12-21

- Choose web export fields for JSON, CSV and Markdown in both languages. Keep standard reports unchanged and restrict redacted selections to the five CLI summary fields.

## [1.12.0] — 2026-12-21

- Select English or Russian with `--lang en` or `--lang ru` for CLI help, prompts, text reports, warnings and errors. English remains the default. JSON, CSV, Markdown and exit codes retain their existing contracts.

## [1.11.0] — 2026-12-21

- Localize the website and documentation. Switch guides, controls, attribution and release history between English and Russian. Add bilingual project manuals and release notes.

## [1.10.0] — 2026-12-21

- Export web results as CSV and Markdown. Copy or download one row per token or invalid URL. Apply redaction before formatting and protect spreadsheet cells.

## [1.9.0] — 2026-12-21

- Decode multiple URLs in the browser. Paste lists or open UTF-8 TXT/CSV locally. Inspect ordered records and export redacted batch JSON.
- Restore the missing comparison link for 1.8.2.

## [1.8.2] — 2026-12-21

- Add the OSINTech support button to the website and README and validate the local artwork before deployment.

## [1.8.1] — 2026-12-21

- Deploy via the protected main branch. Bind Pages to the tested release commit and retain the existing environment rules.

## [1.8.0] — 2026-12-21

- Publish the OSINTech site on GitHub Pages. Compare release downloads, deploy the public build and run live smoke tests. Document rollback by tag.

## [1.7.1] — 2026-12-21

- Test the public site before deployment. Exercise both themes, keyboard focus, zoom, offline processing and private downloads in CI.

## [1.7.0] — 2026-12-21

- Add an offline guide and release history. Generate version links from the changelog and document sample bytes, CLI usage and report privacy.

## [1.6.1] — 2026-12-21

- Check offline decoder parity. Verify shared code and restrict network access. Clear local data when leaving the page.

## [1.6.0] — 2026-12-21

- Put the decoder on the OSINTech homepage. Add a responsive workspace, synthetic example, navigation and versioned downloads.

## [1.5.1] — 2026-12-21

- Preserve annotated tag objects in Actions. Check out explicit tag refs and allow recovery of the first two releases.

## [1.5.0] — 2026-12-21

- Add the OSINTech site layout. Bundle verified light and dark marks and responsive styles for the static build.

## [1.4.0] — 2026-12-21

- Automate GitHub Releases. Verify annotated tags and publish standalone downloads, release notes and SHA-256 checksums.

## [1.3.0] — 2026-12-21

- Explain decoded byte ranges. Add English and Russian HTML controls, localized warnings and timestamp calculations.

## [1.2.0] — 2026-12-21

- Add CLI batch analysis. Read TXT or CSV and select fields for JSON, CSV and Markdown with UTC analysis metadata.

## [1.1.0] — 2026-12-21

- Protect report exports. Add redacted summaries, private CLI saves, export warnings and automated publication checks.

## [1.0.6] — 2026-12-21

- Expand [TODO.md](TODO.md) into a roadmap for privacy safeguards, decoder features, release automation and the OSINTech GitHub Pages site.

## [1.0.5] — 2026-12-21

- Add an Unreleased section and links to compare consecutive versions.

## [1.0.4] — 2026-12-17

- Describe authorized use, limits on identity and account attribution, and independence from Meta in the guide and both standalone tools.

## [1.0.3] — 2026-12-17

- Record six deferred privacy and publication tasks in [TODO.md](TODO.md). Export and storage behavior is unchanged.

## [1.0.2] — 2026-12-17

- Replace the published click sample with synthetic bytes in the CLI, HTML and worked example. Update timestamp and placeholder expectations.

## [1.0.1] — 2026-12-17

- Bundle Apache 2.0 and NOTICE in both downloads, pin the Unfurl reference and add offline license display.

## [1.0.0] — 2026-12-17

- Record the existing v1.0 HTML and Python decoders as the initial versioned release. No change to the decoding format.

[Unreleased]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.44.0...main
[2.44.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.43.0...v2.44.0
[2.43.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.42.0...v2.43.0
[2.42.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.41.0...v2.42.0
[2.41.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.40.0...v2.41.0
[2.40.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.39.0...v2.40.0
[2.39.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.38.0...v2.39.0
[2.38.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.37.0...v2.38.0
[2.37.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.36.0...v2.37.0
[2.36.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.35.0...v2.36.0
[2.35.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.34.1...v2.35.0
[2.34.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.34.0...v2.34.1
[2.34.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.33.0...v2.34.0
[2.33.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.32.0...v2.33.0
[2.32.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.31.0...v2.32.0
[2.31.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.30.0...v2.31.0
[2.30.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.29.0...v2.30.0
[2.29.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.28.0...v2.29.0
[2.28.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.27.0...v2.28.0
[2.27.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.26.0...v2.27.0
[2.26.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.25.0...v2.26.0
[2.25.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.24.0...v2.25.0
[2.24.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.23.0...v2.24.0
[2.23.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.22.0...v2.23.0
[2.22.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.21.0...v2.22.0
[2.21.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.20.0...v2.21.0
[2.20.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.19.0...v2.20.0
[2.19.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.18.0...v2.19.0
[2.18.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.17.0...v2.18.0
[2.17.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.16.0...v2.17.0
[2.16.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.15.0...v2.16.0
[2.15.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.14.0...v2.15.0
[2.14.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.13.0...v2.14.0
[2.13.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.12.0...v2.13.0
[2.12.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.10.0...v2.11.0
[2.10.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.29.0...v2.0.0
[1.29.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.28.0...v1.29.0
[1.28.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.27.0...v1.28.0
[1.27.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.26.0...v1.27.0
[1.26.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.25.0...v1.26.0
[1.25.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.22.0...v1.23.0
[1.22.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.6...v1.1.0
[1.0.6]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/bormaxi8080/fbclid-decoder/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/bormaxi8080/fbclid-decoder/tree/v1.0.0
