# FBCLID Decoder roadmap

**English** · [Русский](TODO.ru.md)

**Privacy warning.** Full exports can retain complete URLs, click tokens and other sensitive fields. Review results before sharing them.

Checked items track implemented features and automated checks. Each publication runs the release checks and the deployed site has a separate smoke test.

## Decoder accuracy roadmap

Order of work — 1 + 11 → 2 → 3 → 5 → 4 → 6 → 7 → 8 → 9 → 10.

- [x] 1. P0 — Align Python and JS validation, Base64URL checks, duplicate fields, conflicting headers and trailers, unknown and incomplete data. Share diagnostic codes.
- [x] 2. P0 — Rate interpretations as confirmed, high, medium, low or unknown. Show sources and evidence separately from structural validity and completeness.
- [x] 3. P0 — Check time plausibility, future dates and intervals against collection time. Build a UTC timeline with optional local time and explicit unknowns.
- [x] 4. P1 — Compare unknown byte ranges by offset, bytes and frequency. Export experimental JSON without guessing meanings.
- [x] 5. P1 — Version a shared offline RU/EN registry of fields, formats, platforms, apps and times with sources, evidence, sensitivity and review dates.
- [x] 6. P1 — Recheck 17 app IDs and expand coverage. Separate app metadata from token platform and avoid device attribution.
- [x] 7. P1 — Group duplicates, URLs, overlapping time ranges and shared brid, adid or app_id values without inferring identities.
- [x] 8. P1 — Prioritize anomalies in sizes, times, combinations, versions and AEM without claiming tampering.
- [x] 9. P2 — Extract URL context offline from text, nested redirects, HTML, encoded values and UTM. Preserve original and normalized inputs.
- [x] 10. P2 — Add reproducible DFIR packages with hashes, provenance, metadata and transformation logs.
- [x] 11. P0 — Maintain synthetic cases with expected results and measure coverage, partial parses, errors, false recognition and Python/JS parity.

Run `python3 -B -m tests.test_corpus` with Node.js. Metrics describe only the synthetic cases. Keep authorized real samples outside the repository.

## Stages 12–23. Accuracy, format research and DFIR

All stages below are planned. Version numbers are tentative. Stages 12 and 13 can run in parallel. Stages 14, 16 and 19 require authorized real samples and independent reference data.

**Priorities** — P0 affects reliability, P1 extends analysis, P2 adds research and practical capabilities, P3 covers integrations and automation.

### I. Accuracy validation

- [ ] 12. P0 — **Resolve parsing ambiguities** (2.45.0). Check every possible `_aem_` boundary and the possibility of no suffix. Compare fields, trailer length and version. Report multiple valid interpretations explicitly. Generate tests for truncated and damaged tokens and repeated URL parameters.
  - Acceptance — an embedded `_aem_` sequence in Base64URL data no longer causes false truncation. Python and JavaScript agree and existing tests pass.
- [ ] 13. P0 — **Build a local corpus of real samples** (2.46.0). Deduplicate samples and record source, acquisition context, platform, period and format. Separate research and held-out sets. Keep originals outside the public repository.
  - Acceptance — compare two versions on the same held-out set by recognition, complete and partial parsing, unknown field and regression rates. Measure false positives, platform accuracy and timestamp error where independent labels exist.
- [ ] 14. P0 — **Validate timestamps experimentally** (2.47.0). Check the epoch and all 15 fields, including `clck`, against independently recorded events. Distinguish link generation, copying, forwarding, opening and reuse. Compare intervals, platforms and periods.
  - Acceptance — report deviations, sample sizes and limitations for verified events. Leave the meaning of unconfirmed timestamps unknown.

### II. Format research

- [ ] 15. P0 — **Investigate parsing beyond unknown fields** (2.48.0). In a separate experimental mode, test possible lengths and boundaries, look for subsequent known fields and align shifted repeating structures. Compare alternatives on independent samples and keep hypotheses separate from the primary result.
  - Acceptance — measure recovery rates for subsequent fields and false match rates on samples with synthetic insertions.
- [ ] 16. P1 — **Test field interpretations** (2.49.0). Start with the stability and scope of `brid`, possible links between `adid` and ads, and keys in `srtc`. Then examine `extn`, `pdof`, `tsaf`, followed by `afdk`, `fdid`, `usrm`.
  - Acceptance — experiments are reproducible. Knowledge base updates document conditions, sample counts, exceptions, evidence and confidence.
- [ ] 17. P1 — **Identify new token generations** (2.50.0). Group unfamiliar headers and trailer versions by lengths, field order and recurrence. Track the emergence and evolution of structures across periods in the local corpus. Export candidate descriptions.
  - Acceptance — an unseen structure forms its own group and retains candidate status until validated.

### III. Correlation, statistics and URL provenance

- [ ] 18. P1 — **Correlate links and events across sources** (2.51.0). Identify link redistribution, UTM changes and shared destinations with different FBCLIDs. Support configurable time windows, account for value prevalence and distinguish exact matches from indirect associations in an interactive graph.
  - Acceptance — every edge shows its source records, evidence and match frequency. The graph makes no attribution to a person.
- [ ] 19. P1 — **Calibrate confidence and anomaly assessments** (2.52.0). Measure field, combination and warning frequencies and distributions of values, token sizes and intervals. Compare periods and validate confidence levels on held-out samples.
  - Acceptance — every numerical estimate includes sample size, method and scope. Withhold estimates when data is insufficient. Rarity alone does not establish tampering.
- [ ] 20. P2 — **Extend URL provenance analysis** (2.53.0). Parse parameters of `l.facebook.com` and `l.instagram.com`, JSON, JSONL, escaped JavaScript strings without execution, Markdown, XML and message exports. Resolve relative links when a base URL is known. Document the evidence available for `igsh`, `igshid`, `mibextid`, `gclid`, `msclkid` and `ttclid`.
  - Acceptance — a transformation tree traces each token back to its exact position in the original document.

### IV. Forensic artifacts and integrations

- [ ] 21. P2 — **Import forensic artifacts read-only** (2.54.0). Support supplied copies of Chrome, Chromium and Edge History, Firefox `places.sqlite`, Safari `History.db`, HAR, Apache and Nginx logs, JSON/HTML message exports, EML, JSONL and CSV.
  - Acceptance — extraction from fixtures is reproducible and records source, hash, table or section, record, original and UTC times, URL, decoded result and difference from token time.
- [ ] 22. P2 — **Enable independent DFIR verification and replay** (2.55.0). Plan `--replay-dfir` and `--compare-dfir`, field-level comparisons across versions, versioned schemas, knowledge base snapshots, custody and processing logs, detached signatures using standard tools and in-browser package verification.
  - Acceptance — another examiner can replay a full package and trace each discrepancy to a field or a change in settings, rules or version.
- [ ] 23. P3 — **Integrate with analysis tools** (2.56.0). Add large-file streaming, JSONL, SQLite, Parquet, GraphML and GEXF. Provide exports for Gephi, Maltego and Timesketch and document the Python API and automated workflows.
  - Acceptance — a reference dataset passes through an automated workflow and imports into the target tools. Streaming works without loading the whole input file into memory.

### Requirements for stages 12–23

- Maintain Russian and English, CLI and JSON schema compatibility, and Python/JavaScript parity where technically feasible.
- Process data locally without mandatory network access. Retain full data by default and support explicit redaction.
- Separate observations, calculations and hypotheses. Update the knowledge base when new interpretations are confirmed.
- For each implemented stage, add regression tests and update VERSION, CHANGELOG, TODO and documentation. Publish a separate commit and tag, push to GitHub and verify publication.

## 1.1.0 — Privacy and release checks

### Reports

- [x] Design a redacted export mode for both the offline HTML page and the CLI.
- [x] Exclude the source URL and complete token from all redacted output, including nested fields, errors and equivalent raw representations.
- [x] Warn before copying or saving a full report, so users can avoid accidental disclosure.
- [x] Limit access to saved reports where the platform permits it. Document browser download limitations.
- [x] Test both tools with synthetic URLs and tokens. Check that redacted reports omit the original values and their encoded forms, including on failure.

### Repository and CI

- [x] Expand Git exclusions for user reports beyond the existing filename patterns and export directory. Account for custom output paths.
- [x] Add an automated pre-publication check for sensitive or captured identifiers in examples, documentation and fixtures.
- [x] Run the Python and Node.js regression suite in GitHub Actions. Check that VERSION, the HTML version and the latest numbered CHANGELOG entry agree. Validate release tags against VERSION on tag builds.
- [x] Test the publication check with a deliberately flagged synthetic fixture and verify that it blocks publication without printing the identifier.

## 1.2.0 — Batch analysis and exports

- [x] Accept TXT and CSV input. Preserve input order and report errors per row so a malformed URL does not stop the batch.
- [x] Offer field selection for JSON, CSV and Markdown. Apply the 1.1.0 privacy rules to every format and test single and batch exports.
- [x] Include decoder version, analysis time in UTC and the basis for each interpretation in reports. Distinguish parsed values from inferences. Preserve the existing CLI output by default.

## 1.3.0 — Interpretation and localization

- [x] Show the token structure with byte ranges, field descriptions, timestamp reconstruction and unknown data. Explain why decoded fields cannot establish identity or prove a click.
- [x] Provide English and Russian interface text, including errors and privacy warnings. Keep machine-readable field names stable.

## 1.4.0 — Release automation

- [x] Build GitHub Releases from annotated version tags after the test and privacy checks pass. Use the matching CHANGELOG entry for release notes.
- [x] Attach standalone HTML and Python files with SHA-256 checksums. Verify both downloads offline. Site links are tracked in step 4 below.

- [x] Fetch annotated tag objects explicitly for release builds and support recovery of interrupted publications.

## GitHub Pages — OSINTech / FBCLID Decoder

Site: https://bormaxi8080.github.io/fbclid-decoder/

### 1. Brand and layout

- [x] Sketch desktop and mobile layouts using [osintech-brand](https://github.com/bormaxi8080/osintech-brand) 1.16.0 as the baseline. Bundle only approved public assets and styles locally.
- [x] Load design-system/tokens.css before design-system/responsive.css. Use os-kit, the matching light and dark logo variants, system fonts and monospace data fields.

### 2. Home and navigation

- [x] Put the decoder on the home page with a short purpose statement, current version, offline downloads and a synthetic example. Provide direct links to documentation, privacy and release history.

### 3. Local decoding

- [x] Share decoding logic with the standalone HTML file. Verify identical results on the same synthetic inputs and preserve single-file offline use.
- [x] Keep input and results in memory. Do not put them in page URLs, browser storage or network requests. Avoid analytics, external fonts and third-party CDNs.

### 4. Documentation and downloads

- [x] Explain the format, timestamps and limitations using interactive synthetic examples. Cover CLI usage, authorized use, report privacy, OSINTech attribution, sources and licensing.
- [x] Generate version and history from VERSION and CHANGELOG.md. Link both standalone release assets and checksums at the matching tag.

### 5. Pre-launch checks

- [x] Run the 1.1.0 checks on the generated site. Inspect network traffic and storage during decoding, error handling and export. Verify the decoder works after disconnecting.
- [x] Test both themes, keyboard focus, 44 px touch targets, long URLs and 200% zoom on mobile and desktop. Check all links under /fbclid-decoder/.

### 6. Deployment

- [x] Build and deploy the static site through GitHub Actions from a tested release tag. Publish only the generated public files.
- [x] Verify the live version, synthetic example and downloads. Document how to redeploy the previous release without moving a tag.
- [x] Deploy through the protected main branch after a successful release. Match the annotated tag to the tested commit.

## Web batches and bilingual documentation

- [x] 1.9.0 — Parse pasted lists and local UTF-8 TXT/CSV, preserving record order and row errors.
- [x] 1.10.0 — Offer CSV and Markdown alongside JSON for full and redacted web exports.
- [x] 1.11.0 — Localize the full website and documentation in English and Russian.
- [x] 1.12.0 — Localize the Python CLI in English and Russian and verify that language selection preserves machine-readable output.
- [x] 1.13.0 — Add field selection to online and offline exports and verify redaction, both languages and parity with Python CLI rows.
- [x] 1.14.0 — Hide sensitive on-screen input and results for screenshots, including batch rows, errors and language changes.
- [x] 1.15.0 — Add bilingual OSINTech PNG summaries for single results and batches. Check that private input and text export options cannot affect the image.
- [x] 1.16.0 — Export every redacted PNG page in one offline ZIP. Verify page order, checksums, both languages, cancellation and parity with individual downloads.
- [x] 1.17.0 — Export all redacted pages in one PDF. Check page order, both languages, cancellation and independence from sensitive input.
- [x] 1.18.0 — Make PDF text selectable and searchable. Verify that copied text matches the redacted content in both languages.
- [x] 1.19.0 — Add bilingual field selection for PNG, PDF and ZIP. Check all field combinations, redaction and the PDF text layer.
- [x] 1.20.0 — Preview the selected fields in PNG and PDF before downloading. Verify redaction, page navigation, zoom and both languages.
- [x] 1.21.0 — Add bilingual PDF and ZIP page selection. Verify nonconsecutive pages, redaction, filenames and cancellation.
- [x] 1.22.0 — Support page ranges in the preview. Verify overlaps, invalid input, redaction and the order of PDF and ZIP pages in both languages.
- [x] 1.23.0 — Add bilingual web filters and odd/even page selection. Verify mixed results, redaction, page numbering and empty selections.
- [x] 1.24.0 — Match web report filters in the Python CLI. Test both languages, mixed URLs, no matches and redacted JSON, CSV and Markdown.
- [x] 1.25.0 — Add standalone visual CLI exports and test both languages, all field combinations, redaction, searchable text, page selection and file safety.
- [x] 1.26.0 — Support multi-format CLI exports. Check both languages, shared rows, page selection, redaction, output names and error handling.
- [x] 1.27.0 — Add multi-format ZIP downloads to the web interface and test redaction, selected fields, filters and page ranges in both languages.
- [x] 1.28.0 — Add multi-format ZIP archives to the CLI and verify both languages, page selection, redaction, fields and filters.
- [x] 1.29.0 — Add portable web export profiles and test both languages, privacy controls, invalid files and loading before or after decoding.
- [x] 2.0.0 — Implement full, field-selectable and redacted exports in both interfaces. Test confidential previews, ZIP, PDF, filters, profiles, continuation pages and both languages.
- [x] 2.1.0 — Exchange export profiles between the CLI and web app. Verify both languages, overrides, legacy profiles, redaction, field selection, filters and output safety.
- [x] 2.2.0 — Add a local profile manager and test persistence, privacy, conflicts, deletion, storage errors and both languages.
- [x] 2.3.0 — Add a bilingual named profile manager to the CLI. Test persistence, confirmation, file exchange, redaction, overrides and failed writes.
- [x] 2.4.0 — Add bulk JSON profile transfer to both interfaces. Test round trips, conflicts, invalid files, storage errors and both languages.
- [x] 2.5.0 — Support selective profile transfers and matching-name policies in both interfaces. Test collisions, partial selections, long names, cancellation and both languages.
- [x] 2.6.0 — Compare profile settings and resolve individual conflicts. Test mixed actions, cancellation, read-only previews and both languages.
- [x] 2.7.0 — Merge profile settings individually. Test both languages, previews, cancellation, legacy redaction and independent filters.
- [x] 2.8.0 — Support merging individual list items. Test mixed sources, empty lists, invalid choices, language switching and previews.
- [x] 2.9.0 — Reorder merged lists in both interfaces. Verify previews, validation, profile round trips, report columns and ZIP entry order.
- [x] 2.10.0 — Support drag reordering during profile merges. Test all three lists, cancellation, arrow buttons, language changes and saved order.
- [x] 2.11.0 — Share drag and arrow controls between ordinary exports and profile merges. Check preview updates, redaction, keyboard controls, page selection, ZIP order and profile persistence.
- [x] 2.12.0 — Reorder CLI exports independently of profile imports. Check both languages, saved and temporary orders, ZIP contents, redaction and invalid requests.
- [x] 2.13.0 — Reset list order in exports and profile merges. Test subsets, redaction, previews, ZIP members, profiles and both languages.
- [x] 2.14.0 — Add independent undo and redo to export and merge lists. Check language changes, history boundaries and the expandable release history.
- [x] 2.15.0 — Track selection and order together per list. Test bulk changes, mixed edits, redaction, previews, language switches and profile merges.
- [x] 2.16.0 — Add keyboard undo and redo to export and merge lists. Test focus, modifiers and Russian keyboard input.
- [x] 2.17.0 — Support Alt+↑ and Alt+↓ in export and merge lists. Test focus, list boundaries and undo.
- [x] 2.18.0 — Add Alt+Home and Alt+End to export and merge lists. Test focus, boundaries and single-step undo.
- [x] 2.19.0 — Add five-position keyboard moves to export and merge lists. Test focus, short lists, undo and redo.
- [x] 2.20.0 — Add a shared keyboard step selector and test custom moves, language changes, boundaries and undo.
- [x] 2.21.0 — Persist the keyboard step locally. Test reloads, invalid values, blocked storage and profile isolation.
- [x] 2.22.0 — Separate field and ZIP steps. Test migration, reloads, independent resets and storage failures.
- [x] 2.23.0 — Separate table, report and ZIP steps for exports and profile merges. Test migration, keyboard moves, reloads and independent resets.
- [x] 2.24.0 — Store six independent keyboard steps. Test migration, mode isolation, reloads and resets.
- [x] 2.25.0 — Add a shared step settings panel. Test synchronization, reset, storage errors and both languages.
- [x] 2.26.0 — Add separate export and merge resets. Test independent storage, inherited values, blocked storage and both languages.
- [x] 2.27.0 — Add individual reset buttons for all six steps. Test independent storage, accessible names, synchronization and both languages.
- [x] 2.28.0 — Track movement step edits and resets separately from list order. Test persistence, language changes, shortcuts and redo after undo.
- [x] 2.29.0 — Persist and validate movement step history. Test undo and redo after reload, resets, history limits and storage failures.
- [x] 2.30.0 — Add a step history clear button. Test cancellation, removal, storage failures and retained settings after reload.
- [x] 2.31.0 — Show undo and redo counts for movement steps. Test resets, history limits, reloads, language changes and clearing.
- [x] 2.32.0 — Show localized previews for the next step undo and redo. Test grouped resets, reloads, language switches and clearing history.
- [x] 2.33.0 — Add a chronological step history with direct navigation. Test the 100-action limit, reloads, branching and both languages.
- [x] 2.34.0 — Timestamp step changes and resets. Test older histories, navigation, truncation, reloads and both locales.
- [x] 2.34.1 — Add a synthetic regression corpus and compare Python and browser results against expected outcomes.
- [x] 2.35.0 — Align parser warnings and URL port checks. Show diagnostic codes in the full web view and with --diagnostics for a single URL in the CLI. Detect repeated fields, Base64URL anomalies and trailer conflicts.
- [x] 2.36.0 — Show interpretation confidence, evidence and sources in the full web view and with --confidence for a single URL in the CLI. Report parsing coverage separately. Redacted CLI output includes only coverage and counts by level for this assessment.
- [x] 2.37.0 — Add per-token timelines with UTC, optional local time, intervals and collection-time comparisons in the web decoder and CLI (--timeline). Flag future dates and boundary values.
- [x] 2.38.0 — Embed the shared bilingual knowledge base v1.0.0 in both standalone decoders. Browse it offline in the web view or with --knowledge-base and optional --json. Verify registry consistency before release.
- [x] 2.39.0 — Compare unknown byte remainders in filtered web and CLI results (--inspect-unknown). Show offsets, frequencies, exact duplicates, shared ranges and consecutive patterns. Export separate experimental JSON with optional redaction.
- [x] 2.40.0 — Verify all 17 original application IDs against Meta Graph API and add five entries in registry v1.1.0. Check the dated snapshot offline and show token platform separately from registered application names.
- [x] 2.41.0 — Find duplicate links and tokens, shared brid, adid and app_id values and overlapping UTC ranges in the web view and CLI (--correlate). Add filtered JSON downloads and redacted aggregate counts.
- [x] 2.42.0 — Prioritize anomalies with 28 shared rules in knowledge base v1.2.0. Show automatic web counts and filtered text or JSON reports via --anomalies. Redacted reports retain aggregate counts.
- [x] 2.43.0 — Extract URL context from text, HTML, CSV and encoded nested links offline in the web decoder and CLI (--url-context). Preserve original and normalized links, parent relationships and repeated UTM values. Add filtered JSON and redacted summaries.
- [x] 2.44.0 — Build reproducible DFIR ZIP packages in the browser and CLI (--dfir). Include input bytes, provenance, decoder and knowledge versions, a URL report, transformation log and SHA-256 checksums. Support redacted summaries and offline verification with --verify-dfir.
