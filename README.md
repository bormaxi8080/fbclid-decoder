# FBCLID Decoder

**English** · [Русский](README.ru.md)

[![Buy Me a Coffee](site/assets/buy-me-a-coffee.svg)](https://buymeacoffee.com/osintech)

[Open the local-processing web app](https://bormaxi8080.github.io/fbclid-decoder/) · [Download offline tools](https://github.com/bormaxi8080/fbclid-decoder/releases/latest)

Offline Facebook and Instagram click identifier inspection toolkit for OSINT, digital forensics and incident response (DFIR), URL provenance analysis, and privacy research.

Two standalone implementations are provided: a browser-based HTML/JavaScript interface and a Python command-line utility with an importable decoding API. Neither implementation requires a Meta account, API credentials, a remote service, or third-party runtime dependencies.

> **Research software:** the binary format is reverse-engineered, not an official Meta specification. Decoding a token does not authenticate it, identify a person, or prove that a particular user clicked a link.

## Contents

- [Intended use](#intended-use)
- [Quick start](#quick-start)
- [Background](#background)
- [Technical format](#technical-format)
- [Timestamp reconstruction](#timestamp-reconstruction)
- [Supported fields](#supported-fields)
- [Application IDs](#application-ids)
- [HTML implementation](#html-implementation)
- [Python implementation](#python-implementation)
- [Output schema](#output-schema)
- [Worked example](#worked-example)
- [Validation and error handling](#validation-and-error-handling)
- [OSINT and DFIR workflows](#osint-and-dfir-workflows)
- [Privacy and limitations](#privacy-and-limitations)
- [Testing and development](#testing-and-development)
- [Sources and attribution](#sources-and-attribution)
- [License](#license)

## Intended use

Use this offline tool for research, education or authorized digital forensics. Analyze only your own data or material you lawfully obtained and have permission to examine. Stay within the scope of your authorization and follow applicable law and platform terms.

Decoded fields cannot establish a person’s identity, account ownership or who clicked a link. This independent project has no affiliation with or endorsement from Meta, Facebook or Instagram.

Decoding runs locally on the supplied URL. It does not log in, call private APIs or retrieve account records. The software license does not authorize access to third-party data. See the [implementation roadmap](TODO.md) for privacy and release checks.

## Quick start

```text
fbclid-decoder/
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── NOTICE
├── README.md
├── README.ru.md
├── site/
├── tools/
├── TODO.md
├── VERSION
├── VERSIONING.md
├── fbclid_decoder_en.html
├── fbclid_decoder_en.py
└── tests/
    ├── __init__.py
    ├── js_decoder.cjs
    ├── test_cli.py
    ├── test_decoders.py
    ├── test_licenses.py
    ├── test_reports.py
    ├── ui.cjs
    └── site.cjs
```

| Implementation | Requirements | Usage |
| --- | --- | --- |
| HTML + JavaScript | Modern browser with JavaScript, BigInt and standard Web APIs | Open the HTML file locally |
| Python | Python 3.10 or newer | `python3 fbclid_decoder_en.py --example --json` |

No package installation is required. The HTML file contains its own CSS and JavaScript. Python uses only the standard library. The browser interface supports English and Russian. The Python CLI also supports both languages. English is the default.

## Background

`fbclid` is a query parameter associated with outbound links from Facebook and Instagram. A destination URL may look like this:

```text
https://example.com/article?fbclid=TOKEN
```

Click identifiers support attribution between interactions on Meta platforms and downstream website events. Meta's documented Conversions API also defines `fbc` and `fbp` customer-information parameters. These should not be assumed to be identical to the binary fields discussed here: the documented advertising interface and the reverse-engineered token serialization are separate layers.

The underlying research is Ryan Benson's [Decoding Facebook's fbclid](https://hindsig.ht/blog/decoding-facebook-fbclid/) (October 8, 2026), implemented upstream in [Unfurl](https://github.com/RyanDFIR/unfurl). Benson investigated approximately 50,000 captured URLs, including web archive material, and distinguished older opaque identifiers from newer identifiers carrying readable metadata.

This toolkit implements a bounded subset of that reverse-engineered format. It does not contact Meta, retrieve the destination webpage, follow redirects, or perform identity resolution.

## Technical format

### Generations

| Generation | Approximate observed period | Typical token length | Information available |
| --- | --- | --- | --- |
| Legacy | 2018–early 2024 | 61 characters | Platform marker; opaque binary data |
| Modern | From April 2024 | 100–190 characters | Optional named fields and opaque data |

These are observations from the research dataset, not mandatory length or date constraints. Old URLs can remain in circulation indefinitely. The implementation classifies tokens using recognized binary structure, not length alone.

### Container layout

```text
Token (text)
+--------+----------------------+-----------------------+
| Header | Base64URL payload    | Optional _aem_ suffix  |
+--------+----------------------+-----------------------+
   2 chars           |
                     v
Decoded payload (bytes)
+--------------------------+-----------------------------+
| Zero or more named fields| Marker, version, opaque data|
+--------------------------+-----------------------------+
```

Header mapping used by both parsers:

| Header | Platform inference |
| --- | --- |
| `Iw` | Facebook |
| `PA` | Instagram |

The header is excluded from Base64 decoding. Unknown headers are rejected by this implementation. The platform label is an inference about token generation, not necessarily the source of the particular URL copy under examination.

### Decoder diagnostics

The full web view shows diagnostic codes with localized explanations. For one URL use `python3 fbclid_decoder_en.py --example --diagnostics`. Add `--json` for a `diagnostic_codes` array per token or `--redacted` for a summary without raw values. The flag is independent of export profiles and is unavailable in tabular or batch mode.

Repeated fields retain all values. Nonzero unused Base64URL bits are flagged without rejecting previously readable data. Unknown or incomplete fields stop parsing at their first byte. The remaining bytes may include multiple fields and a trailer. These checks cannot verify authenticity.

### Anomalies by review priority

The web decoder automatically shows priority counts above the results. Expand the panel for the selected rows and download the separate JSON report. See **Anomaly rules** in the offline knowledge base for the full bilingual list. Review priorities are project heuristics. They do not measure confidence or establish tampering.

| Priority | What to review |
| --- | --- |
| High | Invalid URL, token too long, unknown prefix, invalid payload encoding, incomplete field, missing or incomplete trailer, conflicting platform and version. |
| Medium | Unknown field or version, extra bytes, invalid or unusual AEM, inconsistent repeated timestamps or IDs, multiple decimal app IDs, times after collection or analysis, future collection time. |
| Low | Noncanonical encoding, repeated fields or map keys, empty strings or maps, nondecimal app ID, boundary times, an aem key without a suffix or another delimiter in the suffix. These may be valid variations. |

```bash
python3 fbclid_decoder_en.py --example --anomalies
python3 fbclid_decoder_en.py --input urls.csv --anomalies --collected-at 2026-01-01T12:00:00Z --json -o anomalies.json
python3 fbclid_decoder_en.py --input urls.txt --anomalies --redacted --json
```

Use one URL or a TXT/CSV batch. Optional collection time follows the timeline syntax. All comparisons use UTC. The existing result, platform and format filters run first. Legacy warning counts, filters, exit status and normal exports do not change. The dedicated `--anomalies` mode accepts text or JSON without other analysis modes or column selection.

`fbclid-anomalies-v1` counts each rule once per result. `checked` includes input errors. `flagged` counts results with at least one finding. A future collection time appears once for the report. Full findings include priority, code, one-based row and token number and the first relevant field offset in bytes from zero when available. Missing positions are `null`. Redaction and protected screen mode keep totals only, without codes, positions or timestamps. Protected screen mode also clears the collection time.

### Interpretation confidence

Expand **Interpretation confidence** in the full web view. For one URL in the CLI, run
`python3 fbclid_decoder_en.py --example --confidence`. Add `--diagnostics` for structural issues or `--json` for language-independent codes. Existing exports and the default CLI output stay unchanged. Batch and tabular CLI exports do not accept this flag.

| Level | What the evidence supports |
| --- | --- |
| Confirmed | A direct observation or reproducible calculation, such as converting a number to UTC using the assumed epoch. |
| High | A prefix and trailer agree on the platform, or an app ID matches a local registry entry. Neither identifies a device. |
| Medium | A plausible interpretation, such as a click time inferred from `clck`, or a platform suggested only by the prefix. |
| Low | A tentative ad or browser association, or a platform inference contradicted by the trailer. |
| Unknown | No supported meaning, a missing registry entry or no basis to prioritize one repeated value. |

Levels are qualitative project rules, not probabilities. They cannot verify authenticity or identify a person. The field table and references below document the sources.
`structure_valid` checks the payload layout separately. `confidence.completeness` describes parsing coverage (`complete`, `partial`, `legacy_block` or `unavailable`). A malformed AEM suffix can reduce coverage even with a valid payload. `complete` does not imply that all meanings are known.
Each entry in `confidence.claims` gives a subject, level, evidence and source. Optional offsets are decimal byte positions of the enclosing field in the payload. Map indices start at zero. With `--redacted`, only completeness and counts by level remain in `confidence`. The protected web view hides the panel.

### Base64URL

The payload uses the URL-safe alphabet defined in RFC 4648, with omitted padding. The parser restores padding before decoding. The current implementation accepts unpadded tokens only, checks the alphabet and rejects impossible encoded lengths. Base64 is an encoding mechanism, not encryption.

Conceptually:

```python
import base64

header = token[:2]
payload, separator, suffix = token[2:].partition('_aem_')
raw = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))
```

This snippet illustrates the transformation only; use the provided decoder for input validation and bounded binary parsing.

### Field encoding

Each supported field begins with a four-byte ASCII name. Its name determines how subsequent bytes are interpreted. This is not a generic self-describing TLV format: there is no universal length field that would allow an unknown field to be safely skipped.

| Type | Representation in this toolkit |
| --- | --- |
| `timestamp` | Four-byte unsigned big-endian integer, interpreted using the experimental epoch |
| `u8` | One unsigned byte |
| `u32` | Four-byte unsigned big-endian integer |
| `u64` | Eight-byte unsigned big-endian integer; exported as a decimal string |
| `string` | One-byte length followed by that many bytes |
| `map` | Repeated length-prefixed key/value pairs, terminated by a zero-length key |

Printable ASCII is displayed as text; other byte sequences are represented with a `0x` hexadecimal prefix. Maps are represented as arrays of entries to preserve order and duplicate keys. The parser preserves raw field bytes and zero-based offsets into the decoded payload.

### Trailer

The parser recognizes the following marker/version and length combinations:

| Platform | Marker | Version (hex) | Total trailer bytes |
| --- | --- | --- | ---: |
| Facebook | `01` | `1d` | 44 |
| Facebook | `01` | `1e` | 46 |
| Instagram | `01` | `a6` | 44 |
| Instagram | `01` | `a7` | 46 |

The length includes the marker and version bytes. The remaining bytes are opaque. Their purpose and any cryptographic validation mechanism have not been established by this toolkit. Matching a known layout does not imply that the opaque bytes are authentic.

### AEM suffix

An optional `_aem_` delimiter separates another Base64URL string from the main payload. The decoder exposes the suffix, decoded byte length and hexadecimal representation. It recognizes 16- and 66-byte lengths without a length warning; other lengths are retained but flagged. A 22-character unpadded suffix decodes to 16 bytes.

The suffix is associated with Meta's event-measurement ecosystem, but its internal semantics and generation algorithm are not established here. A 16-byte length alone is not evidence of any particular hash or cipher. The `aem` map entry within `extn` is distinct from the suffix.

## Timestamp reconstruction

The implementation uses the experimentally derived epoch from Benson's research:

```text
Epoch (UTC): 2024-01-01T20:29:36Z
Unix epoch offset: 1704140976 seconds
```

For a recognized timestamp field:

```text
unix_timestamp = 1704140976 + unsigned_32_bit_field_value
```

```python
from datetime import datetime, timezone

raw = int.from_bytes(bytes.fromhex('00 01 51 80'), 'big')
result = datetime.fromtimestamp(1704140976 + raw, timezone.utc)
print(result.isoformat())
# 2024-01-02T20:29:36+00:00
```

The research methodology uses archival capture times to constrain the epoch and controlled clicks to refine the estimate. Archive time is not equivalent to click time: a capture can occur long after the token is generated. The decoder treats `clck` as an estimated click-related timestamp and leaves the event semantics of other timestamp-like fields unresolved. The output is expressed in UTC to avoid timezone ambiguity. A displayed precision of one second does not establish one-second forensic accuracy.

### Event timeline

Open **Timeline** above the export settings to supply a collection time and an IANA time zone for all URLs. Expand the timeline in each token result. Protected screen mode clears these inputs and hides the timeline.

`python3 fbclid_decoder_en.py --example --timeline --collected-at 2024-01-02T20:30:00Z --timezone Europe/Paris --json`

The CLI accepts one URL with `--timeline`. Omit `--json` for text. Without `--collected-at` the decoder checks against the analysis clock only. Use whole seconds and an explicit offset (`Z` or `±HH:MM`). UTC is always shown. `--timezone` adds local time using the installed time zone database. DST changes do not affect intervals.

Each token has its own timeline, including readable timestamps from partial data. Equal timestamps retain byte order. `interval_seconds` is null for the first event. `collection_delta_seconds` is event time minus collection time (−24 seconds in this example). Unknown events retain field names. The decoder flags events later than analysis or collection, a future collection time and zero or maximum raw values. Check clock settings and provenance before drawing conclusions. A flag does not establish manipulation.

With `--redacted`, the timeline contains only event and flagged-event counts. Existing export formats and default CLI output are unchanged.

### URL context, nested links and UTM

Enable **Analyze URLs, HTML and UTM** before pasting text or loading a file. Loading an HTML or HTM file in the browser enables it automatically. Use TXT for text and markup, CSV for a `url` column. Expand **URL context and UTM** to inspect individual links and download the separate JSON report. Links with `fbclid` also enter the usual decoder and report tools. A URL without `fbclid` can still contribute context.

```bash
python3 fbclid_decoder_en.py --url-context --input links.html
python3 fbclid_decoder_en.py --url-context --input urls.csv --json -o context.json
python3 fbclid_decoder_en.py --url-context --input notes.txt --redacted --json
```

The CLI also accepts quoted text or multiline standard input. This mode has its own text and JSON output (`fbclid-context-v1`). Existing single URL and batch modes remain unchanged.

- The offline scanner reads absolute HTTP(S) URLs as text. It never renders supplied HTML, executes scripts, requests URLs or resolves relative addresses. It may pick up unrelated links in comments or assets. A nested URL is a candidate destination, not proof of a redirect.
- `original` retains the matched text or the raw parameter value at that level. `normalized` is the address passed to the decoder after the transformations listed in `steps`. The scanner handles numeric and common URL-related HTML entities, surrounding prose punctuation and up to four percent-decoding passes per link. It stops unwrapping as soon as the HTTP(S) scheme is readable to preserve encoded separators inside values.
- Links are numbered in traversal order. `row` is the source line or CSV data row, `parent` references the enclosing link ID and `parameter` identifies its parameter. Ordinary browser reports use the link ID as the row number. Repeated and empty `utm_*` entries retain their order, spelling, decoded values and query or fragment origin.
- Limits are 1,000 links, five nesting levels below each root and 262,144 characters per candidate. A limit sets `truncated`. The CLI exits with status 2 for incomplete scans, malformed links, partial or erroneous tokens or no links.
- Filters keep matching tokens and their ancestors. If a token is filtered out, the containing URL and its ancestors withhold their addresses and parameters. Full reports can contain confidential data. Redacted JSON contains counts and report metadata only. Protected screen mode hides the details.

### Link correlations

Decode several links and open **Link correlations**. The panel and its separate JSON download use the current filters. Screen privacy hides details. Export redaction limits the file to summary counts and schema metadata. Full reports may contain original URLs, tokens, IDs and UTC times.

```bash
python3 fbclid_decoder_en.py --input urls.txt --correlate
python3 fbclid_decoder_en.py --input urls.csv --correlate --json -o correlations.json
python3 fbclid_decoder_en.py --input urls.txt --platform instagram --correlate --redacted --json
```

Use one URL with multiple tokens or a TXT/CSV batch. This separate text or JSON mode (`fbclid-correlations-v1`) leaves ordinary exports unchanged. A partial parse or input error still yields exit code 2. Errors are excluded, while readable fields from partial parses are included.

- Counts for URLs, tokens and IDs are numbers of distinct repeated values. Locations are one-based rows for URLs and `row/token` for other matches. Blank TXT lines are skipped. The same value within one token counts once.
- Compare trimmed URLs exactly, then again after removing only `fbclid` query parameters. Other parameters, order, spelling and fragments are preserved. Exact duplicates also count in the second comparison. URL groups omit rows containing errors or filtered-out tokens.
- Compare decoded query token strings exactly. Compare nonempty `brid` by bytes, nonzero `adid` and nonzero decimal `app_id` as strings. A common app can appear across many unrelated links.
- Each token with timestamps contributes a closed UTC interval from its earliest to latest timestamp. A single time is a point. Touching endpoints and duplicates count. The total includes all intersecting pairs. The first 1,000 are listed in start order with ties in input order. `truncated` indicates omitted pairs.

These ranges do not imply continuous activity. Matches cannot establish a shared identity, account or device.

### Unknown fields and byte comparison

After decoding, expand **Unknown fields** to inspect the filtered results. Use the separate experimental JSON download for this analysis. The screen privacy switch hides bytes and positions. Export redaction limits the download to aggregate counts and schema metadata. Full reports contain potentially sensitive raw bytes even though source URLs are omitted.

```bash
python3 fbclid_decoder_en.py --input urls.txt --inspect-unknown
python3 fbclid_decoder_en.py --input urls.csv --inspect-unknown --json -o unknown.json
python3 fbclid_decoder_en.py --input urls.txt --inspect-unknown --json --redacted
```

Use one URL or TXT/CSV input and the usual result, platform and format filters. The standalone research mode supports text or experimental JSON (`fbclid-unknown-v1`). Existing exports are unchanged. As with ordinary analysis, partial or invalid inputs return exit status 2 even when the report was saved.

- Only `unknown_field` contributes a sample. Truncated known fields, unfamiliar trailer versions and invalid inputs are excluded. Parsing stops at the first unknown tag. The remainder can contain other fields or a trailer and cannot establish field length or meaning.
- Group by the exact four tag bytes. Each distinct remainder includes the tag. Exact duplicates share one entry with all row/token positions (one-based) and absolute payload offsets (zero-based bytes).
- Compare each variant with the first in input order. Count unequal aligned bytes and unmatched trailing bytes. `first_difference` is null for the reference. Relative offsets start at the tag, including for shared runs. The comparison does not realign insertions.
- `shared_runs` lists runs of four or more bytes after the tag that match at the same positions in all distinct variants of the group (at least two). `repeats` finds consecutive patterns within a variant, scanning left to right after the tag. It chooses the shortest period from one to four bytes with at least three copies and eight bytes in total, then skips the matched run. Padding can also repeat.

### Offline knowledge base

Open **Decoder knowledge base** below the results, or run:

```bash
python3 fbclid_decoder_en.py --knowledge-base
python3 fbclid_decoder_en.py --knowledge-base --json
```

The first command displays the local reference in the selected language (`--lang en` or `--lang ru`). The second returns the complete bilingual registry without reading a URL or a profile. Both downloads embed [knowledge.json](knowledge.json) and work without it at runtime.

The registry covers field types, evidence and interpretation levels, platform prefixes, trailer versions and sizes, formats, timestamp epoch, AEM lengths and application names. Each translation pair is ordered English then Russian. `definition` references the format source for a field. Its `source` and `evidence` keys look up the interpretation rationale in `confidence`. `reviewed` dates the comparison with the baseline decoder for the whole snapshot. The app review date is recorded separately in `applications.reviewed`. Sensitivity describes the decoded values. It does not change redaction or export defaults. See [maintenance and versioning](VERSIONING.md).

## Supported fields

The following registry documents the actual shipped implementations. It is not a complete specification of all possible Meta tokens.

| Field(s) | Parser type | Interpretation |
| --- | --- | --- |
| `clck` | timestamp | Estimated click-related time |
| `tdcp`, `tdex`, `tdsv`, `tdsh`, `omcp`, `omex`, `ftsh`, `igrd`, `aoex`, `aosb`, `sscp`, `bocl`, `igdl`, `ioex` | timestamp | Timestamp-like fields; exact events unresolved |
| `tsaf` | u32 | Unknown semantics; not converted to a date |
| `adid` | u64 | Possible advertising-related identifier; no confirmed ad lookup |
| `usrm` | u64 | Unknown semantics; not established as a user ID |
| `pdof` | u8 | Unknown semantics |
| `brid` | string | Candidate browser-related identifier; scope and persistence unresolved |
| `afdk`, `fdid` | string | Unknown semantics |
| `extn` | map | Additional metadata, potentially including `aem` |
| `srtc` | map | Source-related metadata, potentially including `app_id` |

All 15 timestamp names are matched case-insensitively while their original spelling is retained. Other registered field names are case-sensitive. The token itself is case-sensitive.

`brid` must be treated as a potentially sensitive technical artifact, not as a personal identifier. Its relationship to a browser installation, cookie, account, or session has not been independently established. Do not use it alone to attribute activity to a person.

## Application IDs

On 2026-12-22 we compared all 17 original IDs and names with the public Meta Graph API. All 17 matched. Five additional IDs returned matching names, bringing the offline registry to 22 IDs. [Review the dated ID and name snapshot](evidence/meta-apps-2026-12-22.json). The ID links below point to the individual Meta records. Availability and names can change.

The token prefix determines `platform`. The `app_id` lookup only supplies `app_name`. Two distinct IDs resolve to Instagram Web. Unknown IDs retain their original value and a null name.

| App ID | Registered name | First registry version |
| --- | --- | --- |
| [`2220391788200892`](https://graph.facebook.com/2220391788200892) | WWW (Comet) | 1.0.0 |
| [`256281040558`](https://graph.facebook.com/256281040558) | WWW | 1.0.0 |
| [`350685531728`](https://graph.facebook.com/350685531728) | Facebook for Android | 1.0.0 |
| [`6628568379`](https://graph.facebook.com/6628568379) | Facebook for iPhone | 1.0.0 |
| [`124024574287414`](https://graph.facebook.com/124024574287414) | Instagram | 1.0.0 |
| [`567067343352427`](https://graph.facebook.com/567067343352427) | Instagram for Android (Analytics Only) | 1.0.0 |
| [`905593853150754`](https://graph.facebook.com/905593853150754) | Instagram Carbon | 1.0.0 |
| [`936619743392459`](https://graph.facebook.com/936619743392459) | Instagram Web | 1.0.0 |
| [`275254692598279`](https://graph.facebook.com/275254692598279) | Facebook Lite | 1.0.0 |
| [`409962623085609`](https://graph.facebook.com/409962623085609) | Facebook Lite for Web (WebLite) | 1.0.0 |
| [`173847642670370`](https://graph.facebook.com/173847642670370) | Facebook for iPad | 1.0.0 |
| [`437626316973788`](https://graph.facebook.com/437626316973788) | Messenger for iOS | 1.0.0 |
| [`514771569228061`](https://graph.facebook.com/514771569228061) | BizWeb | 1.0.0 |
| [`119211728144504`](https://graph.facebook.com/119211728144504) | Power editor | 1.0.0 |
| [`412378670482`](https://graph.facebook.com/412378670482) | Msite | 1.0.0 |
| [`436761779744620`](https://graph.facebook.com/436761779744620) | Business Manager | 1.0.0 |
| [`2094176354154603`](https://graph.facebook.com/2094176354154603) | Ads Events Manager | 1.0.0 |
| [`256002347743983`](https://graph.facebook.com/256002347743983) | Facebook Messenger for Android | 1.1.0 |
| [`237759909591655`](https://graph.facebook.com/237759909591655) | Facebook Messenger for iPhone | 1.1.0 |
| [`772021112871879`](https://graph.facebook.com/772021112871879) | Messenger.com | 1.1.0 |
| [`1217981644879628`](https://graph.facebook.com/1217981644879628) | Instagram Web | 1.1.0 |
| [`165907476854626`](https://graph.facebook.com/165907476854626) | Pages Manager for iOS | 1.1.0 |

Expand **Application IDs** in a full result or use `--confidence` in text mode to see the platform and app separately. The decoder never contacts Meta. A match does not establish the app that created the token, the device, the account or the person. Registry additions are lookup candidates. No claim is made that each ID has been observed in a real FBCLID.

## HTML implementation

### Launch

Open `fbclid_decoder_en.html` in Safari, Firefox, Chrome, Edge or another modern browser. A local web server is optional, not required.

On macOS:

```bash
open fbclid_decoder_en.html
```

On Linux:

```bash
xdg-open fbclid_decoder_en.html
```

On Windows, double-click the file or open it from the browser's File menu.

### Interface

1. Paste one URL per line, select CSV for comma-separated data with a unique `url` column, or open a local UTF-8 TXT/CSV file. Blank lines are ignored. Expand each numbered record to inspect it. Errors do not stop the batch. For a single link, paste a complete `http://` or `https://` URL containing `fbclid` into the text area.
2. Click **Decode**, or press Ctrl+Enter / Cmd+Enter.
3. Inspect the platform, format, field offsets, extracted values and warnings.
4. Inspect the trailer in the table and expand AEM, payload HEX or full JSON as needed.
5. Select **JSON**, **CSV** or **Markdown**, then **Copy** or **Download**. CSV and Markdown use one row per token or rejected URL. Standard JSON preserves nested records. Downloaded CSV includes a UTF-8 BOM. Potential formula cells receive a leading apostrophe. Redaction applies before serialization in all three formats.
6. Use **Synthetic example** to load a synthetic example, or **Clear** to reset the interface.

**Full reports are the default in every format.** They may disclose URLs, tokens, app IDs, timestamps, HEX payloads, AEM and diagnostics. The browser asks before copying or downloading confidential data. Use **Choose fields** for a shared selection across text, images, PDF and ZIP. For example, select `app_ids` and `timestamps` to omit the raw URL and token. Nested fields can still contain identifiers.

**Redact exports** limits all formats to `platform`, `format`, `structure_valid`, `field_count` and `warning_count`. Choose text columns and visual report fields separately in this mode. Custom tables also keep record and token numbers, status, generic error, version, UTC analysis time, redaction flag and interpretation basis.

To reorder checked entries in **Choose fields**, **PNG, PDF and ZIP fields** or **ZIP formats**, drag **⠿** with a mouse or finger or use the ↑ and ↓ buttons. Press `Esc` to cancel a drag. The preview reflects the report field order. Metadata stays first. Files are written to the ZIP in the chosen order, though archive viewers may sort by name. Save the settings to reuse the order. Applying a profile and reordering fields leaves the stored profile unchanged until you save.

**Reset order** restores the built-in sequence for the checked items in that list. It also works in **Choose items** during profile merges. No checkboxes change. ZIP formats follow JSON, CSV, Markdown, PDF, PNG, skipping unchecked formats. The button is disabled when the order is already standard.

Focus a checked item or one of its arrow buttons and press Alt+↑ or Alt+↓ (Option on Mac) to move it one position. Open “Move step · Alt+PageUp / Alt+PageDown” above Export profiles to set all six steps from 1 to 17. Choose “Reset” beside a step to restore it to 5 and keep the other five values. Use “Reset export steps to 5” or “Reset merge steps to 5” to restore the three defaults for one mode. “Reset all steps to 5” resets both modes. Use Undo and Redo in the panel or press Ctrl/Cmd+Z and Ctrl/Cmd+Shift+Z while it has focus. The number on each button shows how many actions are available. The hints below the buttons show which steps will change. For example, “Export · Table fields 3 → 5” means the table field step will change from 3 to 5. Changes made beside a list also appear in this history. Each reset takes one step to undo. A new edit clears redo. The browser saves up to 100 actions across sessions, including resets. Open “Step history” to see up to 101 states in chronological order. Each row shows all six values and arrows mark changes since the previous state. Choose “Go to state” to apply a row. You can still undo or redo from there. Editing a step discards later states. Each entry records the six step values and the time of the change. Dates and times use your browser’s time zone. Undo, redo and navigation keep the original time. The initial state and older entries without timestamps show “Date and time unavailable”. Choose “Clear history” and confirm to remove all undo and redo actions while keeping current values. Clearing history cannot be undone. If the history is invalid or differs from the saved settings, a new history starts. Profiles, selections and order stay unchanged. Alt+PageUp moves up by that many positions and Alt+PageDown moves down, stopping at either end. Set the step above each list during export or under **Choose items** when merging profiles. Your browser saves separate steps for table fields, report fields and ZIP formats in each mode. Both modes start with your previous values. Choose 5 to reset only the current list in the current mode. Profile files omit these preferences. If storage is blocked, the change lasts until reload. Alt+Home moves the item to the top of the selection and Alt+End moves it to the bottom. With focus inside a list, press Ctrl/Cmd+Z to undo or Ctrl/Cmd+Shift+Z to redo. Use **Undo** and **Redo** to step through checkbox changes, moves and order resets. Each list has its own history during ordinary exports and under **Choose items** when merging profiles. Selecting or clearing an entire list takes one step. A new edit clears redo for that list. Switching languages preserves history. Changing redaction mode clears the export field history to prevent restoring private fields. Clearing the form or applying a profile starts a new export history. History stays in memory and is excluded from saved profiles.

Open **Export profiles**, enter a name and choose **Save settings**. The browser stores the name and current settings locally. Select a profile and choose **Apply** to use it. To rename it, edit the name and choose **Rename**. Saving under an existing name asks before replacing its settings. **Delete** asks for confirmation and leaves the current settings unchanged. **Clear** keeps saved profiles. No profile is applied automatically when the page opens.

Use neutral names up to 80 characters. Screenshot mode shows numbers instead of saved names. Browser storage is shared by pages of the same origin, including other projects on the same GitHub Pages host. Clearing site data can remove profiles. Storage may be unavailable for offline files or private windows.

Use **Download JSON** to transfer the current settings to another browser or the CLI. **Load JSON** applies a profile up to 16 KB. To keep it in the browser, enter a name and choose **Save settings**. Loaded filters stay in effect until reset.

Profiles store settings, including the redaction choice, without input, results, filenames or page numbers. Loading selects all matching pages. A profile cannot turn off active redaction without confirmation. Older v1 profiles enable redaction. Screenshot mode always overrides a full profile. Invalid files leave the settings unchanged.

Open “Report filters” after decoding to combine result, platform and token format. Each token or invalid URL is evaluated separately. “Structure recognized” includes valid structures with warnings. Choose “Recognized without warnings” to exclude them. Filters apply to the screen and all web exports. A filter change rebuilds the pages and selects all of them.

Errors have no known platform or format. Leave those filters unrestricted to see errors. Original record and token numbers are retained. If a filter excludes some tokens from a URL, the full export omits that URL to avoid including the excluded tokens. Reset the filters to restore all results.

When redacting, open **PNG, PDF and ZIP fields** to choose the platform, token format, recognition status, field count and warning count. Select at least one. The same selection applies to every page and the searchable PDF text. Batch row and token numbers and generic error indicators remain visible. Changing the selection cancels an export in progress. Clear restores all five fields.

Choose **Preview PNG and PDF** to see the current page before downloading. Change the fields, language or page to update the preview. Use **Actual size** to inspect small text. PNG saves the displayed page.

Use “Odd pages” or “Even pages” in the preview to select pages 1, 3, 5… or 2, 4, 6… of the filtered report for PDF and ZIP. Adjust the selection using checkboxes or ranges.

Enter page numbers and ranges in “Page ranges”, for example 1–3, 5, 7–10. You can also use a hyphen. The checkboxes update as you type. Overlaps and duplicates count once. Clear the field to deselect all pages. Invalid ranges block PDF and ZIP downloads until corrected.

In a multi-page preview, check the pages to include in PDF and ZIP. All pages start selected. Use “Current page only” to keep just the page on screen. Changing confidential fields can repaginate the report and reset the selection. A new input selects all pages again. The files preserve the original order and page numbers.

**PNG** saves the displayed OSINTech page. Confidential reports start a new page for each token or error. Long values wrap onto continuation pages. Characters outside the embedded Latin and Russian alphabet appear as Unicode escapes. Redacted reports show a single card or up to 20 rows per page.

**ZIP formats** combines PNG (default), PDF, JSON, CSV and Markdown. The archive uses the same fields, filters and privacy setting as the preview. Tables contain one complete row per record/token represented on checked pages, even if you select only a continuation. Choose individual images or PDF for a page-only excerpt.

**PDF** saves the checked pages with searchable, selectable text. Only visible text enters the search layer. Confidential images and PDFs carry a CONFIDENTIAL label. It does not encrypt the file.

**Screenshot mode** is off by default. Turn it on before sharing your screen or capturing a result. It clears the visible input and rebuilds the inspector from platform, format, structural validity and field and warning counts. Batch numbers, statuses and generic errors remain visible. Token values, URLs, timestamps, detailed warnings, raw bytes, AEM and full JSON are omitted. Paste to replace hidden input or open a file. Manual typing is disabled. Copy and download stay redacted. Turning the mode off asks before revealing data and leaves export redaction on. **Clear** discards the input and results without leaving Screenshot mode. The original data remains in page memory until cleared or replaced. Check browser and desktop content outside the decoder before sharing a screenshot.

Switch between English and Russian in the header. Byte ranges start at zero in the decoded payload and include both endpoints. Raw JSON, table keys and the original license stay in English. For the website, the same language switch updates the guide and version history. Editing the URL clears the previous result.

The page supports the system light/dark color scheme. It does not submit forms to a server or load external scripts. Clipboard permissions vary by browser and local-file security policy; use file download if copying fails.

### JavaScript API and design

The inline script defines `decodeUrl(url)` and `decodeToken(token)`. These functions can be extracted for reuse in a JavaScript environment with compatible standard APIs. The page itself is not packaged as an ES module or npm library.

It uses `URL`/`URLSearchParams` for query extraction, `atob` for decoding, typed arrays for binary parsing, and `BigInt` for exact 64-bit arithmetic. Values are converted to strings before JSON serialization. Output is rendered as text rather than interpreted HTML. File download uses a local Blob URL, not a remote endpoint.

## Python implementation

### Requirements and launch

Python 3.10+ is supported by design. There is no `requirements.txt`, `pip install` step or virtual environment requirement.

```bash
python3 --version
python3 fbclid_decoder_en.py --help
python3 fbclid_decoder_en.py --lang ru --help
python3 fbclid_decoder_en.py --lang en --example
```

Use `--lang ru` for Russian or `--lang en` for English. The language applies to help, prompts, plain text reports and diagnostics. JSON (including `--redacted`), CSV and Markdown keep their keys, values, warnings and errors in the original schema. The Python API, exit codes and license text are unchanged. With an explicit language, machine output on stdout contains only the report. Interactive prompts for these formats go to stderr when needed. Omitting the flag preserves the legacy prompt.

Interactive input:

```bash
python3 fbclid_decoder_en.py
# Full URL: https://example.com/?fbclid=TOKEN
```

Direct URL input (replace `TOKEN` with a genuine value):

```bash
python3 fbclid_decoder_en.py 'https://example.com/?fbclid=TOKEN'
```

Always quote URL arguments, especially when they contain `&`, `?` or other shell metacharacters.

### JSON and file output

```bash
python3 fbclid_decoder_en.py --example
python3 fbclid_decoder_en.py --example --json
python3 fbclid_decoder_en.py --example --json -o result.json
python3 fbclid_decoder_en.py 'https://example.com/?fbclid=TOKEN' --json
```

| Argument | Function |
| --- | --- |
| `url` | Optional positional full URL; prompt if omitted |
| `--license` | Print the bundled notice and full Apache 2.0 license offline |
| `--example` | Use the synthetic example instead of supplied input |
| `--json` | Emit indented JSON instead of human-readable text |
| `--output`, `-o` | Write output to the selected file instead of stdout (overwrites existing file) |
| `--lang en`, `--lang ru` | Set the interface language (default English) |
| `--help`, `-h` | Display CLI help |

Exit status `0` means all tokens have recognized structures and no warnings. Exit status `2` indicates an input/output error, a token error, an unrecognized structure, or warnings. Partial JSON may still have been produced with exit status `2`. URL-level failures are written to stderr; individual token errors are included in the output records.

### Import as a module

Keep `fbclid_decoder_en.py` beside your script or on the Python import path:

```python
from fbclid_decoder_en import decode_url, decode_token, EXAMPLE

report = decode_url(EXAMPLE)
for result in report['results']:
    if 'error' in result:
        print(result['error'])
        continue
    print(result['platform'], result['format'])
    for field in result['fields']:
        print(field['name'], field['value'])

# A raw token can be decoded through the lower-level API.
raw_token = report['results'][0]['token']
record = decode_token(raw_token)
```

`decode_url` returns one result per occurrence of the case-sensitive `fbclid` query key. It requires a full HTTP(S) URL and does not fetch that URL. `decode_token` accepts only the token value and raises `ValueError` for fatal decoding errors. Neither function recursively examines nested redirect URLs or URL fragments.

### Batch integration

Use `--input` for built-in TXT and CSV support. For custom output from authorized offline datasets, call the importable function in a loop rather than starting a process for every URL. This example produces JSON Lines while retaining URL-level failures:

```python
import json
from fbclid_decoder_en import decode_url

with open('urls.txt', encoding='utf-8') as src, \
     open('results.jsonl', 'w', encoding='utf-8') as dst:
    for line in src:
        url = line.strip()
        if not url:
            continue
        try:
            record = decode_url(url)
        except ValueError as exc:
            record = {'url': url, 'error': str(exc)}
        dst.write(json.dumps(record, ensure_ascii=False) + '\n')
```

The sample batch workflow is illustrative, not a separate shipped program. Protect input and output datasets appropriately.

### Analysis reports

    python3 fbclid_decoder_en.py --example --format markdown --fields platform,field_count
    python3 fbclid_decoder_en.py --input urls.csv --redacted --format csv -o summary.report.csv

Use UTF-8 TXT (one URL per line) or CSV (a case-sensitive url column). Input,
format or field selection activates analysis rows, one per token or rejected URL.
Rows retain input order, status, UTC analysis time, version and interpretation
basis. Exit 2 signals errors or warnings. JSON is the default. Use --help for
column names. Redacted exports permit only platform, format, structure_valid,
field_count and warning_count. Plain --json keeps the original schema.

### Filtering CLI reports

    python3 fbclid_decoder_en.py --input urls.csv --result warning --redacted --format csv
    python3 fbclid_decoder_en.py --input urls.txt --result clean --platform facebook --token-format modern --fields field_count --redacted
    python3 fbclid_decoder_en.py --example --result recognized --json

Filters work together on each token before redaction or column selection. Values are case-insensitive.

| Option | Values |
| --- | --- |
| `--result` | `error` for invalid input, `warning` for any warning, `recognized` for a recognized structure even with warnings, `clean` for a recognized structure without warnings |
| `--platform` | `facebook`, `instagram` |
| `--token-format` | `modern`, `legacy`, `partial` (also `unknown/partial`) |

Leave platform and format unrestricted to include errors. A rejected URL becomes an error row in analysis mode. A malformed URL in single-URL mode still produces a diagnostic. Filters keep the original row and token numbers in analysis reports. If only part of a URL's results are retained, the full report uses an empty `url` string to avoid exposing excluded tokens.

No matches produce an empty `results` array for single JSON reports, `[]` for JSON rows or headers only for CSV and Markdown. Exit status covers the entire input, including excluded results. A warning or error still returns `2`. An empty match set alone does not indicate an error. Filters do not enable redaction automatically. Use `--redacted` to share summaries.

### Use web export profiles in the CLI

    python3 fbclid_decoder_en.py --save-profile summary.json --redacted --format csv --fields platform,format --report-fields format,warning_count --zip-formats json,markdown,pdf,png --result recognized
    python3 fbclid_decoder_en.py --profile summary.json --input urls.csv -o results.csv
    python3 fbclid_decoder_en.py --profile summary.json --input urls.csv --format zip -o results.zip
    python3 fbclid_decoder_en.py --example --fields token,timestamps --save-profile selected.json -o selected.report.json

`--save-profile FILE` writes only settings when no input source or `-o` is specified. With a URL, `--input`, `--example` or `-o`, the same command also runs the export. Profiles contain no input data, results, paths or page numbers. Use different files for profiles and reports.

Load a local JSON profile up to 16 KB with `--profile FILE` or `--load-profile FILE`. The CLI writes v2. Legacy v1 profiles enable redaction. V2 remembers the chosen mode. Without a profile, full export remains the default. Use `--redacted` to force summaries or `--full` to disable profile redaction. Sensitive columns stay unavailable while redaction is on.

Explicit options override profile settings. Use `--reset-filters` to clear stored filters before applying new ones. `--fields` selects columns for all formats. With redaction, `--report-fields` can select separate summary fields for PNG, PDF and ZIP, including the tables inside ZIP. An empty selection disables the affected export.

The shared profile stores one text format (the first requested), ZIP contents, layout, fields, filters and redaction. The CLI defaults to the stored text format using its normal row schema. Request `--format png`, `--format pdf`, `--format zip` or multiple output files explicitly. `--zip-formats` overrides the archive contents. Supply `--pages` separately for each run.

### Reorder an ordinary CLI export

Use `--order LIST ORDER` once per list. Choose items first with a profile or the existing selection options. Include every selected item exactly once, separated by commas. A missing, repeated or extra item stops the command before it writes files.

| List | What changes |
|---|---|
| `fields` | Selected columns after the fixed metadata. Full PNG, PDF and ZIP reports share this order. |
| `reportFields` | Redacted PNG, PDF and ZIP fields, including the tables inside ZIP. |
| `zipFormats` | File sequence in the ZIP. Use `json`, `csv`, `markdown` (or `md`), `pdf` and `png`. This implies ZIP output unless saving settings only. |

    python3 fbclid_decoder_en.py --example --redacted --fields platform,format --order fields format,platform --format csv
    python3 fbclid_decoder_en.py --profile summary.json --example --order reportFields warning_count,format --order zipFormats pdf,png,json,md -o ordered.zip

The second command uses `summary.json` from the example above. Reordering applies to this run unless you explicitly save a profile. With no `--order`, the existing selection order is unchanged. Use `--merge-order` only when merging profiles.

Use `--reset-order fields`, `--reset-order reportFields` or `--reset-order zipFormats` to restore the built-in order of a selected list. Repeat for different lists or use `--reset-order all`. The selection, export mode and saved profile stay unchanged unless you explicitly save the settings. Do not combine `--order` and `--reset-order` for the same list. During a profile merge use `--merge-order NAME LIST default`.

    python3 fbclid_decoder_en.py --example --redacted --fields warning_count,platform --reset-order fields --format csv
    python3 fbclid_decoder_en.py --profile summary.json --example --format zip --reset-order all -o standard.zip

### Named CLI profiles

    python3 fbclid_decoder_en.py --save-named-profile "Daily review" --format csv --redacted --fields platform,format --result recognized --zip-formats json,pdf
    python3 fbclid_decoder_en.py --list-profiles
    python3 fbclid_decoder_en.py --use-profile "Daily review" --input urls.csv -o summary.csv
    python3 fbclid_decoder_en.py --use-profile "Daily review" --example --format zip -o summary.zip
    python3 fbclid_decoder_en.py --rename-profile "Daily review" "Review"
    python3 fbclid_decoder_en.py --use-profile "Review" --save-profile review.json
    python3 fbclid_decoder_en.py --profile review.json --save-named-profile "Copy"
    python3 fbclid_decoder_en.py --delete-profile "Copy"

Names are case-insensitive. Use neutral names up to 80 characters. The CLI remembers only names and export settings. Selecting a profile affects one run. Command options override its settings without changing the saved copy. To update it, combine `--use-profile` and `--save-named-profile` with the same name and your changes. Rename never replaces another profile.

Use `--list-profiles --json` for an array of names. In a terminal, deletion and replacement ask for confirmation. In scripts, use `--yes` to confirm either action. The default export remains full unless you select redaction or load a redacted profile.

The CLI keeps `fbclid-decoder/profiles.json` under `XDG_CONFIG_HOME`, falling back to `APPDATA` on Windows or `$HOME/.config` elsewhere. Browser and CLI storage are separate. Use the two JSON commands above to transfer a single profile. Paths, page ranges and analysis data are excluded.

### Transfer named profiles

Open **Export profiles**. **Download all profiles** still saves the entire collection. For a subset, use **Choose profiles to export**, check the names you want and choose **Download selected**. For import, choose **Import profiles**, open the JSON file and review the checked names. The list previews conflicts and proposed copy names before you choose **Import selected**. You can cancel without changing your profiles.

    python3 fbclid_decoder_en.py --export-profiles fbclid-profiles.json --select-profile "Daily review" --select-profile "Selected"
    python3 fbclid_decoder_en.py --import-profiles fbclid-profiles.json --select-profile "Daily review" --on-conflict rename

Repeat `--select-profile` once per name. Without it, all profiles are included. Names are case-insensitive. An unknown name stops the command without writing changes. The `fbclid-profiles/v1` collection contains the actual saved names even in screenshot mode. It excludes input, results and unsaved changes. The single-profile controls remain available.

Expand **Saved → incoming** to see the settings that differ. Choose a default action for matching names and override it under any selected match. Replacements and merges that change saved settings require confirmation.

In the CLI, `--compare` previews the selected import without writing. The example keeps both versions of Daily review, replaces Selected after confirmation and skips other matches. Remove `--compare` to apply it.

    python3 fbclid_decoder_en.py --import-profiles fbclid-profiles.json --compare --on-conflict skip --conflict "Daily review" rename --conflict Selected replace

Use `--conflict NAME ACTION` at most once per selected match. Unknown, nonmatching, unselected or repeated names in overrides stop the import. New names are added automatically. Other stored profiles and active report settings stay unchanged. The entire input file is validated before import, including unselected profiles. Invalid settings or duplicate names within the file cancel the import.

| Matching names | `--on-conflict` | Effect |
|---|---|---|
| Replace with confirmation | `replace` (default) | Ask before overwriting. Scripts must add `--yes`. |
| Merge settings | `merge` | Keep the saved name and choose which settings to import. |
| Skip matches | `skip` | Keep existing settings and add only new names. |
| Keep both | `rename` | Give incoming copies the first available suffix, starting at ` (2)`. |
| Cancel entire import | `error` | If this action applies to any match, import nothing. |

#### Merge settings

Choose **Merge settings**. For each difference, choose **Keep saved** (default) or **Use incoming**. For fields, redacted report fields and ZIP formats, **Choose items** lets you check individual entries from either profile. The saved entries start checked. Drag a checked item by **⠿** with a mouse or finger. Release over another checked item in the same list when the insertion line is in the desired position. Hold near the top or bottom edge to scroll. Press `Esc` or release outside the list to cancel. The ↑ and ↓ buttons also work with the keyboard. Checking another item adds it to the end. Clear all checks to empty a list. The three filters are independent. Unchanged profiles need no confirmation.

    python3 fbclid_decoder_en.py --import-profiles fbclid-profiles.json --select-profile Summary --on-conflict merge --merge-setting Summary format incoming --merge-setting Summary redacted saved --compare

This copies only the format. Remove `--compare` to apply and confirm, or add `--yes` for scripts. Use `--conflict Summary merge` to merge just that match under a different default policy. Repeat `--merge-setting NAME KEY SOURCE` at most once per key and matching profile. Choose `saved` or `incoming`. Omitted keys keep their saved values.

For `fields`, `reportFields` and `zipFormats`, use a comma-separated selection instead of `saved` or `incoming`, or `none` to clear the list. Choose only items present in at least one of the two corresponding lists. Duplicate or unavailable items cancel the import. By default the CLI keeps saved items in their original order, followed by new items in file order. Preview the final lists with `--compare`.

    python3 fbclid_decoder_en.py --import-profiles fbclid-profiles.json --select-profile Summary --on-conflict merge --merge-setting Summary fields platform,token --merge-setting Summary reportFields platform --merge-setting Summary zipFormats csv,pdf --compare

Use `--merge-order NAME LIST ORDER` once per list to change the order of `fields`, `reportFields` or `zipFormats`. Include every selected item exactly once. The command uses the saved selection unless `--merge-setting` chooses another one. Missing, repeated or extra items cancel the import. ZIP members are written in this order, though archive viewers may sort by name.

    python3 fbclid_decoder_en.py --import-profiles fbclid-profiles.json --select-profile Summary --on-conflict merge --merge-setting Summary fields platform,format --merge-order Summary fields format,platform --merge-setting Summary zipFormats csv,pdf --merge-order Summary zipFormats pdf,csv --compare

Available keys are `redacted`, `format`, `layout`, `fields`, `reportFields`, `zipFormats`, `filterResult`, `filterPlatform` and `filterFormat`. Check `layout` when copying custom fields. Profiles in v1 always supply `redacted=true`.

### Export multiple formats in one run

    python3 fbclid_decoder_en.py --input urls.csv --format json,csv,markdown,png,pdf,zip --result clean --fields platform,format,field_count -o summary.report
    python3 fbclid_decoder_en.py --example --format json --format csv --redacted -o example.report

Separate formats with commas or repeat `--format`. The alias `--formats` also works. Use each format once. With multiple formats, `-o` is required and specifies a prefix. The first command writes `summary.report.json`, `.csv`, `.md`, `.png`, `.pdf` and `.zip`. An existing directory uses the prefix `fbclid-report` inside it. Existing files with matching names are replaced after all formats have been generated. A single format still uses the exact file name passed to `-o`.

**Migration from 1.x** — Add `--redacted` to existing commands that depend on automatic redaction of PNG, PDF, ZIP or accompanying tables. Without it, every format now includes full data by default. A warning goes to stderr. Use `--fields` to narrow the selection across all formats, including `url`, `token`, `fields`, `app_ids`, `timestamps`, `payload_hex`, `header`, `epoch`, `authenticity_verified`, `warnings`, `diagnostic`, `trailer` and `aem`. Filters are applied first. Separate tables contain all matches. PDF and ZIP use `--pages` and a separate PNG saves the first selected page in a multi-format run.

### PNG, PDF and ZIP reports

    python3 fbclid_decoder_en.py --input urls.csv --zip-formats json,csv,markdown,pdf,png --result recognized --fields platform,format --pages odd -o summary.report.zip

Use `--zip-formats` to save one archive. List each format once, separated by commas, or repeat the option. It implies `--format zip`. Each included token appears once in the tables, with all its selected values, including data from continuation pages. The archive omits the input filename and analysis timestamp.

    python3 fbclid_decoder_en.py --example --redacted --format png -o fbclid-redacted.png
    python3 fbclid_decoder_en.py --input urls.txt --redacted --format pdf --lang en --result recognized --fields platform,format,warning_count -o fbclid-redacted.pdf
    python3 fbclid_decoder_en.py --input urls.csv --redacted --format zip --pages odd -o fbclid-redacted.zip

These formats require `-o FILE`. Use `--redacted` for a structural summary. The default ZIP contains PNG files. PDF text is searchable. No additional packages or browser are required.

Filters run before pagination. Full reports use one token per page plus continuations. Redacted pages hold up to 20 results. PNG defaults to the first page. Use `--page 2` for another page. PDF and ZIP default to all pages. Use `--pages "1–3, 5, 7–10"`, `--pages odd`, `--pages even` or `--pages all`. Page numbers start at 1. Overlaps are merged in report order. Choose ranges within the filtered report. Empty selections, no matches and invalid ranges return 2 and leave the destination untouched. An input warning or error can still give exit code 2 after a successful export.

The standalone script embeds a raster subset of DejaVu Sans and the OSINTech lockup. Font notices are included in the source. Only maintainers regenerating this artwork need Pillow, Node.js and `@napi-rs/canvas`. Run `python3 tools/build_report_art.py /path/to/dejavu/ttf` from the repository root.

## Output schema

Both implementations use the same conceptual JSON structure:

| Key | Meaning |
| --- | --- |
| `url` | Original input URL after trimming surrounding whitespace |
| `results` | Array of token-level records |
| `token` | Extracted query parameter value |
| `platform`, `header` | Inferred platform and original two-character header |
| `format` | `legacy`, `modern`, or `unknown/partial` |
| `epoch` | Numeric epoch used in timestamp conversion |
| `fields` | Ordered decoded field records |
| `payload_hex` | Entire decoded main payload |
| `trailer` | Offset, byte count, raw hex and recognized version (decimal or null) |
| `aem` | Null or suffix details; malformed suffix may have token only |
| `structure_valid` | Known main payload structure recognized |
| `authenticity_verified` | Always false |
| `warnings` | Array of warning messages |
| `error` | Fatal token-specific failure, when applicable |

Each field has `name`, `type`, `offset`, `value` and `hex`. Offsets count bytes from the beginning of the decoded payload, not positions in the URL string. Timestamp values contain `raw`, `unix`, `utc` and `meaning`. The `u64` values are decimal strings to preserve precision across JavaScript and Python. Map entries have `key` and `value`, with `app_name` added to `app_id` entries.

Browser batch JSON wraps numbered records in `records` with status `ok`, `partial` or `error`. Table exports number tokens within each row using `token_index`. Redacted summaries omit URLs, raw values, tokens and byte representations.

JSON is an output format, not a signed evidence container. Preserve the original acquisition separately.

## Worked example

The built-in sample is synthetic. The timestamp is exactly one day after the format epoch. The app ID is a placeholder of sixteen zeros. The trailer body and AEM bytes are zero-filled. No captured click or account data is used. Running `--example` or selecting the example in the browser does not visit the destination.

```text
https://example.com/?fbclid=IwY2xjawABUYBleHRuA2FlbQIwMABzcnRjBmFwcF9pZBAwMDAwMDAwMDAwMDAwMDAwAAEeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_aem_AAAAAAAAAAAAAAAAAAAAAA
```

| Result | Value |
| --- | --- |
| Platform | Facebook |
| Format | modern |
| `clck` | 86,400 |
| Unix timestamp | 1,704,227,376 |
| UTC | 2024-01-02T20:29:36Z |
| `extn.aem` | `00` (string) |
| `srtc.app_id` | `0000000000000000` |
| Application | Unknown (placeholder) |
| Trailer offset | 49 |
| Trailer length | 46 bytes |
| Trailer version | 30 (`0x1e`) |
| AEM length | 16 bytes |
| Structural validation | true |
| Authenticity verification | false |

The first field starts at byte zero:

```text
63 6c 63 6b 00 01 51 80
|---------| |---------|
   clck       uint32
```

Example extracted field object:

```json
{
  "name": "clck",
  "type": "timestamp",
  "offset": 0,
  "value": {
    "raw": 86400,
    "unix": 1704227376,
    "utc": "2024-01-02T20:29:36Z",
    "meaning": "estimated click time"
  },
  "hex": "636c636b00015180"
}
```

## Validation and error handling

```mermaid
flowchart TD
    A[Full URL] --> B[Extract fbclid query values]
    B --> C[Validate header and Base64URL]
    C --> D[Decode main payload]
    D --> E[Read registered fields sequentially]
    E --> F[Check marker, version and trailer length]
    F --> G[Decode optional AEM suffix]
    G --> H[Return fields, raw bytes and warnings]
    C -->|Fatal input error| I[Error record]
    E -->|Unknown or truncated field| J[Preserve unparsed remainder]
    J --> F
```

The parser bounds reads by available bytes and limits token length to 65,536 characters. On an unknown or truncated field, it rewinds to the start of that field and retains the remaining bytes rather than guessing how to skip it. In this situation the `trailer` object represents the unparsed remainder, not necessarily a genuine trailer. AEM problems are reported separately; `structure_valid` only concerns the main payload. The CLI also checks warnings when determining its exit status.

A syntactically correct token may be fabricated or altered. No cryptographic signature, MAC or server-side verification is implemented. Structural success must never be reported as authenticity success.

## OSINT and DFIR workflows

Useful research applications include validating the plausibility of a timeline, examining URL artifacts from browser histories and authorized logs, comparing archive capture times with token timestamps, and studying tracking-related metadata in public web material.

For reproducible evidence handling:

1. Record where and when the original artifact was acquired, in UTC.
2. Preserve the original URL or acquisition file before decoding or normalization.
3. Record a cryptographic digest of the acquisition and the exact decoder version or source digest.
4. Decode locally and retain complete output including warnings and opaque bytes.
5. Compare timestamp interpretations with independent records such as authorized server logs or archive captures.
6. Document alternative explanations, including copied, replayed or modified URLs.
7. Separate directly observed bytes from derived values and inferred semantics in any published report.

### Reproducible DFIR packages

Open **DFIR package · SHA-256 and transformation log** and choose **Download DFIR package (ZIP)**. Optionally enter a source label and set the acquisition time in the timeline settings. Use HTTPS or a browser with Web Crypto support for local files.

```bash
python3 fbclid_decoder_en.py --dfir --input links.html --source-label "Archive 42" --collected-at 2026-10-14T08:12:13Z -o case.zip
python3 fbclid_decoder_en.py --verify-dfir case.zip
python3 fbclid_decoder_en.py --dfir --input links.html --redacted -o summary.zip
```

**Full packages include the entire input**, even unrelated text and other CSV columns. Only package material you can store securely. DFIR always runs URL context analysis with its extraction limits, independently of report fields and page selection. Reset active filters first. The CLI accepts one UTF-8 file, a URL, standard input or `--example`. Use the .csv extension for a table with a single `url` column among its columns. Treat the source as untrusted data.

- `source.bin` holds the original bytes, including any UTF-8 BOM and line endings. Pasted or edited input uses the UTF-8 bytes of the current text.
- `metadata.json` records schema `fbclid-dfir-v1`, decoder and knowledge base versions, input format, privacy and review flags, source size and SHA-256. The label and ISO 8601 collection time with offset are user supplied. Unspecified values are null. Paths and automatic wall-clock times are omitted.
- `report.json` contains the URL context report. `transformations.json` logs reading, URL extraction, per-link normalization steps, parent references and token decoding status in execution order.
- `SHA256SUMS` covers all other members. **Redact exports**, screenshot mode or `--redacted` produces an aggregate package without source bytes, source digest, label, collection time or individual records. You need the separately preserved original to repeat the analysis.

Keep the ZIP SHA-256 shown after download or printed to stderr in a separate trusted record. Compare it with the digest printed by `--verify-dfir`, which checks the expected members and their hashes without extracting them. Internal checksums alone cannot establish provenance or authenticity. To reproduce the ZIP, use the same decoder version, input bytes, text or CSV mode, label, acquisition time and privacy setting. For a CSV replay, give a copy of `source.bin` a .csv extension. ZIP dates are fixed at 1980-01-01 for reproducibility.

A successful CLI operation exits with 0. Errors return 2. If there are links but extraction is incomplete or a token needs review, the CLI saves the package with `review_required: true` and returns 2. Without a usable URL it writes no package.

## Privacy and limitations

- Tokens and URLs can contain sensitive metadata. Local analysis avoids transmitting them to an online decoder, but command-line arguments may persist in shell history or be visible to local processes. Full reports retain the complete URL and token. HTML exports default to full data. Check **Redact exports** for a summary. Enable Screenshot mode separately to hide raw data on screen. Use `--redacted` for a CLI summary. Full `-o` writes warn on stderr. Shell redirection bypasses file safeguards. CLI saves replace the destination using a private temporary file (0600 on POSIX). Browsers control download permissions. Keep custom outputs outside the repository or in `exports/` and review staged files before committing.
- The tools do not recover a person's name, account ID, IP address, physical location, or device identity. Unknown fields are not evidence that such data exists or can be recovered.
- A timestamp is not necessarily the publication time of a post, the time a particular recipient opened a copied link, or the capture time of an archive.
- Format evolution, incomplete tokens, unrecognized headers and fields, and alternative encodings may cause partial results or rejection.
- The epoch and field interpretations are based on external research, not an official Meta contract or an independent replication of the complete dataset.
- App labels are static and may become stale. No advertisement or account lookup is provided.
- The URL parsers in Python and browsers use different standard libraries; unusual or malformed URLs need not behave identically.
- Neither implementation is certified forensic software. Use only with appropriate authorization, data minimization and independent corroboration.

## Testing and development

See the [site build and deployment guide](site/README.md). Run the offline regression suite from the project root:

```bash
python3 -m unittest discover -s tests -v
```

Default discovery also works: `python3 -m unittest discover -v`. Run only the CLI tests with `python3 -m unittest tests.test_cli -v`.

Python 3.10+ and Node.js 18+ are required for the complete suite; no packages need to be installed. Run `node tests/ui.cjs` and `python3 -B tools/check.py` for the interface and publication checks. Node.js is only a development requirement, not a requirement for using either decoder.

The suite checks the synthetic example, agreement between Python and the actual inline HTML parser, every field type, unsigned 64-bit precision, both platforms and trailer versions, AEM lengths, duplicate query parameters, malformed input, truncation at every byte offset in a synthetic payload, and CLI file output and exit statuses. The JavaScript test adapter evaluates the parser portion of the HTML script in Node.js; browser UI behavior is checked separately.

Additional cases cover all 15 timestamp names in lower, upper and mixed case; case-sensitive non-timestamp names; wrong-platform trailers and invalid trailer sizes; empty and maximum-length strings; binary map entries; percent-encoded query keys and fragment exclusion; and malformed AEM suffixes. CLI tests cover help, text output, interactive input, end-of-input handling, filesystem errors, warnings and saving mixed successful/error results. These CLI tests require only Python.

Additional manual CLI checks:

```bash
python3 -m py_compile fbclid_decoder_en.py
python3 fbclid_decoder_en.py --example --json
python3 fbclid_decoder_en.py 'https://example.com/'
python3 fbclid_decoder_en.py 'https://example.com/?fbclid=invalid' --json
```

The last two commands deliberately use invalid input and should return exit status `2`.

For browser smoke testing, open the HTML file, load the embedded example, compare the results with the worked example, export JSON, and try an empty or malformed URL. Check that **Clear** removes the output and disables export, and that Ctrl+Enter / Cmd+Enter triggers decoding.

The regression suite checks Python and JavaScript results offline. Corpus-level validation and full cross-browser testing remain outstanding.

The `.gitignore` excludes credentials, local environments, caches, editor files and common decoder exports. Keep private datasets in `exports/` or outside the repository; arbitrary filenames are not automatically excluded.

## Sources and attribution

Primary research and reference implementation:

- Ryan Benson, [Decoding Facebook's fbclid](https://hindsig.ht/blog/decoding-facebook-fbclid/), October 8, 2026.
- [RyanDFIR/Unfurl](https://github.com/RyanDFIR/unfurl) — upstream URL analysis project.
- [Unfurl Facebook parser](https://github.com/RyanDFIR/unfurl/blob/9e819815ab624aacd5e592cc5862c3cf48ab2d53/unfurl/parsers/parse_facebook.py) — pinned implementation reference.
- [Unfurl project documentation](https://hindsig.ht/tools/unfurl/) and [online Unfurl](https://unfurl.link/).

Additional technical references:

- [RFC 4648, section 5 — Base64 URL and filename safe alphabet](https://www.rfc-editor.org/rfc/rfc4648#section-5).
- [Meta Conversions API customer information parameters](https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/customer-information-parameters/).
- [Common Crawl](https://commoncrawl.org/) and [Internet Archive Wayback Machine](https://web.archive.org/) — archive research sources.
- [Python base64](https://docs.python.org/3/library/base64.html), [urllib.parse](https://docs.python.org/3/library/urllib.parse.html), and [datetime](https://docs.python.org/3/library/datetime.html).
- [MDN URLSearchParams](https://developer.mozilla.org/en-US/docs/Web/API/URLSearchParams), [atob](https://developer.mozilla.org/en-US/docs/Web/API/Window/atob), and [BigInt](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/BigInt).

The decoding approach and field registry are based on Benson's research and the upstream Unfurl implementation. These standalone tools are not official Meta or Unfurl products. Unfurl is distributed under Apache-2.0; upstream attribution is retained in [NOTICE](NOTICE).

## License

Each standalone download includes the full notice and license. Open **About / Licenses** in the HTML file or run `python3 fbclid_decoder_en.py --license`. Keep these notices with redistributed copies.

[Release history](CHANGELOG.md) · [Versioning](VERSIONING.md)

Copyright 2026 bormaxi8080. Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for research and upstream attribution.
