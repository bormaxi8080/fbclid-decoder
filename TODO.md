# Privacy risk backlog

These items are deferred. Current exports can retain complete URLs, click tokens and other sensitive fields. Review results before sharing them.

- [ ] Design a redacted export mode for both the offline HTML page and the CLI.
- [ ] Exclude the source URL and complete token from all redacted output, including nested fields, errors and equivalent raw representations.
- [ ] Warn before copying or saving a full report, so users can avoid accidental disclosure.
- [ ] Limit access to saved reports where the platform permits it. Document browser download limitations.
- [ ] Expand Git exclusions for user reports beyond the existing filename patterns and export directory. Account for custom output paths.
- [ ] Add an automated pre-publication check for sensitive or captured identifiers in examples, documentation and fixtures.

No completion date or implementation is implied by this list.
