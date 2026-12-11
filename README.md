# PDF Redaction Leak Checker (MIT · Zero-Upload Browser Tool & Python CLI)

Verify whether a "redacted" PDF actually destroyed its underlying sensitive data — or still leaks hidden text behind black rectangles, hex/UTF-16BE strings inside decompressed `FlateDecode` streams, unscrubbed Info/XMP metadata, or prior `%%EOF` incremental-update revisions.

- **Live Zero-Upload Browser Tool:** [lukaslabs.top/tools/pdf-redaction-checker](https://lukaslabs.top/tools/pdf-redaction-checker) (GitHub Pages mirror: [oneguo-boop.github.io/pdf-redaction-leak-checker](https://oneguo-boop.github.io/pdf-redaction-leak-checker/))
- **100% Local & Offline:** Zero server uploads, zero external CDNs, zero Python package installs required.

## Two-Layer Independent Verification Boundary

No single parser should be trusted alone on high-stakes legal, tax, HIPAA, or FOIA filings. `audit_pdf_redaction.py` combines **two independent mechanisms** and refuses to report `VERIFIED_CLEAN` unless both agree:

1. **Layer 1 — Independent CMap-Decoded Extraction (`pdftotext`, required for custom/subset fonts):**
   When Poppler's `pdftotext` is on `PATH`, the CLI runs `pdftotext -enc UTF-8 <file> -` automatically to decode `ToUnicode` CMaps, custom subset-font glyph mappings, and kerning-split text runs that a raw byte grep cannot decode. Pass `--require-pdftotext` in CI pipelines so a missing Poppler binary fails closed (`exit 2`) rather than treating raw-stream grep alone as a verdict.
2. **Layer 2 — Raw Byte, Inflated `FlateDecode` Stream & Container Audit (Pure Python 3 Stdlib):**
   - **Selectable / Hidden Text Operators (`Tj` / `TJ`)**: Decompresses `FlateDecode` PDF streams via stdlib `zlib` and checks surviving text characters plus SSN / email / phone patterns.
   - **Raw Byte + Hex + UTF-16BE Grep**: Greps raw PDF bytes and decompressed streams for user-supplied redacted strings in plain ASCII, PDF hex-string form (`<3132332d...>`), and UTF-16BE hex (`00310032...`).
   - **Incremental-Update Revision Tails (`%%EOF`)**: Counts `%%EOF` markers. Many editors append incremental saves instead of rebuilding the file — leaving unredacted text recoverable in an older revision. Clean rebuilds have exactly `1` `%%EOF`.
   - **Metadata, Annotations & Hidden Objects**: Flags surviving `/Author`, `/Title`, `/Subject`, `/Keywords`, `/Creator`, XMP `/Metadata`, `/Annots` (removable black rectangles), `/AcroForm`, and `/EmbeddedFiles`.

> **Honest caveat:** If you run with `--no-pdftotext` (or on a host without `poppler-utils`), the CLI reports `RAW_STREAM_CLEAN_CMAP_UNVERIFIED` instead of `VERIFIED_CLEAN` — reminding you to run `pdftotext redacted.pdf -` (or an independent `pdfjs-dist` CMap extraction gate) as the required second check for custom-encoded PDFs.

## Python 3 CLI Usage

```bash
# Single PDF two-layer audit (raw/inflated streams + automatic Poppler pdftotext CMap check)
python3 audit_pdf_redaction.py redacted_filing.pdf

# Batch audit an entire folder of redacted PDFs using a private terms file (keeps secrets out of shell history)
python3 audit_pdf_redaction.py ./redacted_production/ \
  --terms-file sensitive_terms.txt \
  --require-pdftotext \
  --strict \
  --json

# Strict CI mode on a single file
python3 audit_pdf_redaction.py redacted_filing.pdf \
  --term "123-45-6789" \
  --term "Marcus Vance" \
  --require-pdftotext \
  --json
```

Exit codes: `0` = no critical leaks (`VERIFIED_CLEAN`, `RAW_STREAM_CLEAN_CMAP_UNVERIFIED`, or `CAUTION`; with `--strict`, only `VERIFIED_CLEAN` exits `0`) · `1` = `LEAKS_DETECTED` (term match in raw stream or `pdftotext`, PII hit, or `>1` `%%EOF` revisions) · `2` = invalid file or missing `pdftotext` under `--require-pdftotext`.

## Need to Permanently Fix a Leaking PDF Offline?

If this checker flags hidden text, metadata, or multiple `%%EOF` revisions in your document, **[VeilPress](https://lukaslabs.top/veilpress)** (by Lukas Labs) permanently pixel-burns redactions at 150–300 DPI locally in your browser, runs self-hosted offline WASM OCR on scanned PDFs & phone photos, supports [Batch Multi-PDF Redaction with a shared term list & ZIP audit log](https://lukaslabs.top/guides/batch-redact-multiple-pdfs-offline-bulk-term-list), strips Info/XMP/AcroForm/Annots, rebuilds a clean single-`%%EOF` PDF, runs a built-in `pdfjs-dist` CMap-decoded zero-text-layer gate plus raw-stream grep, and generates a SHA-256 Forensic Verification Certificate (free up to 5 pages forever, zero uploads, zero watermarks). See also our [FRCP Rule 5.2 Court Filing Redaction Checklist](https://lukaslabs.top/guides/redact-pdf-for-court-filing-frcp-5-2-metadata-scrub).

## License

MIT — see [LICENSE](LICENSE).
