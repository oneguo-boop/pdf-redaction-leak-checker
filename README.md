# PDF Redaction Leak Checker (MIT · Zero-Dependency Browser Tool & Python CLI)

Verify whether a "redacted" PDF actually destroyed its underlying sensitive data — or still leaks hidden text behind black rectangles, hex-encoded PDF strings inside decompressed `FlateDecode` streams, unscrubbed Info/XMP metadata, or prior `%%EOF` incremental-update revisions.

- **Live Zero-Upload Browser Tool:** [lukaslabs.top/tools/pdf-redaction-checker](https://lukaslabs.top/tools/pdf-redaction-checker) (GitHub Pages mirror: [oneguo-boop.github.io/pdf-redaction-leak-checker](https://oneguo-boop.github.io/pdf-redaction-leak-checker/))
- **100% Local & Offline:** Zero server uploads, zero external CDNs, zero third-party dependencies.

## What It Checks

1. **Selectable / Hidden Text Layer (`Tj` / `TJ`)**: Decompresses `FlateDecode` PDF content streams locally (via native browser `DecompressionStream` or Python stdlib `zlib`) and flags surviving text characters plus SSN / email / phone patterns.
2. **Raw Byte + Hex + UTF-16BE Grep**: Greps both raw PDF bytes and decompressed streams for any user-supplied redacted string in plain ASCII, PDF hex-string form (`<3132332d...>`), and UTF-16BE hex (`00310032...`).
3. **Incremental-Update Revision Tails (`%%EOF`)**: Counts `%%EOF` markers. Many editors append incremental saves instead of rebuilding the file — leaving unredacted text recoverable in an older revision inside the same PDF. Clean rebuilds have exactly `1` `%%EOF`.
4. **Metadata, Annotations & Hidden Objects**: Flags surviving `/Author`, `/Title`, `/Subject`, `/Keywords`, `/Creator`, XMP `/Metadata`, `/Annots` (removable black rectangles), `/AcroForm`, and `/EmbeddedFiles`.

## Python 3 CLI Usage (Zero Dependencies)

```bash
# Basic audit
python3 audit_pdf_redaction.py redacted_filing.pdf

# Check specific redacted terms (ASCII + PDF hex + UTF-16BE hex) and output JSON for CI
python3 audit_pdf_redaction.py redacted_filing.pdf \
  --term "123-45-6789" \
  --term "Marcus Vance" \
  --json
```

Exit codes: `0` = no critical leaks · `1` = critical leak or multiple `%%EOF` revisions detected · `2` = invalid file.

## Need to Permanently Fix a Leaking PDF Offline?

If this checker flags hidden text, metadata, or multiple `%%EOF` revisions in your document, [VeilPress](https://lukaslabs.top/veilpress) (by Lukas Labs) permanently pixel-burns redactions at 150–300 DPI locally in your browser, runs self-hosted offline WASM OCR on scanned PDFs & phone photos, strips Info/XMP/Annots, rebuilds a clean single-`%%EOF` PDF, and generates a SHA-256 Forensic Verification Certificate (free up to 5 pages forever, zero uploads, zero watermarks).

## License

MIT — see [LICENSE](LICENSE).
