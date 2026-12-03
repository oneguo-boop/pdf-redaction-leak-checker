#!/usr/bin/env python3
"""Zero-dependency MIT forensic PDF redaction leak auditor (Python 3 stdlib only).

Checks a finished "redacted" PDF for:
  1. Hidden/selectable PDF text operators (Tj / TJ) & surviving SSN/email/phone patterns
  2. Raw byte + inflated FlateDecode stream grep for user-supplied redacted terms
     in plain ASCII, PDF hex-encoded (<...>), and UTF-16BE hex encodings
  3. Multiple %%EOF trailers (incremental-update tails preserving prior unredacted revisions)
  4. Unscrubbed /Author, /Title, /Subject, /Creator, XMP /Metadata, /AcroForm & /Annots

Usage:
  python3 audit_pdf_redaction.py redacted.pdf
  python3 audit_pdf_redaction.py redacted.pdf --term "123-45-6789" --term "Marcus Vance" --json

Exit codes:
  0 = CLEAN (no critical leaks found)
  1 = LEAKS DETECTED (term match, PII leak, or >1 %%EOF revision)
  2 = Usage / invalid file error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zlib
from pathlib import Path


def to_ascii_hex(s: str) -> str:
    return "".join(f"{ord(c) & 0xFF:02x}" for c in s)


def to_utf16be_hex(s: str) -> str:
    return "".join(f"{ord(c):04x}" for c in s)


def decode_pdf_literal(s: str) -> str:
    def repl(m: re.Match[str]) -> str:
        g = m.group(1)
        if g == "n":
            return "\n"
        if g == "r":
            return "\r"
        if g == "t":
            return "\t"
        if g.isdigit():
            return chr(int(g, 8))
        return g

    return re.sub(r"\\([nrtbf()\\]|[0-7]{1,3})", repl, s)


def decode_hex_string(hx: str) -> str:
    clean = re.sub(r"\s+", "", hx)
    if len(clean) < 2:
        return ""
    if clean.lower().startswith("feff"):
        return "".join(
            chr(int(clean[i : i + 4], 16))
            for i in range(4, len(clean) - 3, 4)
        )
    out = []
    for i in range(0, len(clean) - 1, 2):
        code = int(clean[i : i + 2], 16)
        if 32 <= code <= 126:
            out.append(chr(code))
    return "".join(out)


def extract_text_operators(corpus: str) -> str:
    parts: list[str] = []
    for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", corpus):
        d = decode_pdf_literal(m.group(1)).strip()
        if d:
            parts.append(d)
    for m in re.finditer(r"\[([^\]]{1,4000})\]\s*TJ", corpus):
        line = []
        for im in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9A-Fa-f\s]{2,})>", m.group(1)):
            if im.group(1) is not None:
                line.append(decode_pdf_literal(im.group(1)))
            else:
                line.append(decode_hex_string(im.group(2)))
        joined = "".join(line).strip()
        if joined:
            parts.append(joined)
    for m in re.finditer(r"<([0-9A-Fa-f\s]{4,})>\s*Tj", corpus):
        d = decode_hex_string(m.group(1)).strip()
        if d:
            parts.append(d)
    return "\n".join(parts)


def audit_pdf_bytes(data: bytes, terms: list[str] | None = None) -> dict:
    raw = data.decode("latin-1")
    if "%PDF-" not in raw[:1024]:
        raise ValueError("Not a valid PDF file (%PDF- header missing).")

    revisions = len(re.findall(r"%%EOF\b", raw))
    streams = [raw]
    inflated_count = 0

    pos = 0
    for m in re.finditer(r"stream\r?\n", raw):
        start = m.end()
        if start < pos:
            continue
        end = raw.find("endstream", start)
        if end == -1 or end <= start:
            break
        chunk = data[start:end]
        if 2 <= len(chunk) <= 4 * 1024 * 1024 and chunk[0] == 0x78:
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    inf = zlib.decompress(chunk, wbits)
                    streams.append(inf.decode("latin-1"))
                    inflated_count += 1
                    break
                except Exception:
                    pass
        pos = end + 9

    corpus = "\n".join(streams)
    corpus_lower = corpus.lower()
    extracted = extract_text_operators(corpus)
    text_chars = len(re.sub(r"\s+", "", extracted))

    meta_patterns = [
        ("/Author", r"/Author\s*(\([^)]+\)|<[0-9A-Fa-f\s]+>)"),
        ("/Title", r"/Title\s*(\([^)]+\)|<[0-9A-Fa-f\s]+>)"),
        ("/Subject", r"/Subject\s*(\([^)]+\)|<[0-9A-Fa-f\s]+>)"),
        ("/Keywords", r"/Keywords\s*(\([^)]+\)|<[0-9A-Fa-f\s]+>)"),
        ("/Creator", r"/Creator\s*(\([^)]+\)|<[0-9A-Fa-f\s]+>)"),
        ("/Metadata (XMP)", r"/Metadata\s+\d+\s+\d+\s+R|<x:xmpmeta"),
        ("/Annots", r"/Annots\s*\[|/Subtype\s*/Square|/Subtype\s*/Redact"),
        ("/AcroForm", r"/AcroForm\b"),
        ("/EmbeddedFiles", r"/EmbeddedFiles\b"),
    ]
    metadata_flags = [lbl for lbl, pat in meta_patterns if re.search(pat, corpus, re.IGNORECASE)]

    ssn_hits = re.findall(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", extracted)
    email_hits = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", extracted)
    phone_hits = re.findall(r"(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b", extracted)

    term_matches = []
    for t in (terms or []):
        t = t.strip()
        if len(t) < 3:
            continue
        tl = t.lower()
        hx1, hx2, u16 = to_ascii_hex(t), to_ascii_hex(tl), to_utf16be_hex(t)
        modes = []
        if tl in corpus_lower:
            modes.append("ascii")
        if len(hx1) >= 6 and (hx1 in corpus_lower or hx2 in corpus_lower):
            modes.append("pdf-hex")
        if len(u16) >= 12 and u16 in corpus_lower:
            modes.append("utf16be-hex")
        if modes:
            term_matches.append({"suffix": t[-3:], "length": len(t), "encodings": modes})

    critical = bool(term_matches or ssn_hits or email_hits or phone_hits or revisions > 1)
    return {
        "passed": not critical and len(metadata_flags) == 0 and text_chars == 0,
        "critical_leak": critical,
        "revisions_eof_count": revisions,
        "extracted_text_chars": text_chars,
        "streams_decompressed": inflated_count,
        "metadata_flags": metadata_flags,
        "pii_counts": {"ssn": len(ssn_hits), "email": len(email_hits), "phone": len(phone_hits)},
        "term_matches": term_matches,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Forensic offline PDF redaction leak checker (MIT).")
    ap.add_argument("pdf", type=Path, help="Path to the redacted PDF file to inspect")
    ap.add_argument("--term", action="append", default=[], help="Redacted string to grep (repeatable; checked in ASCII, PDF hex, UTF-16BE hex)")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = ap.parse_args()

    if not args.pdf.is_file():
        print(f"Error: file not found: {args.pdf}", file=sys.stderr)
        return 2
    try:
        report = audit_pdf_bytes(args.pdf.read_bytes(), args.term)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "CLEAN" if report["passed"] else ("LEAKS DETECTED" if report["critical_leak"] else "CAUTION (Text/Metadata Present)")
        print(f"[{status}] {args.pdf.name}")
        print(f"  PDF Revisions (%%EOF): {report['revisions_eof_count']}")
        print(f"  Extracted text chars : {report['extracted_text_chars']}")
        print(f"  Streams decompressed : {report['streams_decompressed']}")
        print(f"  Metadata/Annot flags : {', '.join(report['metadata_flags']) or 'None'}")
        print(f"  PII regex hits       : {report['pii_counts']}")
        if report["term_matches"]:
            print(f"  Redacted term leaks  : {report['term_matches']}")
    return 1 if report["critical_leak"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
