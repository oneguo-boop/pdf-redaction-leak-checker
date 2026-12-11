#!/usr/bin/env python3
"""Zero-dependency MIT forensic PDF redaction leak auditor (Python 3 stdlib + optional Poppler pdftotext gate).

Two-layer independent verification for finished "redacted" PDFs:
  Layer 1 (CMap-decoded text gate, when Poppler `pdftotext` is installed):
    Runs `pdftotext -enc UTF-8 <pdf> -` as an independent parser that decodes
    subset fonts, ToUnicode CMaps, and kerning splits — catching text that raw
    byte/stream greps cannot see. Use `--require-pdftotext` in CI so a missing
    Poppler binary fails closed instead of pretending raw grep is a full verdict.
  Layer 2 (Raw byte + inflated FlateDecode stream & container audit, pure stdlib):
    1. Hidden/selectable PDF text operators (Tj / TJ) & surviving SSN/email/phone patterns
    2. Raw byte + inflated FlateDecode stream grep for user-supplied redacted terms
       in plain ASCII, PDF hex-encoded (<...>), and UTF-16BE hex encodings
    3. Multiple %%EOF trailers (incremental-update tails preserving prior unredacted revisions)
    4. Unscrubbed /Author, /Title, /Subject, /Creator, XMP /Metadata, /AcroForm & /Annots

Usage:
  python3 audit_pdf_redaction.py redacted.pdf
  python3 audit_pdf_redaction.py ./redacted_batch/ --terms-file terms.txt --require-pdftotext --json
  python3 audit_pdf_redaction.py redacted.pdf --term "123-45-6789" --term "Marcus Vance" --require-pdftotext --json

Exit codes:
  0 = CLEAN / CAUTION (no critical leaks found; with --strict, CAUTION exits 1)
  1 = LEAKS DETECTED (term match in raw stream or pdftotext, PII leak, or >1 %%EOF revision)
  2 = Usage / invalid file error (or missing pdftotext when --require-pdftotext is set)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")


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


def run_pdftotext_check(pdf_path: Path, terms: list[str] | None = None) -> dict:
    """Run Poppler `pdftotext` as an independent CMap-decoded text extraction gate."""
    exe = shutil.which("pdftotext")
    if not exe:
        return {
            "available": False,
            "status": "unavailable",
            "note": "Poppler `pdftotext` not found on PATH. Install poppler-utils and re-run for independent CMap/subset-font verification.",
            "extracted_chars": None,
            "pii_counts": {"ssn": 0, "email": 0, "phone": 0},
            "term_matches": [],
        }

    proc = subprocess.run(
        [exe, "-enc", "UTF-8", str(pdf_path), "-"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return {
            "available": True,
            "status": "error",
            "note": (proc.stderr or "pdftotext exited non-zero").strip()[:240],
            "extracted_chars": None,
            "pii_counts": {"ssn": 0, "email": 0, "phone": 0},
            "term_matches": [],
        }

    text = proc.stdout
    chars = len(re.sub(r"\s+", "", text))
    hay_norm = re.sub(r"\s+", " ", text).lower()
    hay_compact = re.sub(r"[\s-]+", "", text).lower()

    ssn_hits = SSN_RE.findall(text)
    email_hits = EMAIL_RE.findall(text)
    phone_hits = PHONE_RE.findall(text)

    term_matches = []
    for t in (terms or []):
        t = t.strip()
        if len(t) < 3:
            continue
        tl = re.sub(r"\s+", " ", t).lower()
        tc = re.sub(r"[\s-]+", "", t).lower()
        if tl in hay_norm or (len(tc) >= 6 and tc in hay_compact):
            term_matches.append({"suffix": t[-3:], "length": len(t), "encodings": ["pdftotext-cmap"]})

    has_leak = bool(term_matches or ssn_hits or email_hits or phone_hits)
    status = "leaks_detected" if has_leak else ("clean_empty" if chars == 0 else "text_present")
    return {
        "available": True,
        "status": status,
        "note": (
            "Independent CMap-decoded extraction returned 0 characters."
            if status == "clean_empty"
            else (
                "Sensitive term or PII decoded by Poppler pdftotext."
                if status == "leaks_detected"
                else f"Poppler pdftotext decoded {chars} non-whitespace characters (verify non-redacted pages)."
            )
        ),
        "extracted_chars": chars,
        "pii_counts": {"ssn": len(ssn_hits), "email": len(email_hits), "phone": len(phone_hits)},
        "term_matches": term_matches,
    }


def audit_pdf_bytes(
    data: bytes,
    terms: list[str] | None = None,
    cmap_check: dict | None = None,
) -> dict:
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

    ssn_hits = SSN_RE.findall(extracted)
    email_hits = EMAIL_RE.findall(extracted)
    phone_hits = PHONE_RE.findall(extracted)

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

    cmap = cmap_check or {
        "available": False,
        "status": "skipped",
        "note": "Independent CMap check skipped; run `pdftotext <file> -` to cover custom subset-font encodings.",
        "extracted_chars": None,
        "pii_counts": {"ssn": 0, "email": 0, "phone": 0},
        "term_matches": [],
    }
    cmap_leak = cmap["status"] == "leaks_detected"
    cmap_clean = cmap["status"] == "clean_empty"
    cmap_has_text = cmap["status"] == "text_present"

    critical = bool(term_matches or ssn_hits or email_hits or phone_hits or revisions > 1 or cmap_leak)
    raw_clean = not critical and len(metadata_flags) == 0 and text_chars == 0

    if critical:
        verdict = "LEAKS_DETECTED"
    elif raw_clean and cmap_clean:
        verdict = "VERIFIED_CLEAN"
    elif raw_clean and not cmap_has_text:
        verdict = "RAW_STREAM_CLEAN_CMAP_UNVERIFIED"
    else:
        verdict = "CAUTION"

    return {
        "verdict": verdict,
        "passed": verdict == "VERIFIED_CLEAN",
        "raw_stream_clean": raw_clean,
        "critical_leak": critical,
        "revisions_eof_count": revisions,
        "extracted_text_chars": text_chars,
        "streams_decompressed": inflated_count,
        "metadata_flags": metadata_flags,
        "pii_counts": {"ssn": len(ssn_hits), "email": len(email_hits), "phone": len(phone_hits)},
        "term_matches": term_matches,
        "independent_cmap_check": cmap,
    }


def collect_pdf_targets(inputs: list[Path]) -> tuple[list[Path], bool]:
    """Expand file and directory paths into a deterministic list of PDF files."""
    files: list[Path] = []
    batch_mode = len(inputs) > 1
    for p in inputs:
        if p.is_dir():
            batch_mode = True
            found = sorted(
                (f for f in p.rglob("*") if f.is_file() and f.suffix.lower() == ".pdf"),
                key=lambda x: str(x),
            )
            files.extend(found)
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"path not found: {p}")
    return files, batch_mode


def load_terms(cli_terms: list[str], terms_file: Path | None) -> list[str]:
    terms = list(cli_terms)
    if terms_file is not None:
        if not terms_file.is_file():
            raise FileNotFoundError(f"terms file not found: {terms_file}")
        for line in terms_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                terms.append(s)
    return terms


def print_human_report(pdf_path: Path, report: dict) -> None:
    print(f"[{report['verdict']}] {pdf_path}")
    print(f"  PDF Revisions (%%EOF) : {report['revisions_eof_count']}")
    print(f"  Raw-stream text chars: {report['extracted_text_chars']}")
    print(f"  Streams decompressed : {report['streams_decompressed']}")
    print(f"  Metadata/Annot flags : {', '.join(report['metadata_flags']) or 'None'}")
    print(f"  Raw PII regex hits   : {report['pii_counts']}")
    if report["term_matches"]:
        print(f"  Raw term leaks       : {report['term_matches']}")
    cmap = report["independent_cmap_check"]
    print(f"  Independent pdftotext: {cmap['status']} (chars={cmap['extracted_chars']}) — {cmap['note']}")
    if cmap.get("term_matches"):
        print(f"  pdftotext term leaks : {cmap['term_matches']}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Forensic offline PDF redaction leak checker (MIT).")
    ap.add_argument("pdfs", nargs="+", type=Path, help="One or more PDF files or directories to audit recursively")
    ap.add_argument("--term", action="append", default=[], help="Redacted string to grep (repeatable; checked in ASCII, PDF hex, UTF-16BE hex, and pdftotext)")
    ap.add_argument("--terms-file", type=Path, default=None, help="Path to newline-separated redacted terms file (avoids exposing sensitive terms in shell history; # comments ignored)")
    ap.add_argument("--require-pdftotext", action="store_true", help="Fail with exit code 2 if Poppler `pdftotext` is unavailable (recommended for CI)")
    ap.add_argument("--no-pdftotext", action="store_true", help="Skip Poppler `pdftotext` CMap check (raw/inflated stream check only)")
    ap.add_argument("--strict", action="store_true", help="Exit 1 on CAUTION or unverified CMap verdicts as well as LEAKS_DETECTED")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = ap.parse_args()

    try:
        targets, batch_mode = collect_pdf_targets(args.pdfs)
        terms = load_terms(args.term, args.terms_file)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("Error: no PDF files found in target path(s).", file=sys.stderr)
        return 2

    reports: list[dict] = []
    for pdf_path in targets:
        cmap_check = None
        if not args.no_pdftotext:
            cmap_check = run_pdftotext_check(pdf_path, terms)
            if args.require_pdftotext and cmap_check["status"] in ("unavailable", "error"):
                print(f"Error: --require-pdftotext failed on {pdf_path}: {cmap_check['note']}", file=sys.stderr)
                return 2
        try:
            report = audit_pdf_bytes(pdf_path.read_bytes(), terms, cmap_check=cmap_check)
        except Exception as exc:
            print(f"Error auditing {pdf_path}: {exc}", file=sys.stderr)
            return 2
        report_with_file = {"file": str(pdf_path), **report}
        reports.append(report_with_file)

    any_leak = any(r["critical_leak"] for r in reports)
    any_strict_fail = any(r["verdict"] != "VERIFIED_CLEAN" for r in reports)
    exit_code = 1 if (any_leak or (args.strict and any_strict_fail)) else 0

    if args.json:
        if not batch_mode and len(reports) == 1:
            single = {k: v for k, v in reports[0].items() if k != "file"}
            print(json.dumps(single, indent=2))
        else:
            summary = {
                "total": len(reports),
                "verified_clean": sum(1 for r in reports if r["verdict"] == "VERIFIED_CLEAN"),
                "leaks_detected": sum(1 for r in reports if r["verdict"] == "LEAKS_DETECTED"),
                "caution": sum(1 for r in reports if r["verdict"] == "CAUTION"),
                "raw_clean_cmap_unverified": sum(1 for r in reports if r["verdict"] == "RAW_STREAM_CLEAN_CMAP_UNVERIFIED"),
                "passed": exit_code == 0,
            }
            print(json.dumps({"summary": summary, "files": reports}, indent=2))
    else:
        for pdf_path, r in zip(targets, reports):
            print_human_report(pdf_path, r)
        if batch_mode:
            leaks = sum(1 for r in reports if r["critical_leak"])
            clean = sum(1 for r in reports if r["verdict"] == "VERIFIED_CLEAN")
            print(f"\nBatch summary: {len(reports)} PDF(s) audited — {clean} VERIFIED_CLEAN, {leaks} LEAKS_DETECTED")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
