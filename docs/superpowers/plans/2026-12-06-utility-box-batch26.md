# Utility box, batch 26: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 14 (office and everyday): `excelmerge`, `excelcompare`, `pdftools`,
`mailsend`, `bulkrename`, `imageshrink`, `qr` and `tzconvert`. This completes the list.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. Every file-writing utility stages and then replaces, and never overwrites without
`--force`.

**Tech Stack:** Python 3.12 and the standard library (smtplib, urllib, zoneinfo), plus
`openpyxl`, `segno` and `tzdata` (already in the `utils` group) and new `pillow`, `pypdf` and
`pdfplumber`, each with a lower bound and a cap on the next major.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Originals are never changed by default: bulkrename previews, imageshrink writes copies,
  the Excel and PDF tools write new files.
- Passwords, client secrets and tokens (mail, Wi-Fi, PDF) come from `.env` or a prompt and
  never appear in output.

## Design decisions (A/B)

- **PDF library.** A: pypdf for page work and text, pdfplumber only for tables. B: PyMuPDF
  for everything. B is AGPL and a large binary; A is permissive and pdfplumber finds ruled
  tables well. **A chosen.**
- **Images.** A: Pillow, applying EXIF orientation before stripping. B: calling ImageMagick.
  A needs nothing installed on the machine. **A chosen.**
- **Excel compare.** A: cell by cell by position, with a highlighted copy and old values in
  comments. B: align rows by a key column. The request is cell-by-cell; A is what a reviewer
  checks in Excel. **A chosen**; key alignment can come later if asked.
- **Bulk rename safety.** A: check every collision first, then rename through temporary names
  and put files back on failure. B: rename one by one. A makes swaps and case-only renames
  work and never half-applies a bad plan. **A chosen.**
- **Mail.** A: smtplib and Graph sendMail over urllib with client credentials. B: MSAL plus
  a mail library. A has no dependencies. **A chosen.**

## Tasks

- [x] tzconvert: zones and aliases; day shift and daylight saving; offset input; settings;
  weekends outside working hours; `--find` slots and its warning; bad input and zones.
- [x] bulkrename: preview changes nothing; regex and template with numbers and dates; undo
  map round trip; ASCII, spaces and case; swap; case-only rename; collisions, taken names and
  Windows names rename nothing; failure puts files back; the map cannot leave the folder.
- [x] excelcompare: match; changed, added and removed cells; sheets only on one side;
  highlighted copy with comments; tolerance and case; formulas versus values; one sheet; bad
  input.
- [x] excelmerge: merge as sheets; stack by header with a source column and a warning;
  split by column into sheets and files; split by sheet; sheet name limits; bad input.
- [x] pdftools: page lists; merge, pages, split, rotate; text to stdout and file; password;
  tables to CSV and Excel; no tables warns; info; bad input.
- [x] mailsend: SMTP STARTTLS with login and attachment; SSL without login; plain login
  refused; login failure; refused sender and recipients, data, TLS and connect errors; partial
  refusal warns; dry run; Graph send, denial, bad secret and attachment limit; no secret in
  output.
- [x] imageshrink: resize upright with EXIF stripped; keep EXIF without orientation;
  transparent PNG to JPEG; in place with a format change; recursive layout; animation skipped;
  broken image; bad input.
- [x] qr: URL to PNG and SVG; Wi-Fi escaping with the password hidden; open network; short
  WPA password warns; contact card; too long; bad input.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
