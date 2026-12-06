# Utility box, batch 25: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 13 (Vietnam): `numwords`, `vnlunar`, `workdays`, `vnid` and `vietqr`. With
`vntext` from an earlier batch this completes the group.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. vnlunar and workdays share a lunar calendar block; workdays carries a copy marked
"copied from vnlunar", because utilities never import each other.

**Tech Stack:** Python 3.12 and the standard library, plus `segno` (vietqr images), added to
the `utils` group with a lower bound and a cap on the next major.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Nothing leaves the machine: identity checks and QR payloads are computed offline.
- Sample identity numbers in tests are made up; none belongs to a real person.

## Design decisions (A/B)

- **Lunar calendar.** A: Hồ Ngọc Đức's astronomical algorithm at UTC+7. B: a table of
  precomputed years. A covers any year with no data file and matches the Vietnamese calendar
  where it differs from the Chinese one. **A chosen.**
- **Holidays the government moves each year.** A: Labour Code rules built in, yearly bridge
  days and make-up days as settings, with a warning while they are empty. B: a yearly table
  in the script. B goes stale silently. **A chosen.**
- **QR images.** A: `segno`, pure Python, PNG and SVG with no Pillow. B: `qrcode` plus
  Pillow. A is one small dependency. **A chosen.**
- **Payment payload.** Built field by field to the NAPAS VietQR (EMVCo) layout with CRC-16
  CCITT-FALSE, rather than calling a bank's QR web service, so no account data is sent out.

## Tasks

- [x] numwords: units to trillions; `lẻ`/`linh`, `nghìn`/`ngàn`; `mốt`, `tư`, `lăm`;
  `--even`; unit `none`; separators ignored; decimals and negatives refused or read; settings.
- [x] vnlunar: known Tết dates and leap months (2020, 2023, 2025); round trip over many
  years; `--lunar` with `--leap`; a lunar date that does not exist is refused; can chi;
  `--holidays`.
- [x] workdays: count between dates; `--add`; `--is`; `--list` with compensatory days; Tết
  and 2 September rules; 24/11 from 2026; extra off and work days; warning when unset.
- [x] vnid: CCCD province, gender, century and future year; CMND; MST check digit and
  branch; mobile carriers and landlines with +84; bank and card by Luhn; auto kind; file
  mode columns and exit code.
- [x] vietqr: CRC check value `29B1`; payload fields and round trip; static code from
  settings; card service; bad bank, account, amount and message; tampered or cut payload
  refused; PNG and SVG written, existing file kept; bank list.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
