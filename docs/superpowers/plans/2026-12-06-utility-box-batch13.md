# Utility box, batch 13: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The storage and identity part of group 6 (cloud and containers): `s3du`,
`s3synccheck`, `objectfind`, `bucketaudit` and `iamwhoami`.

**Architecture:** Four-file folders on the `kit util` block, tests in each folder's `tests/`.
The four S3 utilities share a copied "s3 block" (client from the `S3_` settings of the `s3`
connection check, target parsing, paging, sizes, error rules). `iamwhoami` asks each cloud
with its own SDK's default credential chain.

**Tech Stack:** Python 3.12; `boto3>=1.35,<2`, `azure-identity>=1.17,<2`,
`google-auth>=2.30,<3`, `requests>=2.31,<3`; tests use `moto` (in-process S3, STS, IAM).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- All five are read-only: no uploads, deletes, policy or setting changes.
- Keys, secrets and tokens never appear in output; JWT claims are read only to say who.

## Design decisions (A/B)

- **Which object stores.** A: S3 and S3-compatible stores through boto3 (AWS, MinIO, Ceph,
  R2, Wasabi, GCS interop). B: also native GCS and Azure Blob SDKs. bucketaudit's checks are
  S3 concepts and the others need one listing API, so **A chosen**; GCS and Azure can come
  later if asked.
- **Settings names.** A: reuse the `S3_` names of the `s3` connection check. B: a prefix per
  utility. A lets one `.env` or one set of variables serve all, so **A chosen**.
- **Content comparison.** A: recompute the ETag (MD5, or multipart MD5 with a fitting part
  size). B: S3 additional checksums (`ChecksumMode`), which need a HEAD per object and are
  absent on older objects. **A chosen**; KMS-encrypted objects are reported as not comparable.
- **Tests.** moto's in-process AWS for the S3 utilities and AWS identity instead of
  hand-written fakes, so paging, versions and bucket settings behave like S3.

## Review Focus

1. A bucket with versioning: deleted files still take space; `s3du --versions` shows it.
   Test in Task 1.
2. A multipart upload: s3synccheck must not call it different. Test in Task 2.
3. A file that has not arrived: objectfind exits 1. Test in Task 3.
4. Storage that does not implement a bucket setting: bucketaudit says unknown, not public.
   Test in Task 4.
5. A machine with only one cloud's credentials: iamwhoami answers for it and exits 0.
   Test in Task 5.

---

### Task 1: s3du (check)

- [x] Tests (moto): every bucket, prefix and depth, versions and delete markers, storage
  classes, `--max-objects` exit 1, missing bucket exit 2, bad settings.
- [x] Implement; live step on SeaweedFS.

### Task 2: s3synccheck (check)

- [x] Tests: match, only-local, only-remote, size and content differences, `--size-only`,
  `--exclude`, multipart ETag, non-MD5 ETags.
- [x] Implement; live step: match, then a changed file exits 1.

### Task 3: objectfind (check)

- [x] Tests: name and path patterns, size, class, `--since`/`--until`, `--newest`, `--limit`,
  nothing found exit 1, bad filters exit 2.
- [x] Implement; live step.

### Task 4: bucketaudit (check)

- [x] Tests: tidy bucket, public policy, public ACL, bare bucket warnings and `--strict`,
  versioning without old-version expiry, denied and unsupported settings.
- [x] Implement; live step on SeaweedFS (many settings unknown there).

### Task 5: iamwhoami (check)

- [x] Tests: AWS identity and probes (moto), ARN kinds, denied probe; Azure user, app and
  managed identity, no and bad credentials; GCP service account and granted permissions,
  project setting, no credentials; mixed clouds; no cloud at all.
- [x] Implement.

### Task 6: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
