# Utility box, batch 14: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The rest of group 6 (cloud and containers): `presign`, `costpeek`, `k8speek` and
`registrycheck`.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. `presign` reuses the s3 block, which gains a settings prefix so that presign can
read `PRESIGN_S3_...`. The block now also always signs with SigV4. `costpeek` calls each
cloud's cost API over REST, or through boto3 for AWS. `k8speek` uses the official
`kubernetes` client. `registrycheck` speaks the OCI distribution API with the standard
library.

**Tech Stack:** Python 3.12. `boto3>=1.35,<2`, `google-cloud-storage>=2.14,<4`,
`azure-storage-blob>=12.19,<13`, `azure-identity>=1.17,<2`, `google-auth>=2.30,<3`,
`requests>=2.31,<3`, `kubernetes>=31,<38`. registrycheck has no dependencies.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- costpeek, k8speek and registrycheck are read-only. presign writes nothing either: it signs
  a link and makes one ranged GET to try it.
- Keys, tokens and passwords never appear in output. The one exception is a presigned link
  signed with temporary AWS credentials. Such a link carries the session token by design,
  and the run warns about it.

## Design decisions (A/B)

- **presign settings.** A: one `PRESIGN_` prefix, with a block per cloud. B: reuse `S3_`,
  `GCS_` and `AZBLOB_`. The kit rule is one prefix per utility, so **A chosen**. The s3 block
  takes the prefix as a parameter, and its four other copies keep `S3_`.
- **presign tries the link.** A: fetch the first byte before showing a download link. B: sign
  only. A catches a missing object, a wrong key and clock skew before the link is sent to
  someone. **A chosen**, and `--no-try` gives B.
- **costpeek GCP source.** A: the BigQuery billing export, queried over REST. B: the Cloud
  Billing Budgets API, which gives no breakdown. **A chosen**. The table name is checked
  against a pattern because it cannot be a query parameter.
- **costpeek estimate.** A: a straight-line projection for the current month. B: the AWS
  forecast API, which costs money and exists for AWS only. **A chosen**, the same for all
  three clouds.
- **k8speek client.** A: the `kubernetes` package. B: shell out to `kubectl`. A needs no
  kubectl and reads the same kubeconfig. **A chosen**.
- **registrycheck HTTP.** A: urllib with the token flow written out (about 150 lines). B: a
  registry library such as `oras`. A has no dependencies and handles Bearer and Basic.
  **A chosen**.

## Tasks

- [x] registrycheck: reference parsing, Bearer and Basic login, docker config, index and
  platform pick, config blob date, pull check, tags paging. Tests use a fake registry.
- [x] presign: S3 (moto), GCS (generated key file, IAM path), Azure (account key, connection
  string, emulator URL). Tests cover trying the link, its failures and the session-token
  warning.
- [x] costpeek: periods, grouping, AWS paging, Azure paging, GCP query and parameters,
  estimate, budget, error mapping. Tests use fakes per cloud.
- [x] k8speek: pod, deployment, node and event findings, API errors, kubeconfig token
  scrubbing, missing context. Tests use real `kubernetes` models.
- [x] Live checks: presign on SeaweedFS and Azurite, including an upload with curl through a
  `--put` link. registrycheck on `registry:2` with htpasswd, plus Docker Hub. k8speek on a
  kind cluster, with a broken deployment and a wrong token. costpeek has no live check,
  because the cost APIs are paid cloud services.
- [x] README notes, generated READMEs, toolkit README rows, and the `utils` dependency group.
