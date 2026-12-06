# Utility box, batch 20: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 10 (API and web), part 2: `openapitry`, `graphqltry` and `soapcall`, the
"describe, then call" API clients.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/` against local HTTP servers.

**Tech Stack:** Python 3.12. openapitry reads YAML specs with `pyyaml>=6,<7` (added to the
utils group; already in the lock through kubernetes). The others use the standard library.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Tokens and passwords come from `.env` only, are sent as headers and are hidden in all
  output.
- A call that answers 400 or above, a GraphQL `errors` list or a SOAP fault exits 1.

## Design decisions (A/B)

- **OpenAPI parsing.** A: read the spec as data, follow local `$ref`s for parameters, and
  build the request by hand. B: a client generator such as openapi-core or bravado. A
  handles OpenAPI 3 and Swagger 2 with one small dependency (YAML) and no codegen.
  **A chosen.**
- **GraphQL.** A: the standard introspection query, with type names rendered from it. B:
  the gql library. A is one POST and needs no dependency. **A chosen.**
- **SOAP.** A: parse WSDL 1.1 with ElementTree, build the envelope from the input element's
  fields (one level), and let people pass their own body for deep structures. B: zeep. A
  needs no dependency and covers listing, simple calls and faults. zeep handles more of
  XSD, but it is heavy and hides the XML people need to see when debugging old services.
  **A chosen.** `--skeleton` bridges the gap.

## Tasks

- [x] openapitry:
  - Listing from YAML, with `$ref` parameters and `--grep`.
  - Calling by operationId with path, query and header values and a Bearer token kept secret.
  - POST with a body and an API key header.
  - Refusing to call when a required parameter is missing.
  - Exit 1 on HTTP errors.
  - Swagger 2 specs.
  - Bad specs and unknown endpoints.
- [x] graphqltry:
  - Listing operations, and the refused-introspection error.
  - A query from a file with typed variables and a token kept secret.
  - Exit 1 when the answer has `errors`.
  - Bad input and network errors.
- [x] soapcall:
  - Listing operations with their fields, actions and SOAP versions.
  - A call that builds the envelope with escaping and sends Basic auth kept secret.
  - Fault reporting.
  - `--skeleton`, a body of your own and an endpoint override.
  - The SOAP 1.2 binding.
  - Bad choices, and a file that is not a WSDL.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
