# Utility box, batch 11: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Kafka part of the pipelines group: `kafkalag`, `kafkatopics`, `kafkaproduce`,
`schemaregistry` and `avrodecode`.

**Architecture:** Four-file folders on the `kit util` block. The Kafka tools copy the
connection settings block of `kafkatail` (bootstrap, security, SASL, TLS) with their own
prefix and use `confluent_kafka.AdminClient`, `Consumer` or `Producer`. The registry tools
talk to the Confluent Schema Registry REST API with `urllib`.

**Tech Stack:** Python 3.12; `confluent-kafka>=2.6,<3`, `fastavro>=1.9,<2`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- `kafkalag`, `kafkatopics`, `schemaregistry` and `avrodecode` are read-only: no offset
  commits, no topic or config changes, no schema registration.
- `kafkaproduce` is the one tool that writes. It sends only what the file or flags give it,
  waits for every delivery report with `acks=all`, and `--dry-run` sends nothing.
- Passwords, SASL secrets and registry logins never appear in output.

## Design decisions (A/B)

- **Admin calls.** A: `confluent_kafka.AdminClient` (`describe_consumer_groups`,
  `list_consumer_group_offsets`, `list_offsets`, `describe_topics`, `describe_configs`).
  B: `kafka-python`. kafkatail already ships `confluent-kafka`, and B is unmaintained for new
  brokers, so **A chosen**.
- **Protobuf in avrodecode.** A: compile the registry's `.proto` text at run time (needs
  `protoc` or `grpcio-tools`). B: decode the wire format without a schema, showing field
  numbers, wire types and values. A breaks the one-script promise, so **B chosen**: framing,
  schema id and message indexes are read, and the fields are printed by number.
- **Registry compatibility check.** Ask the registry itself (`POST /compatibility/...`) rather
  than reimplementing Avro, JSON Schema and Protobuf rules locally.

## Review Focus

1. A consumer group with a partition that has never committed: lag is the whole partition
   (end minus start), shown as "no commit". Test in Task 1.
2. A topic with an offline partition (leader -1): exit 1 and named. Test in Task 2.
3. A produce file with a bad JSON line: refused before anything is sent. Test in Task 3.
4. Registry 404 for a subject: exit 2 NO_SUBJECT, not a crash. Test in Task 4.
5. Bytes that are not Confluent-framed: avrodecode says so instead of decoding garbage.
   Test in Task 5.

---

### Task 1: kafkalag (check)

- [x] Tests (fake AdminClient): lag per partition, total per group, owner per partition,
  "no commit" partitions, `--warn` threshold gives exit 1, unknown group exit 2, all groups
  when none named.
- [x] Implement; live step: a group consumes part of `orders`, lag shown and exit 1 at
  `--warn 1`.

### Task 2: kafkatopics (check)

- [x] Tests: partitions, replication factor, under-replicated and offline partitions, leader
  skew per broker, key configs (retention, cleanup, min.insync.replicas), pattern filter.
- [x] Implement; live step.

### Task 3: kafkaproduce (check)

- [x] Tests (fake Producer): lines and JSON-lines files with key, headers and partition;
  `--value`/`--key`/`--header`; `--count`; delivery errors exit 1; bad line refused before
  sending; `--dry-run` sends nothing.
- [x] Implement; live step: produce then read back with kafkatail.

### Task 4: schemaregistry (check)

- [x] Tests (fake HTTP): subjects with latest version, id and type; one subject's versions;
  `--check` with a compatible and an incompatible schema; 404 and 401 mapped to exits 2 and 3.
- [x] Implement; live step against a Schema Registry container.

### Task 5: avrodecode (oneshot)

- [x] Tests: Confluent-framed Avro with a schema file; registry lookup (fake); Avro object
  container file; Protobuf wire decoding with message indexes; hex and base64 input;
  unframed bytes reported.
- [x] Implement; live step: decode a message produced with a registered schema.

### Task 6: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
