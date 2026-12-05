# Utility box, batch 4: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the rest of the network group: `proxycheck`, `netpath`, `ntpcheck`, `sshcheck`,
`tcprelay` and `wsprobe`.

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block, as in
batches 1 to 3. No change to `debox_kit`, the block or debox.

**Tech Stack:** Python 3.12; stdlib for `proxycheck`, `netpath`, `ntpcheck` and `tcprelay`;
`paramiko` for `sshcheck`; `websockets` for `wsprobe`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. Batches 1 to 3 were named in
the list doc; after them the list doc leaves the order open, so later batches follow the list
doc's own order, one group (or part of one) per PR.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds (Python 3.12 only, one `.env`
  prefix, empty or `<placeholder>` values, lazy `need(...)`, exit codes 0/1/2/3/4/130, the
  `kit-utility-report` v1 JSON, no secret in any output).
- Dependencies get a lower bound and a cap on the next major, and join the toolkit `utils`
  dependency group so the tests run against the real library.

## Design decisions (A/B)

- **sshcheck.** A: parse the server's plain-text banner and `KEXINIT` ourselves (stdlib) and skip
  the host key. B: `paramiko`, which already ships in the `sftp` tool. The host key fingerprint
  and the offered login methods need a real key exchange, so **B chosen**; the algorithm lists
  still come from the server's `KEXINIT`, which paramiko keeps after the handshake.
- **wsprobe.** A: our own RFC 6455 handshake and framing (about 150 lines). B: `websockets`
  (pure Python, sync client, proxy support since 15.0). **B chosen**: less code to get wrong
  (masking, fragmentation, close handshake) and the tests can use its sync server.
- **netpath.** A: raw ICMP sockets (need root or admin). B: run the system `ping` and
  `traceroute` / `tracert` / `tracepath` and read their output, plus TCP-connect timing that works
  where ICMP is blocked. **B chosen**: no privileges, same behaviour on Linux and Windows.
- **proxycheck egress IP.** The egress IP comes from an IP echo URL (`PROXYCHECK_ECHO_URL`,
  default `https://api.ipify.org`), fetched direct and through the proxy. `--no-egress` skips it
  for boxes that must not call outside.

## Review Focus

1. `NO_PROXY` entries like `.corp.local`, `*.corp.local`, `10.0.0.0/8` and `localhost`:
   `proxycheck` says the URL is bypassed and which entry matched. Test in Task 1.
2. A host where ICMP is dropped: `netpath` still reports TCP connect times and warns that ping got
   no answer, instead of failing outright. Test in Task 2.
3. An NTP server that does not answer (UDP 123 blocked): exit 1 `NO_ANSWER` with a hint, not a
   hang. Test in Task 3.
4. A server offering only `publickey`: `sshcheck` lists it and, with only a password set, says the
   login test cannot work (exit 3 `LOGIN_REFUSED`). Test in Task 4.
5. `tcprelay` with the target down: the client connection is closed and logged, the relay keeps
   serving. Test in Task 5.

---

### Task 1: proxycheck (check, stdlib)

- [x] Tests: proxy chosen per scheme from the environment; `NO_PROXY` suffix, wildcard, CIDR and
  `*` matches name the entry; fetch direct and via a local fake proxy; egress IPs reported and
  compared; proxy 407 → exit 3 `PROXY_REFUSED`; proxy password scrubbed; `--no-egress`.
- [x] Implement `proxycheck.py`.

### Task 2: netpath (check, stdlib)

- [x] Tests: ping output parsed on Linux and Windows samples (loss, min/avg/max, jitter);
  traceroute and tracert samples parsed into hops; TCP timing against a local port; ICMP silent
  but TCP fine → warning and exit 0; nothing answers → exit 1 `UNREACHABLE`; missing command →
  warning.
- [x] Implement `netpath.py`.

### Task 3: ntpcheck (check, stdlib)

- [x] Tests: SNTP packet build and parse; offset and delay from the four timestamps; a local fake
  NTP server with a set skew: under warn → ok, over warn → warning, over max → exit 1
  `CLOCK_SKEW`; no answer → exit 1 `NO_ANSWER`; Kiss-o'-Death / stratum 0 → exit 1 `NOT_SYNCED`.
- [x] Implement `ntpcheck.py`.

### Task 4: sshcheck (check, paramiko)

- [x] Tests (fake paramiko transport): banner, host key SHA256 fingerprint, offered methods,
  algorithm lists; weak algorithms warned; `SSHCHECK_FINGERPRINT` mismatch → exit 1
  `HOST_KEY_MISMATCH`; login ok; bad password → exit 3 `LOGIN_REFUSED`; password scrubbed. One
  test against a real paramiko server on localhost.
- [x] Implement `sshcheck.py`.

### Task 5: tcprelay (server, stdlib)

- [x] Tests: bytes relayed both ways with a local echo server; connection open and close events
  with byte counts; `TCPRELAY_ALLOW` refuses other peers; target down → client closed, event
  logged, relay still serving; bad `TCPRELAY_TARGET` → exit 2.
- [x] Implement `tcprelay.py`.

### Task 6: wsprobe (check, websockets)

- [x] Tests (local `websockets` sync server): connect, send, reply printed with timings; no reply
  before timeout → exit 1 `NO_REPLY`; HTTP 401/403 on upgrade → exit 3 `REFUSED`; not a
  WebSocket endpoint → exit 1 `NOT_WEBSOCKET`; header secret scrubbed.
- [x] Implement `wsprobe.py`.

### Task 7: docs and checks

- [x] `UTIL_NOTES` for the six, README rows, regenerate READMEs, run all checks.
