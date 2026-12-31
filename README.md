# Oneclick Drift

Find where an email provider changed a one-click unsubscribe link. Compare a draft EML and its delivered copy offline, without logging link values or visiting an endpoint.

[![Checks](https://github.com/rhfardin/oneclick-drift/actions/workflows/checks.yml/badge.svg)](https://github.com/rhfardin/oneclick-drift/actions/workflows/checks.yml) · [MIT](LICENSE) · Python 3.11+ · [v0.3.0](https://github.com/rhfardin/oneclick-drift/releases/tag/v0.3.0)

## Try it in under a minute

Download [`oneclick-drift.pyz`](https://github.com/rhfardin/oneclick-drift/releases/download/v0.3.0/oneclick-drift.pyz) and run the built-in synthetic example with Python 3.11 or later. The demo reads no customer files and writes no output files.

```sh
python3 oneclick-drift.pyz --demo
python3 oneclick-drift.pyz --help
```

The [release](https://github.com/rhfardin/oneclick-drift/releases/tag/v0.3.0) also includes a wheel, source archive and `SHA256SUMS`. Compare the download with the matching digest before running. The examples below use a source checkout. Replace `python3 oneclick_drift.py` with `python3 oneclick-drift.pyz` to use the archive with your own files.

## Reproduce a tracking rewrite

```sh
python3 oneclick_drift.py examples/draft.eml examples/received.eml
```

The example exits 1. Both copies contain an HTTPS link and the expected POST instruction. The received message declares both list headers together. The comparison still reports

```json
{"compared":true,"changed":["host","path","query"],"review":true}
```

The report above is an excerpt. Use two captures of the **same personalized message** for a meaningful comparison. Per-recipient tokens often differ intentionally. Changes warrant review and can be legitimate.

## How to read the report

[LIST-Unsubscribe parsers](https://github.com/planetaryescape/list-unsubscribe) extract an action from a message. This tool compares consecutive points in the delivery path. [Nodemailer issue 1654](https://github.com/nodemailer/nodemailer/issues/1654) illustrates why the serialized header matters.

- `before.errors` and `after.errors` cover duplicates, missing fields, unsupported URI syntax and malformed POST values. An unsigned draft is allowed.
- `after.joint_h_declaration` checks for both field names in a single DKIM-Signature `h=` list. Two partial declarations do not qualify. **This is a text check only.** The example signature is a placeholder. Authentication, signer identity and actual endpoint behavior require separate checks. See [RFC 8058](https://datatracker.ietf.org/doc/html/rfc8058).
- `changed` lists differences in host, explicit port, path, raw query, mailto links or scheme order. Host case is normalized. If parsing failed, `compared` is false and an empty change list is inconclusive.

The parser supports one angle-bracketed HTTPS URI with an ASCII DNS-style host and optional comma-separated mailto entries. It deliberately flags unsupported forms such as comments, fragments and IPv6 literals. The CLI stops reading at the header boundary and limits headers to 256 KiB. It performs no DNS lookups or HTTP requests.

Exit 0 means the supported checks passed, 1 requests review and 2 signals an input error. Keep raw messages and unique tokens outside your repository.

## Locate a rewrite that disappeared by delivery

```sh
python3 oneclick_drift.py examples/draft.eml examples/received.eml examples/restored.eml --format text
```

The first and final URLs match, but the middle capture went through a tracking rewrite. The command returns 1 and prints these transitions.

```text
1 -> 2  host, path, query
  query keys added 1, removed 1, same order False
2 -> 3  host, path, query
  query keys added 1, removed 1, same order False
```

Pass 2–32 EMLs in delivery order. The default JSON report preserves the first-to-last comparison. `captures` lists structural findings in order. `hops` describes each transition. `first_change_at` is the one-based destination capture of the first comparable endpoint change, or `null`. Missing or malformed captures still trigger review. A clean final comparison alone cannot clear an earlier finding.

`query_detail` counts changes to raw parameter names with repeated keys retained. It reports whether key order is identical and whether the `?` delimiter changed. A new value with the same keys still triggers review. No parameter names, values or domains are emitted.

## Check the delivered copy alone

```sh
python3 oneclick_drift.py --check examples/restored.eml --expect-host mail.example.test
```

This passes the structural checks. `--expect-host` accepts an exact ASCII hostname, compared case-insensitively. Repeat the option for multiple allowed final hosts. The policy ignores ports and applies only to the last capture. No wildcard or implicit subdomain match is performed. A single capture has `before: null` and `compared: false`. Use `review` for the decision. Confirm authentication and actual delivery separately.

## Automation and development

Use the exit status as the gate. A completed check prints JSON by default with `schema_version` set to `1` and a boolean `review`. Exit 0 means the selected checks passed, 1 means review and 2 means invalid input or an operational error. Handle exit 2 separately before reading stdout.

To install the command inside an active virtual environment, run these commands from the repository root.

```sh
python3 -m pip install .
oneclick-drift --demo
python3 -m unittest -v
python3 tools/load_check.py
```

See [release changes](CHANGELOG.md), [operating limits and private reporting](SECURITY.md) and [starter tasks for contributors](CONTRIBUTING.md).

## New in 0.3.0

Use repeatable `--allow-hop-host HOST` to enforce an exact allowlist on every usable HTTPS endpoint, including the draft and intermediate captures. Keep `--expect-host` to apply a separate final policy. The report identifies each violating capture without printing its URL.
