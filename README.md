# Oneclick Drift

Find where an email provider changed a one-click unsubscribe link. Compare a draft EML and its delivered copy offline, without logging link values or visiting an endpoint.

[![Checks](https://github.com/rhfardin/oneclick-drift/actions/workflows/checks.yml/badge.svg)](https://github.com/rhfardin/oneclick-drift/actions/workflows/checks.yml) · [MIT](LICENSE) · Python 3.11+ · v0.1.0 developer preview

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

[LIST-Unsubscribe parsers](https://github.com/planetaryescape/list-unsubscribe) extract an action from a message. This tool compares two points in the delivery path. [Nodemailer issue 1654](https://github.com/nodemailer/nodemailer/issues/1654) illustrates why the serialized header matters.

- `before.errors` and `after.errors` cover duplicates, missing fields, unsupported URI syntax and malformed POST values. An unsigned draft is allowed.
- `after.joint_h_declaration` checks for both field names in a single DKIM-Signature `h=` list. Two partial declarations do not qualify. **This is a text check only.** The example signature is a placeholder. Authentication, signer identity and actual endpoint behavior require separate checks. See [RFC 8058](https://datatracker.ietf.org/doc/html/rfc8058).
- `changed` lists differences in host, explicit port, path, raw query, mailto links or scheme order. Host case is normalized. If parsing failed, `compared` is false and an empty change list is inconclusive.

This preview supports one angle-bracketed HTTPS URI with an ASCII DNS-style host and optional comma-separated mailto entries. It deliberately flags unsupported forms such as comments, fragments and IPv6 literals. The CLI stops reading at the header boundary and limits headers to 256 KiB. It performs no DNS lookups or HTTP requests.

Exit 0 means the supported checks passed, 1 requests review and 2 signals an input error. Keep raw messages and unique tokens outside your repository.

## Install and test

Run the examples from the repository root. The Python code uses the standard library. To install the command in an active virtual environment and run the tests locally, use

```sh
python3 -m pip install .
oneclick-drift --help
python3 -m unittest -v
```

The installed command accepts the same arguments as `python3 oneclick_drift.py`. See the [implementation](oneclick_drift.py), [test data](examples/) and [contributor guide](CONTRIBUTING.md).
