# Changes

## 0.3.0

Use repeatable `--allow-hop-host HOST` to enforce an exact allowlist on every usable HTTPS endpoint, including the draft and intermediate captures. Keep `--expect-host` to apply a separate final policy. The report identifies each violating capture without printing its URL.

## 0.2.0

Locate changes across up to 32 captures, including rewrites reversed before delivery. Check a single message or enforce exact final hosts. Query summaries omit names and values.

## Upgrading

Two-capture JSON retains its original fields. Use review across multiple captures. The final joint h= check only inspects a declaration and cannot authenticate a signature.

## Run the offline demo

Download `oneclick-drift.pyz` and check its digest against `SHA256SUMS`. Use Python 3.11 or later.

```sh
python3 oneclick-drift.pyz --demo
```

The wheel installs the `oneclick-drift` command. The source archive includes examples, tests and a synthetic load check. [See the guide and limits](https://github.com/rhfardin/oneclick-drift/tree/v0.2.0#readme).

## 0.1.0

Initial command-line preview.
