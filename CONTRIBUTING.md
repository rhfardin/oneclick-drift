# Contributing to Oneclick Drift

Use Python 3.11 or later and a virtual environment. Start with invented data in a temporary directory. Keep real mail, lists, credentials, logs and personal paths out of the repository.

```sh
python3 -m oneclick_drift --demo
python3 -m unittest -v
python3 tools/load_check.py
python3 -m pip install ruff==0.17.8
ruff check .
ruff format --check .
```

The demo and tests run offline with the Python standard library.

## Two small starting points

1. Add a query with repeated keys in a different order. Assert count changes, key order and the absence of raw values.
2. Exercise a four-capture chain with a missing intermediate field. Assert the affected hop is inconclusive.

Start at [`difference`](oneclick_drift.py) and the existing [unit tests](test_drift.py). Use [test_cli.py](test_cli.py) to cover exit status and visible output from a separate working directory.

## Before opening a pull request

- Reproduce the previous behavior with a focused test. Include one case that should pass and one that should fail.
- Explain which input or decision changed. Keep report keys compatible or document the migration. Add a synthetic example for new CLI flags.
- Run the commands above. Build the single-file app with `python3 tools/build_zipapp.py` and check `python3 -I dist/oneclick-drift.pyz --demo`.
- Report security problems [privately](SECURITY.md). For ordinary bugs include OS, Python version, exact command and a tiny invented reproduction.
