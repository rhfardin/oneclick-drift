# Contributing to Oneclick Drift

Add a synthetic test where a provider reorders mailto and HTTPS entries without changing either URI. Assert only the scheme order changes.

Use a short, invented input that someone else can run offline. Keep live exports, personal data, identifiers and credentials out of issues, commits and logs. Use `example.test` for mail and URLs.

1. Fork the project and create a feature branch.
2. Add a regression case to `test_drift.py`. Show the expected output and what happens today.
3. Run `python3 -m unittest -v` and the README example. Keep the runtime dependency-free.
4. In your pull request, explain the behavior change and any effect on existing scripts. Update the example if output changes.
