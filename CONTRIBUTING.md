# Contributing

1. Keep `mlpreflight` zero-dependency (Python 3.9+ standard library).
2. Run `python -m unittest discover -s tests -t . -v` before opening a PR.
3. Run `mlpreflight scan .` to verify no secrets or unintended findings remain.
