# Contributing

1. `pip install -r requirements-dev.txt && pip install -e .`
2. Make your change with tests. New checks need a passing case and a failing case.
3. `pytest --cov` must pass with coverage at or above 85%.
4. `ruff check src tests` and `mypy src` should be clean.
5. Keep money as `Decimal`. Never introduce `float` for amounts.
6. Update `CHANGELOG.md` and the docs in `docs/`.
