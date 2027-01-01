# Contributing to KeyRake

Thanks for helping improve KeyRake. The project is intentionally small: Python 3.10+ standard library plus the `git` CLI.

## Setup

```bash
git clone https://github.com/MhdShahin7/keyrake.git
cd keyrake
python -m pip install -e .
python -m pip install git-filter-repo   # only needed for purge tests
```

## Run the tests

```bash
python -m unittest discover -s tests -t . -v
```

All tests build throwaway git repositories in temp folders; they never touch your real history.

## Adding a detection rule

1. Add a `Rule` to `src/keyrake/rules.py` with a precise regex, severity, confidence and rotation URL.
2. Add a runtime-built synthetic example to `EXAMPLES` in `src/keyrake/cli.py` (never commit a provider-shaped literal).
3. Add a test in `tests/test_rules.py` with a known match and a lookalike/negative case.

## Pull requests

- Keep the core (`detect`, `gitindex`, `trail`, `verify`, `purge`) free of third-party dependencies.
- New behavior needs at least one meaningful test.
- Run `keyrake scan . --fail-on high` on your branch; the dogfood workflow must stay green.
- Do not commit real secrets, `.keyrake/expressions.txt`, or generated `demo-output/`.

## Security

KeyRake is read-only by default. `purge --execute` rewrites local history only, creates a bundle backup, and never pushes. Report security issues privately via GitHub Security Advisories.
