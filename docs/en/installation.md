# Installation and development setup

> This guide is intentionally conservative. The repository's packaging metadata and supported installation procedure must be checked before publishing copy-paste installation commands.

## Prerequisites

The maintainer's recent development environment:
- Ubuntu 26.04.1 LTS
- Python 3.14.4
- `venv`
- pytest 9.2.0

These versions are observations, not a formal support promise.

## Create a virtual environment

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Install the project and development dependencies from the repository root:

```bash
python -m pip install -e ".[dev]"
```

The `pyproject.toml` file declares the setuptools build backend, runtime dependencies, optional development dependencies, and the `proxy-manager` command-line entry point. Editable installation is intended for development.

## Verify the environment

```bash
python --version
python -m pytest --version
```

Run the test suite using the project's documented test dependencies and configuration:

```bash
pytest -q
```

## Packaging checklist before release

- [ ] Confirm `pyproject.toml` build backend and package metadata.
- [ ] Test the declared Python 3.11+ requirement across supported Python versions.
- [ ] Declare runtime and optional dependencies.
- [ ] Verify a clean install in a fresh virtual environment.
- [ ] Verify the `proxy-manager` console entry point.
- [ ] Document OS-specific dependencies, if any.
- [ ] Add CI for the supported Python versions.
