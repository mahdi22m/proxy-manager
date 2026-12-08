# Installation and development setup

This guide covers installing Ubuntu Proxy Manager for normal use or development.

## Requirements

- Ubuntu or another Linux environment with Python 3.11 or newer.
- Git.
- Python virtual environment support (`venv`).

The project declares `requires-python = ">=3.11"` in `pyproject.toml`. This is the minimum declared Python version, not a guarantee that every Python or Linux distribution combination has been tested.

## Install system prerequisites

On Ubuntu:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv
```

Check your Python version:

```bash
python3 --version
```

## Get the source code

Clone the repository:

```bash
git clone https://github.com/mahdi22m/proxy-manager.git
cd proxy-manager
```

## Create and activate a virtual environment

Run these commands from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Activate the virtual environment again whenever you open a new terminal session for this project:

```bash
cd ~/proxy-manager
source .venv/bin/activate
```

## Install for normal use

Install the project and its runtime dependencies:

```bash
python -m pip install .
```

Verify the command-line entry point:

```bash
command -v proxy-manager
proxy-manager --help
```

## Install for development

If you plan to modify the source code or run the test suite, install the project in editable mode with its development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Verify the development environment:

```bash
python --version
python -m pytest --version
proxy-manager --help
```

Run the complete test suite from the repository root:

```bash
python -m pytest -q
```

## Leave the virtual environment

When you are finished:

```bash
deactivate
```

This only exits the Python virtual environment. It does not uninstall the project.

## Uninstall

With the project's virtual environment activated:

```bash
python -m pip uninstall ubuntu-proxy-manager
```

You can remove the virtual environment separately if you no longer need it. This does not remove the source repository.

## Notes

- The `proxy-manager` command is installed by the project console entry point.
- Runtime dependencies are declared in `pyproject.toml`; development dependencies are provided by the `dev` optional dependency group.
- The SQLite database and other runtime data are local project data. Back up anything you need before manually changing or removing project data.
- Installing the application does not enable a system-wide proxy, TUN mode, firewall rules, or routing changes.
- Only test proxy endpoints and destinations you are authorized to use.
