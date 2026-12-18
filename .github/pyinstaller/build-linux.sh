#!/usr/bin/env bash
# Build the Linux standalone binary inside a manylinux_2_28 container (glibc 2.28).
# PyInstaller bundles the interpreter and its libraries, but not glibc.
# These can need any glibc symbol version up to the one of the build host,
# so the build host sets the oldest glibc that the binary supports.
# The python-build-standalone interpreter that uv installs ships a shared libpython,
# which PyInstaller requires and the manylinux interpreters in /opt/python lack.
#
# usage: build-linux.sh <python-version>, from the repository root.
set -euo pipefail

export UV_PYTHON_PREFERENCE=only-managed
# download from the python-build-standalone GitHub releases, not the uv default mirror
export UV_PYTHON_INSTALL_MIRROR=https://github.com/astral-sh/python-build-standalone/releases/download

uv venv --python "$1" --seed /tmp/venv
export PATH="/tmp/venv/bin:${PATH}"

python -m pip install --upgrade pip setuptools
pip install -r requirements.txt
pip install -e .[build]
pyinstaller --log-level DEBUG .github/pyinstaller/pyinstaller.spec
