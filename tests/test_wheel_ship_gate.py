"""Release ship-gate: build the wheel + sdist, install into a fresh venv, import the API.

Skippable via ``pytest -m "not ship_gate"``. Requires network access (pip pulls
httpx from PyPI into the fresh venv). Runs in the full release suite.
"""
from __future__ import annotations

import subprocess
import sys
import venv
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


@pytest.mark.ship_gate
def test_wheel_builds_cleanly(tmp_path):
    """`python -m build --wheel --sdist` produces both artifacts with no error."""
    out = tmp_path / "build-out"
    _run(
        [sys.executable, "-m", "build", "--wheel", "--sdist", "--outdir", str(out)],
        cwd=REPO_ROOT,
    )
    # Wheel names always normalize '-' -> '_'; sdist name varies by setuptools
    # version, so match either form with a glob wildcard.
    wheels = list(out.glob("scan*primitives-0.1.0-*.whl"))
    sdists = list(out.glob("scan*primitives-0.1.0.tar.gz"))
    assert wheels, f"wheel not built; got: {list(out.iterdir())}"
    assert sdists, f"sdist not built; got: {list(out.iterdir())}"
    test_wheel_builds_cleanly._wheel = wheels[0]


@pytest.mark.ship_gate
def test_wheel_installs_into_fresh_venv(tmp_path):
    """`pip install <wheel>` into a brand-new venv resolves httpx and imports clean."""
    wheel = getattr(test_wheel_builds_cleanly, "_wheel", None)
    if wheel is None:
        pytest.skip("preceding build test did not produce a wheel")

    venv_dir = tmp_path / "fresh-venv"
    venv.create(venv_dir, with_pip=True, clear=True)
    pip = venv_dir / "bin" / "pip"

    _run([str(pip), "install", "--quiet", str(wheel)])  # resolves httpx from PyPI
    test_wheel_installs_into_fresh_venv._venv_dir = venv_dir


@pytest.mark.ship_gate
def test_installed_wheel_exposes_public_api(tmp_path):
    """The installed wheel exposes and exercises the full public API surface."""
    venv_dir = getattr(test_wheel_installs_into_fresh_venv, "_venv_dir", None)
    if venv_dir is None:
        pytest.skip("preceding install test did not build a venv")

    py = venv_dir / "bin" / "python"
    script = (
        "from scan_primitives import load_scope, Scope, ScanClient, OutOfScopeError;"
        "import scan_primitives;"
        "assert scan_primitives.__version__ == '0.1.0', scan_primitives.__version__;"
        "s = Scope.from_entries(['example.com', '203.0.113.0/24']);"
        "assert s.contains('api.example.com');"
        "assert s.contains('203.0.113.9');"
        "assert not s.contains('evil.net');"
        "c = ScanClient(s, rate_limit=5.0, proxy='http://127.0.0.1:8080');"
        "assert c.proxy == 'http://127.0.0.1:8080';"
        "assert issubclass(OutOfScopeError, Exception)"
    )
    _run([str(py), "-c", script])
