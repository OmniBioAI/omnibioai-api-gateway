"""/version reports the version the project declares.

pyproject.toml is the only place the version is written: a second declaration is a second thing to
drift. This test compares the route's answer with that file rather than with a literal, so it stays
true across releases, and reads the route through the app rather than through importlib.metadata,
which resolves only where the package is installed -- not in every test environment.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _declared():
    with PYPROJECT.open("rb") as fh:
        return tomllib.load(fh)["project"]["version"]


def test_version_route_reports_the_declared_version(client):
    body = client.get("/version").json()
    assert body["version"] == _declared(), (
        f"/version says {body['version']!r}, pyproject.toml declares {_declared()!r}"
    )


def test_the_version_is_declared_once(client):
    """A literal in the route would satisfy the test above and drift at the next release."""
    source = (Path(__file__).resolve().parent.parent / "app" / "main.py").read_text()
    assert f'"{_declared()}"' not in source and f"'{_declared()}'" not in source, (
        "the version is written literally in app/main.py as well as in pyproject.toml"
    )


def test_the_openapi_schema_reports_the_declared_version(client):
    """/version was not the only place a version is published: the schema and the docs pages read
    FastAPI's own `version`, which defaults to 0.1.0 when it is not passed."""
    info = client.get("/openapi.json").json()["info"]
    assert info["version"] == _declared(), (
        f"/openapi.json says {info['version']!r}, pyproject.toml declares {_declared()!r}"
    )
