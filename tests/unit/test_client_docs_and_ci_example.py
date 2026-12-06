"""Unit tests validating the D2-5 client guide and GitHub Actions CI example."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_GUIDE = REPO_ROOT / "docs" / "clientes.md"
CI_EXAMPLE = REPO_ROOT / "examples" / "github-actions.yml"


def _load_workflow() -> dict[object, Any]:
    data = yaml.safe_load(CI_EXAMPLE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_github_actions_example_is_valid_and_uses_least_privilege() -> None:
    """El ejemplo de CI parsea como YAML válido y respeta permisos mínimos."""
    workflow = _load_workflow()
    assert isinstance(workflow.get("name"), str)
    # PyYAML 1.1 carga la clave ``on`` como booleano ``True``.
    assert True in workflow or "on" in workflow
    assert workflow.get("permissions") == {"contents": "read"}
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict)
    assert {"node-dependencies", "python-dependencies"} <= set(jobs)


def test_github_actions_example_routes_through_proxy_and_runs_scan() -> None:
    """Cada job configura el prefijo correcto del proxy, usa secretos y corre ``scan``."""
    raw = CI_EXAMPLE.read_text(encoding="utf-8")
    assert "secrets.SUPPLY_SHIELD_TOKEN" in raw
    assert "/npm/" in raw
    assert "/pypi/simple" in raw
    assert "supply-shield scan package-lock.json" in raw
    assert "supply-shield scan uv.lock" in raw
    assert "--project" in raw
    assert "--format json" in raw
    # No deben existir tokens con el prefijo real ``ssp_`` hardcodeados en el ejemplo.
    assert re.search(r"ssp_[0-9a-f]{16}_", raw) is None


@pytest.mark.parametrize("client", ["npm", "pnpm", "yarn", "pip", "uv", "poetry"])
def test_client_guide_documents_every_required_package_manager(client: str) -> None:
    """La guía de clientes (D2-5) documenta los seis gestores requeridos."""
    text = CLIENT_GUIDE.read_text(encoding="utf-8")
    assert f"### `{client}`" in text


def test_client_guide_covers_scan_and_links_ci_example() -> None:
    """La guía explica ``supply-shield scan``, el ejemplo de CI y no filtra tokens reales."""
    text = CLIENT_GUIDE.read_text(encoding="utf-8")
    assert "examples/github-actions.yml" in text
    assert "supply-shield scan" in text
    assert "POST /api/v1/scan" in text
    assert "X-Supply-Shield-Decision" in text
    assert re.search(r"ssp_[0-9a-f]{16}_", text) is None
