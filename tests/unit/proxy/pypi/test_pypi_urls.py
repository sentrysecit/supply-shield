"""Unit tests for rewriting file URLs through the proxy."""

import pytest

from supply_shield.proxy.pypi.models import DistributionFile
from supply_shield.proxy.pypi.urls import (
    is_proxyable_file_url,
    proxy_file_url,
    upstream_file_url,
)

UPSTREAM = "https://files.pythonhosted.org/packages/ab/cd/Django-5.0-py3-none-any.whl"


def _file(**overrides: object) -> DistributionFile:
    base: dict[str, object] = {"filename": "Django-5.0-py3-none-any.whl", "url": UPSTREAM}
    base.update(overrides)
    return DistributionFile(**base)  # type: ignore[arg-type]


def test_rewrites_host_and_preserves_sha256() -> None:
    url = proxy_file_url("http://proxy.test", _file(sha256="abc123"))
    assert url == (
        "http://proxy.test/pypi/packages/sha256/abc123/ab/cd/Django-5.0-py3-none-any.whl"
        "#sha256=abc123"
    )


def test_hash_is_not_in_a_query_so_pip_can_append_metadata() -> None:
    """pip pide ``<url sin fragmento>.metadata``: con una query quedaría ``?sha256=x.metadata``."""
    rewritten = proxy_file_url("http://proxy.test", _file(sha256="abc123"))
    assert rewritten is not None
    url = rewritten.split("#")[0]
    assert "?" not in url
    assert f"{url}.metadata".endswith("/Django-5.0-py3-none-any.whl.metadata")


def test_rewrite_without_hash_keeps_plain_url() -> None:
    url = proxy_file_url("http://proxy.test/", _file())
    assert url == "http://proxy.test/pypi/packages/ab/cd/Django-5.0-py3-none-any.whl"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/packages/x.whl",
        "http://files.pythonhosted.org/packages/ab/cd/x.whl",
        "https://files.pythonhosted.org/other/x.whl",
        "/packages/ab/cd/x.whl",
        "../../packages/ab/cd/x.whl",
    ],
)
def test_url_the_proxy_cannot_serve_is_not_rewritten(url: str) -> None:
    """Fail-closed: sin URL del proxy el archivo se quita del índice, no se sirve tal cual."""
    file = _file(url=url, sha256="abc")
    assert is_proxyable_file_url(file.url) is False
    assert proxy_file_url("http://proxy.test/", file) is None


def test_upstream_file_url_rebuilds_from_path() -> None:
    assert (
        upstream_file_url("/packages/ab/cd/x.whl")
        == "https://files.pythonhosted.org/packages/ab/cd/x.whl"
    )


def test_custom_files_base_url_supports_local_registry_and_rejects_mismatches() -> None:
    local_base = "http://pypiserver:8080"
    local_file = _file(
        url="http://pypiserver:8080/packages/demo-1.0-py3-none-any.whl#sha256=abc123",
        sha256="abc123",
    )
    assert is_proxyable_file_url(local_file.url, local_base) is True
    assert proxy_file_url("http://proxy.test", local_file, local_base) == (
        "http://proxy.test/pypi/packages/sha256/abc123/demo-1.0-py3-none-any.whl#sha256=abc123"
    )
    assert (
        upstream_file_url("packages/demo-1.0-py3-none-any.whl", local_base)
        == "http://pypiserver:8080/packages/demo-1.0-py3-none-any.whl"
    )
    # Wrong port, credentials, or invalid base URL must still fail closed.
    assert is_proxyable_file_url("http://pypiserver:9999/packages/demo.whl", local_base) is False
    assert (
        is_proxyable_file_url("http://user:pass@pypiserver:8080/packages/demo.whl", local_base)
        is False
    )
    assert is_proxyable_file_url("http://pypiserver:badport/packages/demo.whl", local_base) is False


def test_custom_files_base_url_with_path_prefix_round_trips() -> None:
    prefixed_base = "https://mirror.test/repo"
    prefixed_file = _file(
        url="https://mirror.test/repo/packages/ab/cd/demo-1.0-py3-none-any.whl",
        sha256="abc123",
    )
    assert is_proxyable_file_url(prefixed_file.url, prefixed_base) is True
    assert proxy_file_url("http://proxy.test", prefixed_file, prefixed_base) == (
        "http://proxy.test/pypi/packages/sha256/abc123/ab/cd/demo-1.0-py3-none-any.whl#sha256=abc123"
    )
    assert (
        upstream_file_url("packages/ab/cd/demo-1.0-py3-none-any.whl", prefixed_base)
        == "https://mirror.test/repo/packages/ab/cd/demo-1.0-py3-none-any.whl"
    )
    assert (
        is_proxyable_file_url("https://mirror.test/packages/ab/cd/demo.whl", prefixed_base) is False
    )
    assert (
        is_proxyable_file_url("https://mirror.test/repo2/packages/ab/cd/demo.whl", prefixed_base)
        is False
    )
