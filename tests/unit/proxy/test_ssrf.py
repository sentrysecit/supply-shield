"""Regresión SSRF sobre la allowlist de hosts de D1-1 (D1-4, S15-S18).

La frontera es ``validate_upstream_url``: aquí se prueban los destinos internos y las
formas engañosas que el modelo de amenazas lista y que ``test_upstream_client.py`` no
cubre todavía.
"""

import pytest

from supply_shield.config import Settings
from supply_shield.proxy.upstream import UpstreamHostError, validate_upstream_url

_HOSTS = Settings(_env_file=None).upstream_hosts


# S15 metadata de la nube, S16 servicios locales, S17 formas engañosas, S18 esquemas.
@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://localhost:6379/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://10.0.0.1/",
        "https://registry.npmjs.org@evil.com/",
        "https://registry.npmjs.org.evil.com/",
        "https://evil.com/registry.npmjs.org/",
        "https://evil.com?registry.npmjs.org",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://017700000001/",
        "https://REGISTRY.NPMJS.ORG.evil.com/",
        "file:///etc/passwd",
        "gopher://registry.npmjs.org/",
        "ftp://registry.npmjs.org/",
        "//registry.npmjs.org/relative",
    ],
)
def test_upstream_url_rejects_internal_and_deceptive_targets(url: str) -> None:
    with pytest.raises(UpstreamHostError):
        validate_upstream_url(url, _HOSTS)


# S65: trampas en el host. Decisión explícita: puerto no estándar, punto final, IDN y
# separadores raros se rechazan; las mayúsculas se normalizan.
@pytest.mark.parametrize(
    "url",
    [
        "https://registry.npmjs.org:6379/express",
        "http://registry.npmjs.org:22/express",
        "https://registry.npmjs.org./express",
        "https://evil.com" + chr(92) + "@registry.npmjs.org/",
        "https://r" + chr(0x0435) + "gistry.npmjs.org/express",  # e cirilica
        "https://xn--rgistry-9of.npmjs.org/express",
        "https://registry.npmjs.org%2eevil.com/",
        "https://registry.npmjs.org" + chr(0) + ".evil.com/",
    ],
)
def test_upstream_url_rejects_host_tricks(url: str) -> None:
    with pytest.raises(UpstreamHostError):
        validate_upstream_url(url, _HOSTS)


@pytest.mark.parametrize(
    "url",
    [
        "https://REGISTRY.NPMJS.ORG/express",
        "https://registry.npmjs.org:443/express",
        "http://registry.npmjs.org:80/express",
    ],
)
def test_upstream_url_normalizes_case_and_default_ports(url: str) -> None:
    assert validate_upstream_url(url, _HOSTS).host == "registry.npmjs.org"


@pytest.mark.parametrize(
    "url",
    [
        "https://registry.npmjs.org/express",
        "https://pypi.org/simple/django/",
        "https://files.pythonhosted.org/packages/ab/cd/x.whl",
    ],
)
def test_upstream_url_accepts_the_configured_registries(url: str) -> None:
    assert validate_upstream_url(url, _HOSTS).host in _HOSTS
