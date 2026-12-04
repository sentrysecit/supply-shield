"""Variables de configuración de la protección del proxy (D1-4, S47-S49)."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from supply_shield.config import Settings

_ENV_EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"
_VARIABLES = (
    "SUPPLY_SHIELD_MAX_REQUEST_BYTES",
    "SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS",
    "SUPPLY_SHIELD_RATE_LIMIT_PER_MINUTE",
    "SUPPLY_SHIELD_RATE_LIMIT_FAIL_OPEN",
    "SUPPLY_SHIELD_RATE_LIMIT_BACKEND",
    "SUPPLY_SHIELD_DOWNLOAD_MAX_SECONDS",
    "SUPPLY_SHIELD_EXPOSE_DOCS",
    "SUPPLY_SHIELD_ARTIFACT_CACHE_ENABLED",
    "SUPPLY_SHIELD_ARTIFACTS_MAX_BYTES",
    "SUPPLY_SHIELD_CACHE_BACKEND",
    "SUPPLY_SHIELD_CACHE_REDIS_TIMEOUT_SECONDS",
)


def test_defaults_are_safe() -> None:  # S47
    settings = Settings(_env_file=None)
    assert 0 < settings.max_request_bytes <= 50 * 1024 * 1024
    assert 0 < settings.request_timeout_seconds <= 120
    assert settings.rate_limit_per_minute > 0
    assert settings.rate_limit_fail_open is True
    assert settings.rate_limit_backend == "memory"
    assert settings.download_max_seconds == 3600
    assert settings.expose_docs is False


def test_values_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPPLY_SHIELD_MAX_REQUEST_BYTES", "2048")
    monkeypatch.setenv("SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS", "5")
    monkeypatch.setenv("SUPPLY_SHIELD_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("SUPPLY_SHIELD_RATE_LIMIT_FAIL_OPEN", "false")
    monkeypatch.setenv("SUPPLY_SHIELD_RATE_LIMIT_BACKEND", "redis")
    settings = Settings(_env_file=None)
    assert settings.max_request_bytes == 2048
    assert settings.request_timeout_seconds == 5
    assert settings.rate_limit_per_minute == 100
    assert settings.rate_limit_fail_open is False
    assert settings.rate_limit_backend == "redis"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_request_bytes", 0),
        ("max_request_bytes", -1),
        ("request_timeout_seconds", 0),
        ("request_timeout_seconds", -1),
        ("rate_limit_per_minute", 0),
        ("rate_limit_backend", "memcached"),
    ],
)
def test_invalid_values_stop_the_startup(field: str, value: object) -> None:  # S48
    with pytest.raises(ValidationError):
        Settings.model_validate({"_env_file": None, field: value})


# S99: ``inf > 0`` es verdadero, así que sin estas reglas un timeout infinito apagaría el
# límite sin fallar. Cada límite tiene además un tope superior razonable.
_TIMEOUTS = (
    "request_timeout_seconds",
    "download_max_seconds",
    "upstream_connect_timeout_seconds",
    "upstream_read_timeout_seconds",
    "osv_timeout_seconds",
    "analyzer_timeout_seconds",
    "cache_redis_timeout_seconds",
)


@pytest.mark.parametrize("field", _TIMEOUTS)
@pytest.mark.parametrize("value", ["inf", "-inf", "nan", 1e308, 1e400, "", " "])
def test_timeouts_reject_infinite_and_absurd_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"_env_file": None, field: value})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("request_timeout_seconds", 3601),
        ("download_max_seconds", 86_401),
        ("download_max_seconds", 0),
        ("max_request_bytes", 1_073_741_825),  # > 1 GiB
        ("rate_limit_per_minute", 1_000_001),
        ("max_request_bytes", "inf"),
        ("rate_limit_per_minute", "nan"),
    ],
)
def test_limits_have_an_upper_bound(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"_env_file": None, field: value})


def test_rate_limit_fails_open_by_default() -> None:  # S100: decisión fijada
    assert Settings(_env_file=None).rate_limit_fail_open is True


@pytest.mark.parametrize("variable", _VARIABLES)
def test_variables_are_documented_in_env_example(variable: str) -> None:  # S49
    assert f"{variable}=" in _ENV_EXAMPLE.read_text(encoding="utf-8")


@pytest.mark.parametrize("url", ["http://redis:6379/0", "redis//localhost", "localhost:6379"])
def test_redis_url_must_be_a_redis_url(url: str) -> None:
    with pytest.raises(ValidationError, match="redis_url"):
        Settings(_env_file=None, redis_url=url)


@pytest.mark.parametrize(
    "url",
    [
        "redis://:secret@redis:6379/0",  # sin TLS
        "rediss://redis:6379/0",  # sin credenciales
    ],
)
def test_production_redis_rate_limit_requires_tls_and_credentials(url: str) -> None:
    with pytest.raises(ValidationError, match="rediss"):
        Settings(
            _env_file=None, environment="production", rate_limit_backend="redis", redis_url=url
        )


@pytest.mark.parametrize(
    "url", ["rediss://:secret@redis:6379/0", "rediss://proxy:secret@redis:6379/0"]
)
def test_production_redis_rate_limit_with_tls_and_credentials_is_valid(url: str) -> None:
    settings = Settings(
        _env_file=None, environment="production", rate_limit_backend="redis", redis_url=url
    )
    assert settings.redis_url == url


def test_development_and_memory_backend_accept_plain_redis() -> None:
    assert Settings(_env_file=None, rate_limit_backend="redis").redis_url.startswith("redis://")
    assert Settings(_env_file=None, environment="production").rate_limit_backend == "memory"


# Caché de artefactos en disco y backend de caché (D5-7).


def test_cache_settings_defaults() -> None:
    settings = Settings(_env_file=None)
    assert settings.artifact_cache_enabled is False
    assert settings.artifacts_max_bytes == 2 * 1024**3
    assert settings.cache_backend == "memory"
    assert settings.cache_redis_timeout_seconds == 0.25


def test_cache_settings_are_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SUPPLY_SHIELD_ARTIFACT_CACHE_ENABLED", "true")
    monkeypatch.setenv("SUPPLY_SHIELD_ARTIFACTS_MAX_BYTES", "1048576")
    monkeypatch.setenv("SUPPLY_SHIELD_CACHE_BACKEND", "redis")
    monkeypatch.setenv("SUPPLY_SHIELD_CACHE_REDIS_TIMEOUT_SECONDS", "1.5")
    settings = Settings(_env_file=None)
    assert settings.artifact_cache_enabled is True
    assert settings.artifacts_max_bytes == 1048576
    assert settings.cache_backend == "redis"
    assert settings.cache_redis_timeout_seconds == 1.5


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("artifacts_max_bytes", 0),
        ("artifacts_max_bytes", -1),
        ("cache_redis_timeout_seconds", 0),
        ("cache_redis_timeout_seconds", -1),
        ("cache_backend", "memcached"),
    ],
)
def test_cache_settings_reject_invalid_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"_env_file": None, field: value})


@pytest.mark.parametrize("value", ["", " ", "not-a-number"])
def test_cache_redis_timeout_rejects_non_numeric_values(value: object) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"_env_file": None, "cache_redis_timeout_seconds": value})


@pytest.mark.parametrize(
    "url",
    [
        "redis://localhost:6379/0",
        "redis://:pw@localhost:6379/0",
    ],
)
def test_production_redis_cache_backend_requires_tls_and_credentials(url: str) -> None:
    with pytest.raises(ValidationError, match="rediss"):
        Settings(
            _env_file=None,
            environment="production",
            cache_backend="redis",
            redis_url=url,
        )


def test_production_redis_cache_backend_with_tls_and_credentials_is_valid() -> None:
    settings = Settings(
        _env_file=None,
        environment="production",
        cache_backend="redis",
        redis_url="rediss://:pw@host:6379/0",
    )
    assert settings.cache_backend == "redis"
    assert settings.redis_url == "rediss://:pw@host:6379/0"
