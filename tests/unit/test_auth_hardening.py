"""Tokens mal formados en la autenticación de proyecto (D1-4, S87).

La verificación de un token cuesta un pbkdf2 por proyecto: un token gigante no debe
llegar al almacén. Las formas ambiguas se rechazan con 401.
"""

import asyncio
import threading
import time
from pathlib import Path
from typing import Annotated

import httpx
import pytest
from fastapi import Depends, FastAPI

from supply_shield.api import auth
from supply_shield.api.auth import Project, YamlTokenStore, get_request_context, hash_token
from supply_shield.config import Settings
from supply_shield.core.request_context import RequestContext
from supply_shield.main import create_app

_TOKEN = "valid-project-token"  # noqa: S105 - token de prueba


class _CountingStore:
    """Almacén que cuenta cuántas veces se le pide verificar."""

    def __init__(self) -> None:
        self.calls = 0

    async def verify(self, token: str) -> str | None:
        self.calls += 1
        return "project" if token == _TOKEN else None


def _client(store: _CountingStore) -> httpx.AsyncClient:
    app = FastAPI()
    app.state.token_store = store

    @app.get("/ping")
    async def ping(
        context: Annotated[RequestContext, Depends(get_request_context)],
    ) -> dict[str, str]:
        return {"project": context.project}

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest.mark.parametrize("token", ["a" * 1_000_000, "a" * 4097], ids=["1mb", "4097"])
async def test_huge_token_is_rejected_without_hashing(token: str) -> None:
    store = _CountingStore()
    async with _client(store) as client:
        response = await client.get("/ping", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert store.calls == 0


@pytest.mark.parametrize(
    "authorization",
    ["Bearer", "Bearer ", "Bearer    ", "Token abc", "Bearer a b"],
)
async def test_malformed_authorization_is_401(authorization: str) -> None:
    async with _client(_CountingStore()) as client:
        response = await client.get("/ping", headers={"Authorization": authorization})
    assert response.status_code == 401


async def test_two_authorization_headers_are_rejected() -> None:
    async with _client(_CountingStore()) as client:
        response = await client.get(
            "/ping",
            headers=[("Authorization", f"Bearer {_TOKEN}"), ("Authorization", "Bearer other")],
        )
    assert response.status_code == 401


async def test_token_in_the_query_string_is_ignored() -> None:
    async with _client(_CountingStore()) as client:
        response = await client.get(f"/ping?token={_TOKEN}&access_token={_TOKEN}")
    assert response.status_code == 401


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
async def test_scheme_is_case_insensitive(scheme: str) -> None:
    async with _client(_CountingStore()) as client:
        response = await client.get("/ping", headers={"Authorization": f"{scheme} {_TOKEN}"})
    assert response.status_code == 200


# --- pbkdf2 fuera del event loop (auditoría C-1) --------------------------------


def _yaml_store(count: int = 3) -> YamlTokenStore:
    return YamlTokenStore(
        [Project(name=f"p{index}", token_hash=hash_token(f"tok-{index}")) for index in range(count)]
    )


async def test_token_hashing_runs_outside_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    on_main_thread: list[bool] = []
    real = auth.verify_token

    def spy(token: str, stored: str) -> bool:
        on_main_thread.append(threading.current_thread() is threading.main_thread())
        return real(token, stored)

    monkeypatch.setattr(auth, "verify_token", spy)
    assert await _yaml_store().verify("tok-1") == "p1"
    assert on_main_thread
    assert not any(on_main_thread)


async def test_verified_token_is_not_hashed_again(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _yaml_store()
    calls = 0
    real = auth.verify_token

    def counting(token: str, stored: str) -> bool:
        nonlocal calls
        calls += 1
        return real(token, stored)

    monkeypatch.setattr(auth, "verify_token", counting)
    assert await store.verify("tok-2") == "p2"
    first = calls
    assert await store.verify("tok-2") == "p2"
    assert calls == first


async def test_invalid_tokens_are_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _yaml_store(1)
    calls = 0

    def counting(token: str, stored: str) -> bool:
        nonlocal calls
        calls += 1
        return False

    monkeypatch.setattr(auth, "verify_token", counting)
    assert await store.verify("bad") is None
    assert await store.verify("bad") is None
    assert calls == 2


async def test_concurrent_verifications_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    active = peak = 0
    lock = threading.Lock()

    def slow(token: str, stored: str) -> bool:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return False

    monkeypatch.setattr(auth, "verify_token", slow)
    store = _yaml_store(1)
    await asyncio.gather(*(store.verify(f"bad-{index}") for index in range(12)))
    assert peak <= auth._MAX_CONCURRENT_VERIFICATIONS


async def test_slow_token_check_times_out_without_blocking_other_routes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def slow(token: str, stored: str) -> bool:
        time.sleep(0.3)
        return False

    monkeypatch.setattr(auth, "verify_token", slow)
    projects = tmp_path / "projects.yaml"
    projects.write_text(
        f"projects:\n  - name: p\n    token_hash: '{hash_token('x')}'\n", encoding="utf-8"
    )
    settings = Settings.model_validate(
        {"_env_file": None, "projects_file": projects, "request_timeout_seconds": 0.1}
    )
    transport = httpx.ASGITransport(app=create_app(settings))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        pending = asyncio.create_task(
            client.get("/npm/express", headers={"Authorization": "Bearer wrong"})
        )
        await asyncio.sleep(0.02)
        started = time.perf_counter()
        health = await client.get("/healthz")
        elapsed = time.perf_counter() - started
        response = await pending
    assert health.status_code == 200
    assert elapsed < 0.15
    assert response.status_code == 504
