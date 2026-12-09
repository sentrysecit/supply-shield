"""Entorno del informe: versiones, commit y RTT, sin red ni subprocesos reales (D1-5, área 3)."""

import subprocess
from collections.abc import Iterator, Sequence

import httpx
import pytest
import respx

import environment
from environment import UNAVAILABLE, collect, command_output, git_commit, rtt

NPM = "https://registry.npmjs.org/"


class FakeRun:
    """Sustituye ``subprocess.run`` y comprueba cómo se llama."""

    def __init__(self, outputs: dict[str, str | BaseException]) -> None:
        self.outputs = outputs
        self.calls: list[list[str]] = []

    def __call__(self, args: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs.get("shell") is not True
        assert kwargs["check"] is True
        assert isinstance(kwargs["timeout"], int | float)
        self.calls.append(list(args))
        outcome = self.outputs[" ".join(args[-2:])]
        if isinstance(outcome, BaseException):
            raise outcome
        return subprocess.CompletedProcess(list(args), 0, stdout=outcome, stderr="")


def _use(monkeypatch: pytest.MonkeyPatch, outputs: dict[str, str | BaseException]) -> FakeRun:
    fake = FakeRun(outputs)
    monkeypatch.setattr(subprocess, "run", fake)
    return fake


# --- S27 ---


def test_command_output_is_stripped(monkeypatch: pytest.MonkeyPatch) -> None:
    _use(monkeypatch, {"docker --version": "Docker version 27.0.1\n\n"})
    assert command_output(["docker", "--version"]) == "Docker version 27.0.1"


@pytest.mark.parametrize(
    ("status", "expected"), [("", "abc1234"), (" M bench/run.py\n", "abc1234+dirty")]
)
def test_git_commit_marks_dirty_tree(
    monkeypatch: pytest.MonkeyPatch, status: str, expected: str
) -> None:
    _use(monkeypatch, {"--short HEAD": "abc1234\n", "status --porcelain": status})
    assert git_commit() == expected


# --- S28 ---


@pytest.mark.parametrize(
    "outcome",
    [
        FileNotFoundError("docker"),
        subprocess.CalledProcessError(1, ["docker", "--version"]),
        subprocess.TimeoutExpired(["docker", "--version"], 10),
        "",
        "   \n",
    ],
)
def test_unavailable_command_never_raises(
    monkeypatch: pytest.MonkeyPatch, outcome: str | BaseException
) -> None:
    _use(monkeypatch, {"docker --version": outcome})
    assert command_output(["docker", "--version"]) == UNAVAILABLE


def test_git_commit_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _use(monkeypatch, {"--short HEAD": FileNotFoundError("git")})
    assert git_commit() == UNAVAILABLE


# --- S29 · RTT ---


def _ticks(*values: float) -> Iterator[float]:
    yield from values


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client() as client:
        yield client


@respx.mock
def test_rtt_is_median_of_samples(http: httpx.Client) -> None:
    respx.head(NPM).mock(return_value=httpx.Response(200))
    # Cinco muestras: 10, 50, 20, 30, 40 ms -> mediana 30 ms.
    ticks = _ticks(0, 0.010, 1, 1.050, 2, 2.020, 3, 3.030, 4, 4.040)
    assert rtt(NPM, http, clock=lambda: next(ticks)) == "30 ms (5/5)"


@respx.mock
def test_rtt_uses_successes_only(http: httpx.Client) -> None:
    respx.head(NPM).mock(
        side_effect=[
            httpx.ConnectError("x"),
            httpx.Response(200),
            httpx.ConnectTimeout("x"),
            httpx.Response(200),
            httpx.Response(200),
        ]
    )
    assert rtt(NPM, http).endswith("(3/5)")


@respx.mock
def test_rtt_without_successes_is_unavailable(http: httpx.Client) -> None:
    respx.head(NPM).mock(side_effect=httpx.ConnectError("x"))
    assert rtt(NPM, http) == UNAVAILABLE


@respx.mock
def test_rtt_counts_405_as_a_round_trip(http: httpx.Client) -> None:
    respx.head(NPM).mock(return_value=httpx.Response(405))
    assert rtt(NPM, http).endswith("(5/5)")


@respx.mock
def test_collect_reports_every_field(monkeypatch: pytest.MonkeyPatch, http: httpx.Client) -> None:
    monkeypatch.setattr(environment, "command_output", lambda _args: "1.0")
    monkeypatch.setattr(environment, "git_commit", lambda: "abc1234")
    respx.head(url__regex=r"https://.*").mock(return_value=httpx.Response(200))
    info = collect(http)
    for key in ("SO", "CPU", "RAM (Docker)", "Python", "Docker", "Locust", "uv", "Commit"):
        assert info[key], key
    assert info["Commit"] == "abc1234"
    assert {"RTT registry.npmjs.org", "RTT pypi.org", "RTT files.pythonhosted.org"} <= info.keys()
