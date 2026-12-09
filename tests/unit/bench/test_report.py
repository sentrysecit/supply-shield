"""Reporte del bench: CSV de Locust → tabla p50/p95/p99 (D1-5, área 2)."""

import json
import os
from pathlib import Path

import pytest
from structlog.testing import capture_logs

from report import (
    RunKey,
    Stats,
    aggregate,
    build_rows,
    generate,
    merge_analysis,
    overhead,
    read_stats,
    render_markdown,
    write_atomic,
)

MINUS = "\N{MINUS SIGN}"
DIRECT_1 = RunKey("npm", "direct", "none", 1)
COLD_1 = RunKey("npm", "proxy", "cold", 1)
WARM_1 = RunKey("npm", "proxy", "warm", 1)
HEADER = (
    "Type,Name,Request Count,Failure Count,Median Response Time,Average Response Time,"
    "Min Response Time,Max Response Time,Average Content Size,Requests/s,Failures/s,"
    "50%,66%,75%,80%,90%,95%,98%,99%,99.9%,99.99%,100%"
)


def _row(  # noqa: PLR0913, PLR0917 - una columna por argumento, como en el CSV
    name: str, count: int, failures: int, p50: str, p95: str, p99: str
) -> str:
    return (
        f"INSTALL,{name},{count},{failures},{p50},1,1,1,0,1,0,"
        f"{p50},{p50},{p50},{p50},{p95},{p95},{p95},{p99},{p99},{p99},{p99}"
    )


def _csv(tmp_path: Path, *rows: str, name: str = "x_stats.csv") -> Path:
    path = tmp_path / name
    path.write_text("\n".join((HEADER, *rows)) + "\n", encoding="utf-8")
    return path


def _stats(p50: float, p95: float, p99: float, ok: int = 100, failed: int = 0) -> Stats:
    return Stats(p50=p50, p95=p95, p99=p99, ok=ok, failed=failed)


# --- S13 / S14 · lectura ---


def test_read_stats_takes_locust_values_verbatim(fixtures: Path) -> None:
    stats = read_stats(fixtures / "locust_stats.real.csv", "npm")
    assert stats == Stats(p50=180, p95=900, p99=900, ok=12, failed=1)


def test_failed_row_only_feeds_failure_count(tmp_path: Path) -> None:
    path = _csv(
        tmp_path,
        _row("install:npm", 10, 0, "100", "200", "300"),
        _row("install:npm:failed", 5, 5, "5", "5", "5"),
        _row("install:pypi", 7, 0, "50", "60", "70"),
        "GET,npm:metadata,20,1,40,1,1,1,0,1,0,40,40,40,40,40,40,40,40,40,40,40",
        ",Aggregated,42,6,40,1,1,1,0,1,0,40,40,40,40,40,40,40,40,40,40,40",
    )
    assert read_stats(path, "npm") == Stats(p50=100, p95=200, p99=300, ok=10, failed=5)
    assert read_stats(path, "pypi") == Stats(p50=50, p95=60, p99=70, ok=7, failed=0)


def test_only_failures_gives_empty_percentiles(tmp_path: Path) -> None:
    path = _csv(tmp_path, _row("install:npm:failed", 4, 4, "5", "5", "5"))
    assert read_stats(path, "npm") == Stats(p50=None, p95=None, p99=None, ok=0, failed=4)


def test_missing_ecosystem_names_the_file(tmp_path: Path) -> None:
    path = _csv(tmp_path, _row("install:npm", 10, 0, "1", "2", "3"))
    with pytest.raises(ValueError, match=r"x_stats\.csv"):
        read_stats(path, "pypi")


def test_crlf_and_bom_are_read_like_the_original(fixtures: Path, tmp_path: Path) -> None:
    original = (fixtures / "locust_stats.real.csv").read_text(encoding="utf-8")
    path = tmp_path / "crlf_stats.csv"
    path.write_bytes(b"\xef\xbb\xbf" + original.replace("\n", "\r\n").encode())
    assert read_stats(path, "npm") == read_stats(fixtures / "locust_stats.real.csv", "npm")


# --- S20 / S21 · CSV degenerados ---


@pytest.mark.parametrize(
    "content",
    [
        "",
        HEADER + "\n",
        HEADER + "\n" + _row("install:npm", 10, 0, "N/A", "N/A", "N/A") + "\n",
        HEADER.replace("95%", "95th") + "\n" + _row("install:npm", 10, 0, "1", "2", "3") + "\n",
        HEADER + "\nINSTALL,install:npm,10,0\n",
        HEADER + "\n" + _row("install:npm", 10, 0, '"180,5"', "200", "300") + "\n",
        HEADER + "\n" + _row("install:npm", 10, 0, "abc", "200", "300") + "\n",
        HEADER + "\n" + _row("install:npm", 10, 0, "-1", "200", "300") + "\n",
        HEADER + "\n" + _row("install:npm", 10, 0, "300", "200", "300") + "\n",
        HEADER + "\n" + _row("install:npm", 10, 0, "100", "400", "300") + "\n",
        HEADER + "\n" + _row("install:npm", -3, 0, "100", "200", "300") + "\n",
    ],
    ids=[
        "empty",
        "header-only",
        "na",
        "renamed",
        "truncated",
        "decimal-comma",
        "non-numeric",
        "negative",
        "p50>p95",
        "p95>p99",
        "negative-count",
    ],
)
def test_degenerate_csv_is_rejected_naming_the_file(tmp_path: Path, content: str) -> None:
    path = tmp_path / "bad_stats.csv"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=r"bad_stats\.csv"):
        read_stats(path, "npm")


# --- S15 / S16 · sobrecosto ---


def test_overhead_is_signed_and_relative() -> None:
    direct = aggregate(DIRECT_1, [_stats(120, 140, 200)])
    slower = aggregate(WARM_1, [_stats(180, 120, 200)])
    assert overhead(slower, direct, "p50") == "+60 ms (+50 %)"
    # El informe usa el signo menos tipográfico (U+2212).
    assert overhead(slower, direct, "p95") == f"{MINUS}20 ms ({MINUS}14 %)"


def test_overhead_without_direct_is_explained() -> None:
    proxy = aggregate(WARM_1, [_stats(180, 200, 300)])
    assert overhead(proxy, None, "p50") == "— (sin direct)"


def test_overhead_against_zero_direct_is_explained() -> None:
    proxy = aggregate(WARM_1, [_stats(180, 200, 300)])
    direct = aggregate(DIRECT_1, [_stats(0, 0, 0)])
    assert overhead(proxy, direct, "p50") == "— (direct = 0)"


def test_overhead_against_invalid_direct_is_explained() -> None:
    proxy = aggregate(WARM_1, [_stats(180, 200, 300)])
    direct = aggregate(DIRECT_1, [_stats(100, 150, 200, ok=90, failed=10)])
    assert overhead(proxy, direct, "p95") == "— (direct inválida)"


def test_overhead_of_invalid_proxy_is_explained() -> None:
    proxy = aggregate(WARM_1, [_stats(180, 200, 300, ok=90, failed=10)])
    direct = aggregate(DIRECT_1, [_stats(100, 150, 200)])
    assert overhead(proxy, direct, "p50") == "— (fila inválida)"


# --- S17 · repeticiones ---


@pytest.mark.parametrize(
    ("values", "expected"),
    [((100, 300, 200), 200), ((100, 300), 200), ((100, 400, 200, 300), 250), ((150,), 150)],
)
def test_percentile_is_median_of_repetitions(values: tuple[int, ...], expected: float) -> None:
    row = aggregate(WARM_1, [_stats(10, value, 1000) for value in values])
    assert row.p95 == expected


def test_one_invalid_repetition_invalidates_the_row() -> None:
    repeats = [_stats(1, 2, 3), _stats(1, 2, 3), _stats(1, 2, 3, ok=95, failed=5)]
    row = aggregate(WARM_1, repeats)
    assert row.invalid is not None
    assert "repetición 3 de 3" in row.invalid


# --- S19 · n, fallos y muestra pequeña ---


def test_n_counts_only_successes() -> None:
    row = aggregate(WARM_1, [_stats(1, 2, 3, ok=40, failed=0), _stats(1, 2, 3, ok=50, failed=0)])
    assert row.n == 90


@pytest.mark.parametrize(
    ("ok", "failed", "invalid"),
    [(99, 1, False), (989, 11, True), (100, 0, False), (0, 5, True)],
)
def test_failure_limit_is_inclusive_at_one_percent(ok: int, failed: int, invalid: bool) -> None:
    row = aggregate(WARM_1, [Stats(p50=1, p95=2, p99=3, ok=ok, failed=failed)])
    assert (row.invalid is not None) is invalid


@pytest.mark.parametrize(("n", "small"), [(29, True), (30, False)])
def test_small_sample_boundary(n: int, small: bool) -> None:
    row = aggregate(WARM_1, [_stats(1, 2, 3, ok=n)])
    text = render_markdown([row], {}, {}, "hoy")
    assert ("⚠ muestra pequeña" in text) is small


# --- S18 / S22 · markdown ---


def _table_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("| ") and "Destino" not in line]


def test_markdown_declares_resolution_and_statistic() -> None:
    text = render_markdown([aggregate(DIRECT_1, [_stats(1, 2, 3)])], {}, {}, "hoy")
    assert "Resolución de Locust" in text
    assert "mediana de los p50/p95/p99 de las repeticiones" in text


def test_markdown_has_one_table_per_ecosystem_in_order() -> None:
    rows = [
        aggregate(RunKey("pypi", "proxy", "warm", 5), [_stats(1, 2, 3)]),
        aggregate(RunKey("npm", "proxy", "warm", 1), [_stats(1, 2, 3)]),
        aggregate(RunKey("npm", "direct", "none", 5), [_stats(1, 2, 3)]),
        aggregate(RunKey("npm", "proxy", "cold", 1), [_stats(1, 2, 3)]),
        aggregate(RunKey("npm", "direct", "none", 1), [_stats(1, 2, 3)]),
        aggregate(RunKey("npm", "proxy", "cold", 5), [_stats(1, 2, 3)]),
    ]
    text = render_markdown(rows, {}, {}, "hoy")
    assert text.index("## npm") < text.index("## pypi")
    npm_section = text[text.index("## npm") : text.index("## pypi")]
    labels = [line.split(" | ")[:3] for line in _table_lines(npm_section) if "---" not in line]
    assert labels == [
        ["| direct", "—", "1"],
        ["| proxy", "fría", "1"],
        ["| proxy", "caliente", "1"],
        ["| direct", "—", "5"],
        ["| proxy", "arranque en frío", "5"],
    ]
    header = next(line for line in text.splitlines() if line.startswith("| Destino"))
    assert header.count("|") == 11


def test_markdown_escapes_user_text() -> None:
    config = {"Lockfile": "evil|pkg <script>alert(1)</script>"}
    text = render_markdown([aggregate(DIRECT_1, [_stats(1, 2, 3)])], {}, config, "hoy")
    assert "<script>" not in text
    assert r"evil\|pkg &lt;script&gt;" in text


def test_snapshot(fixtures: Path) -> None:
    rows = [
        aggregate(DIRECT_1, [_stats(120, 200, 300, ok=40)]),
        aggregate(COLD_1, [_stats(400, 900, 900, ok=3)]),
        aggregate(WARM_1, [_stats(180, 250, 300, ok=40, failed=1)]),
    ]
    text = render_markdown(rows, {"SO": "Windows 11"}, {"Duración": "60 s"}, "2026-12-03 10:00")
    expected = (fixtures / "latencia.expected.md").read_text(encoding="utf-8")
    assert text == expected


# --- S25 / S26 · análisis a mano y escritura atómica ---

START, END = "<!-- analysis:start -->", "<!-- analysis:end -->"


def _rendered() -> str:
    return render_markdown([aggregate(DIRECT_1, [_stats(1, 2, 3)])], {}, {}, "hoy")


def test_analysis_block_is_kept() -> None:
    existing = f"viejo\n{START}\nMi análisis\ncon dos líneas\n{END}\nresto\n"
    merged = merge_analysis(_rendered(), existing)
    assert f"{START}\nMi análisis\ncon dos líneas\n{END}" in merged
    assert "viejo" not in merged


def test_new_file_gets_empty_analysis_block() -> None:
    assert merge_analysis(_rendered(), None) == _rendered()


@pytest.mark.parametrize(
    "existing",
    [f"{START}\nsin cierre\n", f"sin apertura\n{END}\n", f"{START}\na\n{END}\n{START}\nb\n{END}\n"],
    ids=["no-end", "no-start", "duplicated"],
)
def test_broken_analysis_markers_abort(existing: str) -> None:
    with pytest.raises(ValueError, match="analysis"):
        merge_analysis(_rendered(), existing)


def test_existing_file_without_markers_aborts() -> None:
    with pytest.raises(ValueError, match="analysis"):
        merge_analysis(_rendered(), "un informe escrito a mano")


def test_atomic_write_keeps_old_file_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "latencia.md"
    target.write_text("anterior", encoding="utf-8")

    def _boom(*_args: object) -> None:
        raise OSError("disco lleno")

    monkeypatch.setattr(os, "replace", _boom)  # Path.replace usa os.replace.
    with pytest.raises(OSError, match="disco lleno"):
        write_atomic(target, "nuevo")
    assert target.read_text(encoding="utf-8") == "anterior"
    assert [path.name for path in tmp_path.iterdir()] == ["latencia.md"]


def test_atomic_write_replaces_content(tmp_path: Path) -> None:
    target = tmp_path / "latencia.md"
    write_atomic(target, "nuevo")
    assert target.read_text(encoding="utf-8") == "nuevo"
    assert [path.name for path in tmp_path.iterdir()] == ["latencia.md"]


# --- S23 · solo los CSV del manifiesto + generate ---


def _manifest(output_dir: Path, status: str = "completo") -> None:
    runs = [
        {"ecosystem": "npm", "target": "direct", "cache": "none", "users": 1, "repeat": 1},
        {"ecosystem": "npm", "target": "proxy", "cache": "warm", "users": 1, "repeat": 1},
    ]
    for run in runs:
        run["prefix"] = f"npm_{run['target']}_{run['cache']}_u1_r1"
        _csv(
            output_dir,
            _row("install:npm", 40, 0, "100", "200", "300"),
            name=f"{run['prefix']}_stats.csv",
        )
    (output_dir / "manifest.json").write_text(
        json.dumps({"status": status, "runs": runs}), encoding="utf-8"
    )


def test_build_rows_ignores_stale_csv(tmp_path: Path) -> None:
    _manifest(tmp_path)
    _csv(tmp_path, _row("install:npm", 9, 0, "1", "2", "3"), name="npm_proxy_warm_u50_r1_stats.csv")
    with capture_logs() as events:
        rows = build_rows(tmp_path)
    assert [row.key for row in rows] == [DIRECT_1, WARM_1]
    stale = [event for event in events if event["event"] == "stale_csv_ignored"]
    assert [event["file"] for event in stale] == ["npm_proxy_warm_u50_r1_stats.csv"]


def test_build_rows_refuses_incomplete_manifest(tmp_path: Path) -> None:
    _manifest(tmp_path, status="incompleto")
    with pytest.raises(ValueError, match="incompleto"):
        build_rows(tmp_path)


def test_generate_writes_report_and_summary(tmp_path: Path) -> None:
    _manifest(tmp_path)
    (tmp_path / "npm_proxy_warm_u1_r1_failures.csv").write_text(
        "401 for Bearer secret-token-xyz", encoding="utf-8"
    )
    results = tmp_path / "latencia.md"
    generate(tmp_path, results, {"SO": "x"}, {"Duración": "60 s"}, "hoy")
    text = results.read_text(encoding="utf-8")
    assert "| direct | — | 1 | 100 | 200 | 300 | 40 |" in text
    assert "secret-token-xyz" not in text
    summary = (tmp_path / "resumen.csv").read_text(encoding="utf-8")
    assert summary.splitlines()[0].startswith("ecosystem,target,cache,users,p50_ms,p95_ms,p99_ms")
    assert len(summary.splitlines()) == 3


def test_generate_does_not_write_when_analysis_is_broken(tmp_path: Path) -> None:
    _manifest(tmp_path)
    results = tmp_path / "latencia.md"
    results.write_text(f"{START}\nsin cierre", encoding="utf-8")
    with pytest.raises(ValueError, match="analysis"):
        generate(tmp_path, results, {}, {}, "hoy")
    assert results.read_text(encoding="utf-8") == f"{START}\nsin cierre"
