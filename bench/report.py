"""CSV de Locust → tabla p50/p95/p99 por ecosistema en ``docs/results/latencia.md`` (RF-7).

No recalcula percentiles: toma las columnas ``50%``, ``95%`` y ``99%`` de la fila
``install:<eco>``. Las instalaciones fallidas llegan en ``install:<eco>:failed`` (H1) y
solo cuentan para el % de fallos. Solo lee los CSV del manifiesto de la corrida (H9).
"""

import csv
import io
import json
import os
import statistics
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import astuple, dataclass
from pathlib import Path
from typing import Literal

import structlog

from scenarios import ECOSYSTEMS, Ecosystem

Target = Literal["direct", "proxy"]
Cache = Literal["none", "cold", "warm"]
Percentile = Literal["p50", "p95"]

MANIFEST = "manifest.json"
SUMMARY = "resumen.csv"
SUMMARY_HEADER = (
    "ecosystem",
    "target",
    "cache",
    "users",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "n",
    "failure_pct",
    "invalid",
)
FAILURE_LIMIT_PCT = 1.0
MIN_SAMPLES = 30
ANALYSIS_START = "<!-- analysis:start -->"
ANALYSIS_END = "<!-- analysis:end -->"
_COLUMNS = ("Name", "Request Count", "Failure Count", "50%", "95%", "99%")
_MINUS = "\N{MINUS SIGN}"
_DASH = "—"

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Stats:
    """Lo que el informe toma de un ``*_stats.csv`` para un ecosistema."""

    p50: float | None
    p95: float | None
    p99: float | None
    ok: int
    failed: int


@dataclass(frozen=True)
class RunKey:
    """Una fila de la tabla: ecosistema, destino, estado de caché y concurrencia."""

    ecosystem: Ecosystem
    target: Target
    cache: Cache
    users: int


@dataclass(frozen=True)
class Row:
    """Fila agregada sobre las repeticiones."""

    key: RunKey
    p50: float | None
    p95: float | None
    p99: float | None
    n: int
    failure_pct: float
    invalid: str | None


def _number(path: Path, row: Mapping[str, str], column: str) -> float:
    raw = row[column]
    try:
        value = float(raw)
    except ValueError as error:
        msg = f"{path.name}: {row['Name']} has a non-numeric {column!r}: {raw!r}"
        raise ValueError(msg) from error
    if value < 0:
        msg = f"{path.name}: {row['Name']} has a negative {column!r}"
        raise ValueError(msg)
    return value


def _read_rows(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [column for column in _COLUMNS if column not in (reader.fieldnames or ())]
        if missing:
            msg = f"{path.name}: not a Locust stats CSV (missing {missing})"
            raise ValueError(msg)
        rows: dict[str, dict[str, str]] = {}
        for row in reader:
            if any(row.get(column) is None for column in _COLUMNS):
                msg = f"{path.name}: truncated row {row.get('Name')!r}"
                raise ValueError(msg)
            rows[row["Name"]] = row
    return rows


def read_stats(path: Path, ecosystem: Ecosystem) -> Stats:
    """Lee la fila ``install:<eco>`` (y la de fallos) de un CSV de Locust."""
    rows = _read_rows(path)
    ok_row = rows.get(f"install:{ecosystem}")
    failed_row = rows.get(f"install:{ecosystem}:failed")
    if ok_row is None and failed_row is None:
        msg = f"{path.name}: no install:{ecosystem} rows"
        raise ValueError(msg)
    failed = int(_number(path, failed_row, "Request Count")) if failed_row else 0
    if ok_row is None:
        return Stats(None, None, None, ok=0, failed=failed)
    p50, p95, p99 = (_number(path, ok_row, column) for column in ("50%", "95%", "99%"))
    if not p50 <= p95 <= p99:
        msg = f"{path.name}: percentiles are not monotonic ({p50}, {p95}, {p99})"
        raise ValueError(msg)
    ok = int(_number(path, ok_row, "Request Count"))
    return Stats(p50, p95, p99, ok=ok, failed=failed)


def _failure_pct(ok: int, failed: int) -> float:
    total = ok + failed
    return 100.0 * failed / total if total else 100.0


def _median(values: Sequence[float | None]) -> float | None:
    present = [value for value in values if value is not None]
    # Con un número par de repeticiones, la media de las dos centrales.
    return statistics.median(present) if present else None


def aggregate(key: RunKey, repeats: Sequence[Stats]) -> Row:
    """Mediana de cada percentil entre repeticiones; una repetición inválida invalida la fila."""
    ok = sum(stats.ok for stats in repeats)
    failed = sum(stats.failed for stats in repeats)
    invalid = None
    for index, stats in enumerate(repeats, start=1):
        pct = _failure_pct(stats.ok, stats.failed)
        if pct > FAILURE_LIMIT_PCT:
            invalid = (
                "inválida"
                if len(repeats) == 1
                else f"inválida: repetición {index} de {len(repeats)} ({_pct(pct)})"
            )
            break
    return Row(
        key=key,
        p50=_median([stats.p50 for stats in repeats]),
        p95=_median([stats.p95 for stats in repeats]),
        p99=_median([stats.p99 for stats in repeats]),
        n=ok,
        failure_pct=_failure_pct(ok, failed),
        invalid=invalid,
    )


def _ms(value: float | None) -> str:
    if value is None:
        return _DASH
    return str(int(value)) if value == int(value) else f"{value:.1f}".replace(".", ",")


def _pct(value: float) -> str:
    return f"{value:.1f}".replace(".", ",") + " %"


def _signed(value: float) -> str:
    sign = "+" if value >= 0 else _MINUS
    return f"{sign}{_ms(abs(value))}"


def overhead(proxy: Row, direct: Row | None, percentile: Percentile) -> str:
    """Sobrecosto del proxy frente a direct con la misma concurrencia, con su signo."""
    if direct is None:
        return f"{_DASH} (sin direct)"
    if proxy.invalid:
        return f"{_DASH} (fila inválida)"
    if direct.invalid:
        return f"{_DASH} (direct inválida)"
    base, value = getattr(direct, percentile), getattr(proxy, percentile)
    if base is None or value is None:
        return _DASH
    if base == 0:
        return f"{_DASH} (direct = 0)"
    delta = value - base
    return f"{_signed(delta)} ms ({_signed(round(100 * delta / base))} %)"


def _escape(text: str) -> str:
    return text.replace("|", r"\|").replace("<", "&lt;").replace(">", "&gt;")


def _cache_label(key: RunKey) -> str:
    if key.cache == "none":
        return _DASH
    if key.cache == "warm":
        return "caliente"
    return "fría" if key.users == 1 else "arranque en frío"


_ORDER = {("direct", "none"): 0, ("proxy", "cold"): 1, ("proxy", "warm"): 2}

INTRO = """\
# Latencia del proxy (D1-5)

> Generado por `make bench` el {generated_at}. Todo lo que está fuera del bloque de \
análisis se regenera.

## Cómo leer las tablas

- Cada percentil es la **mediana de los p50/p95/p99 de las repeticiones**, no un percentil \
calculado sobre todas las instalaciones juntas.
- Resolución de Locust: redondea los tiempos de 100 ms o más a decenas y los de 1000 ms o \
más a centenas. Diferencias menores no se distinguen del ruido.
- `n` son las instalaciones exitosas. Una fila con más de 1 % de fallos es **inválida**; \
una con menos de 30 instalaciones es una **muestra pequeña**.
- Caché `fría` (1 usuario) o `arranque en frío` (más usuarios): solo cuenta la primera \
instalación de cada usuario después de vaciar la caché.
- Sobrecosto: proxy menos direct, con la misma concurrencia.
"""

TABLE_HEADER = (
    "| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos "
    "| Sobrecosto p50 | Sobrecosto p95 |\n" + "| --- " * 10 + "|"
)
EMPTY_ANALYSIS = f"{ANALYSIS_START}\n_Pendiente: escribir el análisis a mano._\n{ANALYSIS_END}\n"


def _key_value_table(values: Mapping[str, str]) -> str:
    lines = ["| Dato | Valor |", "| --- | --- |"]
    lines += [f"| {_escape(key)} | {_escape(value)} |" for key, value in values.items()]
    return "\n".join(lines)


def _table_row(row: Row, direct: Row | None) -> str:
    key = row.key
    n = f"{row.n} ⚠ muestra pequeña" if row.n < MIN_SAMPLES else str(row.n)
    failures = _pct(row.failure_pct) + (f" ⚠ {row.invalid}" if row.invalid else "")
    if key.target == "direct":
        costs = [_DASH, _DASH]
    else:
        costs = [overhead(row, direct, "p50"), overhead(row, direct, "p95")]
    cells = [key.target, _cache_label(key), str(key.users), _ms(row.p50), _ms(row.p95)]
    cells += [_ms(row.p99), n, failures, *costs]
    return "| " + " | ".join(cells) + " |"


def render_markdown(
    rows: Sequence[Row],
    environment: Mapping[str, str],
    config: Mapping[str, str],
    generated_at: str,
) -> str:
    """Informe completo: lectura, entorno, configuración y una tabla por ecosistema."""
    parts = [
        INTRO.format(generated_at=_escape(generated_at)),
        "## Entorno\n\n" + _key_value_table(environment) + "\n",
        "## Configuración\n\n" + _key_value_table(config) + "\n",
    ]
    directs = {
        (row.key.ecosystem, row.key.users): row for row in rows if row.key.target == "direct"
    }
    for ecosystem in ECOSYSTEMS:
        selected = [row for row in rows if row.key.ecosystem == ecosystem]
        if not selected:
            continue
        selected.sort(key=lambda row: (row.key.users, _ORDER[(row.key.target, row.key.cache)]))
        lines = [_table_row(row, directs.get((ecosystem, row.key.users))) for row in selected]
        parts.append(f"## {ecosystem}\n\n{TABLE_HEADER}\n" + "\n".join(lines) + "\n")
    parts.append("## Análisis\n\n" + EMPTY_ANALYSIS)
    return "\n".join(parts)


def merge_analysis(rendered: str, existing: str | None) -> str:
    """Conserva el análisis escrito a mano; si los marcadores están rotos, no sigue."""
    if existing is None:
        return rendered
    if existing.count(ANALYSIS_START) != 1 or existing.count(ANALYSIS_END) != 1:
        msg = "latencia.md: the analysis markers are missing or duplicated; fix them by hand"
        raise ValueError(msg)
    start = existing.index(ANALYSIS_START)
    end = existing.index(ANALYSIS_END)
    if end < start:
        msg = "latencia.md: analysis:end comes before analysis:start"
        raise ValueError(msg)
    block = existing[start : end + len(ANALYSIS_END)]
    return rendered.replace(EMPTY_ANALYSIS.rstrip("\n"), block)


def write_atomic(path: Path, text: str) -> None:
    """Escribe en un temporal del mismo directorio y lo renombra: nunca deja el archivo a medias."""
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def build_rows(output_dir: Path) -> list[Row]:
    """Agrega las repeticiones del manifiesto; los demás CSV del directorio se ignoran."""
    manifest = json.loads((output_dir / MANIFEST).read_text(encoding="utf-8"))
    if manifest.get("status") != "completo":
        msg = f"{MANIFEST}: the run is {manifest.get('status')!r}, not completo; rerun the bench"
        raise ValueError(msg)
    grouped: dict[RunKey, list[Stats]] = {}
    used: set[str] = set()
    for run in manifest["runs"]:
        key = RunKey(run["ecosystem"], run["target"], run["cache"], int(run["users"]))
        name = f"{run['prefix']}_stats.csv"
        used.add(name)
        grouped.setdefault(key, []).append(read_stats(output_dir / name, key.ecosystem))
    for path in sorted(output_dir.glob("*_stats.csv")):
        if path.name not in used:
            log.warning("stale_csv_ignored", file=path.name)
    return [aggregate(key, repeats) for key, repeats in grouped.items()]


def _summary_csv(rows: Sequence[Row]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(SUMMARY_HEADER)
    for row in rows:
        writer.writerow(
            [*astuple(row.key), row.p50, row.p95, row.p99, row.n, row.failure_pct, row.invalid]
        )
    return buffer.getvalue()


def generate(
    output_dir: Path,
    results_md: Path,
    environment: Mapping[str, str],
    config: Mapping[str, str],
    generated_at: str,
) -> None:
    """Regenera ``latencia.md`` y ``resumen.csv`` a partir del manifiesto de la corrida."""
    rows = build_rows(output_dir)
    existing = results_md.read_text(encoding="utf-8") if results_md.exists() else None
    text = merge_analysis(render_markdown(rows, environment, config, generated_at), existing)
    write_atomic(output_dir / SUMMARY, _summary_csv(rows))
    write_atomic(results_md, text)
    log.info("report_written", path=str(results_md), rows=len(rows))
