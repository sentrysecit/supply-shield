"""Renderiza una transcripción JSONL de la demo como vídeo mp4 accesible.

Escenas:
  1. Repetición de terminal con encabezados STEP coloreados y semántica ALLOWED/BLOCKED.
  2. Resumen final (3 s): componentes SBOM, conteos de bloqueo por regla, decisiones allow/block.

Cada línea de la transcripción es un objeto JSON ``{"t": <segundos>, "line": <texto>}``.
El vídeo (1280x720, 15 fps, H.264) reproduce la salida con escenas accesibles.

Uso::

    uv run --group video python scripts/render_demo_video.py \\
        --input transcript.jsonl --output demo.mp4
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from bisect import bisect_right
from collections.abc import Generator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont


class SummaryDict(TypedDict):
    allowed: int
    blocked: int
    rules: dict[str, int]
    sbom_components: int
    sbom_format: str
    sbom_version: str
    sbom_blocked: bool
    component_lines: list[str]


WIDTH = 1280
HEIGHT = 720
FPS = 15
FONT_SIZE = 22
STEP_FONT_SIZE = 28
HEADING_FONT_SIZE = 36
PAD_X = 28
PAD_Y = 24
LINE_HEIGHT = 32
MIN_LINE_SECONDS = 0.35
MAX_GAP_SECONDS = 1.5
LINGER_SECONDS = 2.0
SUMMARY_SECONDS = 3.0
QUALITY = 5
SAMPLE_CHARS = 128
FILLED_ROW_RATIO = 0.98
SPARSE_ROW_RATIO = 0.80

BACKGROUND = (10, 12, 16)
TEXT_COLOR = (219, 226, 239)
ALLOWED_GREEN = (50, 205, 50)
BLOCKED_RED = (230, 60, 60)
BLOCKED_AMBER = (255, 170, 0)
STEP_COLOR = (100, 200, 255)
SUMMARY_LABEL_COLOR = (160, 170, 185)
SUMMARY_VALUE_COLOR = (219, 226, 239)
TITLE_COLOR = (219, 226, 239)
REQUIRED_KEYS = ("t", "line")

_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")
_STEP_RE = re.compile(r"^STEP \d+ - ")
_RESULT_ALLOWED_RE = re.compile(r"RESULT: ALLOWED$")
_RESULT_BLOCKED_RE = re.compile(r"RESULT: BLOCKED$")
_RULE_RE = re.compile(r"rule: (typosquatting|vulnerability|cooldown)")


class TranscriptError(Exception):
    """La transcripción no se puede reproducir; el mensaje nombra la línea culpable."""


@dataclass(frozen=True)
class TranscriptLine:
    """Una línea de la transcripción con su segundo de aparición ya normalizado."""

    shown_at: float
    text: str
    is_step: bool = False
    is_allowed: bool = False
    is_blocked: bool = False
    rule: str | None = None


@dataclass(frozen=True)
class Scene:
    """Una escena del vídeo con su duración en fotogramas."""

    name: str
    start_frame: int
    end_frame: int

    @property
    def duration_frames(self) -> int:
        return self.end_frame - self.start_frame


def clean_text(raw: str) -> str:
    """Quita las secuencias de escape ANSI y los caracteres de control del texto."""
    text = raw.replace("\t", "    ")
    text = _ANSI_RE.sub("", text)
    return _CONTROL_RE.sub("", text)


def reveal_at(recorded: float, previous: float | None) -> float:
    """Segundo en que se muestra una línea, con mínimo por línea y tope de espera."""
    moment = max(recorded, 0.0)
    if previous is None:
        return min(moment, MAX_GAP_SECONDS)
    return min(max(moment, previous + MIN_LINE_SECONDS), previous + MAX_GAP_SECONDS)


def parse_transcript(path: Path) -> list[TranscriptLine]:
    """Lee el JSONL y devuelve sus líneas con tiempos normalizados y clasificación semántica."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"no se puede leer la transcripción {path}: {exc}"
        raise TranscriptError(msg) from exc
    if not raw.strip():
        msg = f"la transcripción {path} está vacía"
        raise TranscriptError(msg)
    raw_lines: list[TranscriptLine] = []
    for number, raw_line in enumerate(raw.splitlines(), start=1):
        if not raw_line.strip():
            msg = f"línea {number}: vacía, se esperaba un objeto JSON"
            raise TranscriptError(msg)
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            msg = f"línea {number}: JSON inválido ({exc.msg})"
            raise TranscriptError(msg) from exc
        if not isinstance(record, dict):
            msg = f"línea {number}: se esperaba un objeto JSON con las claves t y line"
            raise TranscriptError(msg)
        missing = [key for key in REQUIRED_KEYS if key not in record]
        if missing:
            msg = f"línea {number}: faltan claves obligatorias: {', '.join(missing)}"
            raise TranscriptError(msg)
        moment = record["t"]
        text = record["line"]
        if (
            isinstance(moment, bool)
            or not isinstance(moment, (int, float))
            or not math.isfinite(moment)
        ):
            msg = f"línea {number}: 't' debe ser un número finito de segundos"
            raise TranscriptError(msg)
        if not isinstance(text, str):
            msg = f"línea {number}: 'line' debe ser una cadena de texto"
            raise TranscriptError(msg)
        cleaned = clean_text(text)
        previous = raw_lines[-1].shown_at if raw_lines else None
        shown = reveal_at(moment, previous)
        is_step = bool(_STEP_RE.match(cleaned))
        is_allowed = bool(_RESULT_ALLOWED_RE.search(cleaned))
        is_blocked = bool(_RESULT_BLOCKED_RE.search(cleaned))
        rule_match = _RULE_RE.search(cleaned)
        rule = rule_match.group(1) if rule_match else None
        raw_lines.append(
            TranscriptLine(
                shown_at=shown,
                text=cleaned,
                is_step=is_step,
                is_allowed=is_allowed,
                is_blocked=is_blocked,
                rule=rule,
            )
        )
    # Empezar desde la primera línea STEP (omitir metadatos iniciales)
    first_step_idx = next((i for i, l in enumerate(raw_lines) if l.is_step), 0)
    lines = raw_lines[first_step_idx:]
    # Renormalizar tiempos para que la primera línea empiece en 0
    if lines:
        base = lines[0].shown_at
        lines = [
            TranscriptLine(
                shown_at=l.shown_at - base,
                text=l.text,
                is_step=l.is_step,
                is_allowed=l.is_allowed,
                is_blocked=l.is_blocked,
                rule=l.rule,
            )
            for l in lines
        ]
    return lines


def extract_summary_data(lines: list[TranscriptLine]) -> SummaryDict:
    """Extrae datos de resumen desde las líneas de la transcripción."""
    allowed_count = sum(1 for line in lines if line.is_allowed)
    blocked_count = sum(1 for line in lines if line.is_blocked)
    rules: dict[str, int] = {}
    for line in lines:
        if line.rule:
            rules[line.rule] = rules.get(line.rule, 0) + 1
    sbom_components = 0
    sbom_format = ""
    sbom_version = ""
    sbom_blocked = False
    component_lines: list[str] = []
    for line in lines:
        if line.text.strip().startswith("components:"):
            try:
                sbom_components = int(line.text.split(":")[1].strip())
            except (IndexError, ValueError):
                pass
        elif line.text.strip().startswith("bomFormat:"):
            sbom_format = line.text.split(":", 1)[1].strip()
        elif line.text.strip().startswith("specVersion:"):
            sbom_version = line.text.split(":", 1)[1].strip()
        elif line.text.strip().startswith("blocked:"):
            sbom_blocked = line.text.split(":", 1)[1].strip().lower() == "true"
        elif (
            "@" in line.text
            and ":" in line.text
            and ("allow" in line.text or "warn" in line.text or "block" in line.text)
        ):
            component_lines.append(line.text.strip())
    return {
        "allowed": allowed_count,
        "blocked": blocked_count,
        "rules": rules,
        "sbom_components": sbom_components,
        "sbom_format": sbom_format,
        "sbom_version": sbom_version,
        "sbom_blocked": sbom_blocked,
        "component_lines": component_lines[:10],
    }


class TerminalReplay:
    """Terminal oscura que dibuja las filas visibles con STEP coloreados y semántica."""

    def __init__(self) -> None:
        self._image = Image.new("RGB", (WIDTH, HEIGHT), BACKGROUND)
        self._draw = ImageDraw.Draw(self._image)
        self._font: ImageFont.FreeTypeFont | ImageFont.ImageFont = ImageFont.load_default(
            size=FONT_SIZE
        )
        self._step_font: ImageFont.FreeTypeFont | ImageFont.ImageFont = ImageFont.load_default(
            size=STEP_FONT_SIZE
        )
        self._max_width = float(WIDTH - 2 * PAD_X)
        self._max_rows = (HEIGHT - 2 * PAD_Y) // LINE_HEIGHT
        self._draw.rectangle((0, 0, WIDTH, HEIGHT), fill=BACKGROUND)
        self._rendered: tuple[tuple[str, tuple[int, int, int] | None], ...] = ()
        self._frame = self._image.tobytes()

    def wrap(
        self, text: str, font: ImageFont.FreeTypeFont | ImageFont.ImageFont | None = None
    ) -> list[str]:
        """Divide una línea en las filas que caben en el ancho de la terminal."""
        if not text:
            return [""]
        rows: list[str] = []
        current = ""
        use_font = font or self._font
        for word in text.split(" "):
            if use_font.getlength(word) <= self._max_width:
                candidate = f"{current} {word}" if current else word
                if use_font.getlength(candidate) <= self._max_width:
                    current = candidate
                    continue
                if current:
                    rows.append(current)
                current = word
                continue
            if current:
                rows.append(current)
                current = ""
            rows.extend(self._split_long_word(word, use_font))
        if current:
            rows.append(current)
        return rows

    def _split_long_word(
        self, word: str, font: ImageFont.FreeTypeFont | ImageFont.ImageFont
    ) -> list[str]:
        sample = word[:SAMPLE_CHARS]
        average = max(1.0, font.getlength(sample) / len(sample))
        budget = max(1, int(self._max_width / average))
        rows: list[str] = []
        position = 0
        total = len(word)
        while position < total:
            end = min(total, position + budget)
            width = font.getlength(word[position:end])
            while width > self._max_width and end - position > 1:
                end -= max(1, (end - position) // 8)
                width = font.getlength(word[position:end])
            if width > self._max_width:
                end = position + 1
            rows.append(word[position:end])
            filled = width / self._max_width
            position = end
            if filled >= FILLED_ROW_RATIO:
                budget = max(1, budget - max(1, budget // 16))
            elif filled < SPARSE_ROW_RATIO:
                budget += max(1, budget // 16)
        return rows

    def frame_bytes(self, rows: Sequence[tuple[str, tuple[int, int, int] | None]]) -> bytes:
        visible = tuple(rows[-self._max_rows :])
        if visible != self._rendered:
            self._draw.rectangle((0, 0, WIDTH, HEIGHT), fill=BACKGROUND)
            y = PAD_Y
            for text, color in visible:
                font = self._step_font if color == STEP_COLOR else self._font
                fill_color = color if color is not None else TEXT_COLOR
                self._draw.text((PAD_X, y), text, font=font, fill=fill_color)
                y += LINE_HEIGHT
            frame: bytes = self._image.tobytes()
            self._rendered = visible
            self._frame = frame
        return self._frame


class SummaryScene:
    """Escena final de resumen con SBOM, conteos por regla y decisiones."""

    def __init__(self, summary: SummaryDict) -> None:
        self._summary = summary
        self._image = Image.new("RGB", (WIDTH, HEIGHT), BACKGROUND)
        self._draw = ImageDraw.Draw(self._image)
        self._title_font = ImageFont.load_default(size=HEADING_FONT_SIZE)
        self._label_font = ImageFont.load_default(size=FONT_SIZE)
        self._value_font = ImageFont.load_default(size=FONT_SIZE)
        self._small_font = ImageFont.load_default(size=FONT_SIZE - 2)
        self._rendered = False
        self._frame: bytes = b""

    def frame_bytes(self) -> bytes:
        if not self._rendered:
            self._draw.rectangle((0, 0, WIDTH, HEIGHT), fill=BACKGROUND)
            center_x = WIDTH // 2
            y = PAD_Y + 40

            title = "Resumen de la demo"
            title_bbox = self._draw.textbbox((0, 0), title, font=self._title_font)
            title_w = title_bbox[2] - title_bbox[0]
            self._draw.text(
                (center_x - title_w // 2, y), title, font=self._title_font, fill=TITLE_COLOR
            )
            y += HEADING_FONT_SIZE + 24

            self._draw.text(
                (PAD_X, y), "Decisiones:", font=self._label_font, fill=SUMMARY_LABEL_COLOR
            )
            y += FONT_SIZE + 4
            allowed_text = f"  ALLOWED: {self._summary['allowed']}"
            blocked_text = f"  BLOCKED: {self._summary['blocked']}"
            self._draw.text(
                (PAD_X + 20, y), allowed_text, font=self._value_font, fill=ALLOWED_GREEN
            )
            y += FONT_SIZE + 2
            self._draw.text((PAD_X + 20, y), blocked_text, font=self._value_font, fill=BLOCKED_RED)
            y += FONT_SIZE + 16

            self._draw.text(
                (PAD_X, y), "Bloqueos por regla:", font=self._label_font, fill=SUMMARY_LABEL_COLOR
            )
            y += FONT_SIZE + 4
            for rule, count in sorted(self._summary["rules"].items()):
                color = BLOCKED_RED if rule in ("typosquatting", "vulnerability") else BLOCKED_AMBER
                rule_text = f"  {rule}: {count}"
                self._draw.text((PAD_X + 20, y), rule_text, font=self._value_font, fill=color)
                y += FONT_SIZE + 2
            y += 16

            self._draw.text((PAD_X, y), "SBOM:", font=self._label_font, fill=SUMMARY_LABEL_COLOR)
            y += FONT_SIZE + 4
            sbom_lines = [
                f"  Formato: {self._summary['sbom_format']}",
                f"  Version spec: {self._summary['sbom_version']}",
                f"  Componentes: {self._summary['sbom_components']}",
                f"  Bloqueado: {'Sí' if self._summary['sbom_blocked'] else 'No'}",
            ]
            for line in sbom_lines:
                self._draw.text(
                    (PAD_X + 20, y), line, font=self._value_font, fill=SUMMARY_VALUE_COLOR
                )
                y += FONT_SIZE + 2
            y += 16

            if self._summary["component_lines"]:
                self._draw.text(
                    (PAD_X, y), "Componentes:", font=self._label_font, fill=SUMMARY_LABEL_COLOR
                )
                y += FONT_SIZE + 4
                for comp in self._summary["component_lines"][:6]:
                    self._draw.text(
                        (PAD_X + 20, y),
                        f"  {comp}",
                        font=self._small_font,
                        fill=SUMMARY_VALUE_COLOR,
                    )
                    y += FONT_SIZE - 2

            self._frame = self._image.tobytes()
            self._rendered = True
        return self._frame


def build_scenes(transcript_lines: list[TranscriptLine], summary: SummaryDict) -> list[Scene]:
    """Construye la lista de escenas con sus rangos de fotogramas."""
    scenes: list[Scene] = []
    frame = 0

    last_shown = transcript_lines[-1].shown_at if transcript_lines else 0
    terminal_seconds = last_shown + LINGER_SECONDS
    terminal_frames = math.ceil(terminal_seconds * FPS)
    scenes.append(Scene("terminal", frame, frame + terminal_frames))
    frame += terminal_frames

    summary_frames = int(SUMMARY_SECONDS * FPS)
    scenes.append(Scene("summary", frame, frame + summary_frames))

    return scenes


def write_video(
    lines: list[TranscriptLine],
    summary: SummaryDict,
    scenes: list[Scene],
    output: Path,
) -> int:
    """Codifica el vídeo completo con las dos escenas."""
    terminal = TerminalReplay()
    summary_scene = SummaryScene(summary)

    shown = [line.shown_at for line in lines]
    rows: list[tuple[str, tuple[int, int, int] | None]] = []
    wrapped = 0
    total_frames = scenes[-1].end_frame

    writer: Generator[None, bytes | None] = imageio_ffmpeg.write_frames(
        str(output), (WIDTH, HEIGHT), fps=FPS, codec="libx264", quality=QUALITY
    )
    try:
        writer.send(None)
        for index in range(total_frames):
            current_scene = next(s for s in scenes if s.start_frame <= index < s.end_frame)

            if current_scene.name == "terminal":
                moment = (index - current_scene.start_frame) / FPS
                count = bisect_right(shown, moment)
                while wrapped < count:
                    line = lines[wrapped]
                    color: tuple[int, int, int] | None = None
                    font = None
                    if line.is_step:
                        color = STEP_COLOR
                        font = terminal._step_font
                    elif line.is_allowed:
                        color = ALLOWED_GREEN
                    elif line.is_blocked:
                        color = BLOCKED_RED
                    elif line.rule:
                        color = BLOCKED_AMBER if line.rule == "cooldown" else BLOCKED_RED
                    wrapped_rows = terminal.wrap(line.text, font)
                    for r in wrapped_rows:
                        rows.append((r, color))
                    wrapped += 1
                writer.send(terminal.frame_bytes(rows))

            elif current_scene.name == "summary":
                writer.send(summary_scene.frame_bytes())

    finally:
        writer.close()
    return total_frames


def render(transcript: Path, output: Path) -> None:
    """Valida la transcripción, crea el directorio de salida y escribe el mp4."""
    lines = parse_transcript(transcript)
    summary = extract_summary_data(lines)
    scenes = build_scenes(lines, summary)
    output.parent.mkdir(parents=True, exist_ok=True)
    frames = write_video(lines, summary, scenes, output)
    seconds = frames / FPS
    print(f"Vídeo escrito en {output}: {len(lines)} líneas, {frames} fotogramas ({seconds:.1f} s)")
    print(f"  Escenas: {[f'{s.name}({s.duration_frames}f)' for s in scenes]}")
    print(
        f"  Resumen: ALLOWED={summary['allowed']} BLOCKED={summary['blocked']} "
        f"Reglas={summary['rules']} SBOM={summary['sbom_components']} componentes"
    )


def main(argv: Sequence[str] | None = None) -> None:
    """Punto de entrada: renderiza la transcripción o falla nombrando la línea."""
    parser = argparse.ArgumentParser(
        description="Renderiza una transcripción JSONL de la demo como vídeo mp4 accesible."
    )
    parser.add_argument("--input", required=True, type=Path, help="transcripción JSONL de la demo")
    parser.add_argument(
        "--output", required=True, type=Path, help="ruta del fichero mp4 a escribir"
    )
    args = parser.parse_args(argv)
    try:
        render(args.input, args.output)
    except TranscriptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
