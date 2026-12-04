"""Renderiza una transcripción JSONL de la demo como vídeo mp4 de repetición de terminal.

Cada línea de la transcripción es un objeto JSON ``{"t": <segundos>, "line": <texto>}``
que indica en qué segundo apareció una línea de la salida real de la demo. El vídeo
(1280x720, 15 fps, H.264) reproduce esa salida sobre una terminal oscura: muestra cada
línea en su momento registrado, limita cualquier espera entre líneas a 1,5 s, garantiza
un mínimo de 0,35 s por línea, hace scroll cuando la pantalla se llena y deja los
últimos 2 s sobre el último fotograma.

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

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

WIDTH = 1280
HEIGHT = 720
FPS = 15
FONT_SIZE = 22
PAD_X = 28
PAD_Y = 24
LINE_HEIGHT = 32
MIN_LINE_SECONDS = 0.35
MAX_GAP_SECONDS = 1.5
LINGER_SECONDS = 2.0
QUALITY = 5
SAMPLE_CHARS = 128
FILLED_ROW_RATIO = 0.98
SPARSE_ROW_RATIO = 0.80
BACKGROUND = (10, 12, 16)
TEXT_COLOR = (219, 226, 239)
REQUIRED_KEYS = ("t", "line")

_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")


class TranscriptError(Exception):
    """La transcripción no se puede reproducir; el mensaje nombra la línea culpable."""


@dataclass(frozen=True)
class TranscriptLine:
    """Una línea de la transcripción con su segundo de aparición ya normalizado."""

    shown_at: float
    text: str


def clean_text(raw: str) -> str:
    """Quita las secuencias de escape ANSI y los caracteres de control del texto."""
    text = raw.replace("\t", "    ")
    text = _ANSI_RE.sub("", text)
    return _CONTROL_RE.sub("", text)


def reveal_at(recorded: float, previous: float | None) -> float:
    """Segundo en que se muestra una línea, con mínimo por línea y tope de espera.

    La primera línea espera como máximo ``MAX_GAP_SECONDS``; las siguientes no pueden
    aparecer antes de ``MIN_LINE_SECONDS`` desde la anterior ni después de
    ``MAX_GAP_SECONDS``, de modo que una salida muy rápida sigue siendo legible y un
    silencio largo no deja la pantalla congelada.
    """
    moment = max(recorded, 0.0)
    if previous is None:
        return min(moment, MAX_GAP_SECONDS)
    return min(max(moment, previous + MIN_LINE_SECONDS), previous + MAX_GAP_SECONDS)


def parse_transcript(path: Path) -> list[TranscriptLine]:
    """Lee el JSONL y devuelve sus líneas con los tiempos de aparición normalizados."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"no se puede leer la transcripción {path}: {exc}"
        raise TranscriptError(msg) from exc
    if not raw.strip():
        msg = f"la transcripción {path} está vacía"
        raise TranscriptError(msg)
    lines: list[TranscriptLine] = []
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
        previous = lines[-1].shown_at if lines else None
        lines.append(TranscriptLine(shown_at=reveal_at(moment, previous), text=clean_text(text)))
    return lines


class TerminalReplay:
    """Terminal oscura que dibuja las filas visibles y cachea el fotograma."""

    def __init__(self) -> None:
        self._image = Image.new("RGB", (WIDTH, HEIGHT), BACKGROUND)
        self._draw = ImageDraw.Draw(self._image)
        self._font: ImageFont.FreeTypeFont | ImageFont.ImageFont = ImageFont.load_default(
            size=FONT_SIZE
        )
        self._max_width = float(WIDTH - 2 * PAD_X)
        self._max_rows = (HEIGHT - 2 * PAD_Y) // LINE_HEIGHT
        self._draw.rectangle((0, 0, WIDTH, HEIGHT), fill=BACKGROUND)
        frame: bytes = self._image.tobytes()
        self._rendered: tuple[str, ...] = ()
        self._frame = frame

    def wrap(self, text: str) -> list[str]:
        """Divide una línea en las filas que caben en el ancho de la terminal."""
        if not text:
            return [""]
        rows: list[str] = []
        current = ""
        for word in text.split(" "):
            if self._font.getlength(word) <= self._max_width:
                candidate = f"{current} {word}" if current else word
                if self._font.getlength(candidate) <= self._max_width:
                    current = candidate
                    continue
                if current:
                    rows.append(current)
                current = word
                continue
            if current:
                rows.append(current)
                current = ""
            rows.extend(self._split_long_word(word))
        if current:
            rows.append(current)
        return rows

    def _split_long_word(self, word: str) -> list[str]:
        """Parte una palabra más ancha que la pantalla en filas que sí caben.

        ``getlength`` cuesta tiempo proporcional a los caracteres medidos, así que
        cada fila se mide entera una sola vez: se parte de una estimación de
        caracteres por fila y se corrige encogiendo o ensanchando según el ancho
        real medido. Medir la palabra completa por cada fila sería cuadrático y
        colgaría el render con una línea patológica.
        """
        sample = word[:SAMPLE_CHARS]
        average = max(1.0, self._font.getlength(sample) / len(sample))
        budget = max(1, int(self._max_width / average))
        rows: list[str] = []
        position = 0
        total = len(word)
        while position < total:
            end = min(total, position + budget)
            width = self._font.getlength(word[position:end])
            while width > self._max_width and end - position > 1:
                end -= max(1, (end - position) // 8)
                width = self._font.getlength(word[position:end])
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

    def frame_bytes(self, rows: Sequence[str]) -> bytes:
        """Bytes RGB del fotograma con esas filas, conservando solo las últimas visibles."""
        visible = tuple(rows[-self._max_rows :])
        if visible != self._rendered:
            self._draw.rectangle((0, 0, WIDTH, HEIGHT), fill=BACKGROUND)
            y = PAD_Y
            for row in visible:
                self._draw.text((PAD_X, y), row, font=self._font, fill=TEXT_COLOR)
                y += LINE_HEIGHT
            frame: bytes = self._image.tobytes()
            self._rendered = visible
            self._frame = frame
        return self._frame


def write_video(lines: list[TranscriptLine], output: Path) -> int:
    """Codifica las líneas como mp4 H.264 con el ffmpeg que trae imageio-ffmpeg."""
    renderer = TerminalReplay()
    shown = [line.shown_at for line in lines]
    rows: list[str] = []
    wrapped = 0
    frames = math.ceil((shown[-1] + LINGER_SECONDS) * FPS)
    writer: Generator[None, bytes | None] = imageio_ffmpeg.write_frames(
        str(output), (WIDTH, HEIGHT), fps=FPS, codec="libx264", quality=QUALITY
    )
    try:
        writer.send(None)
        for index in range(frames):
            moment = index / FPS
            count = bisect_right(shown, moment)
            while wrapped < count:
                rows.extend(renderer.wrap(lines[wrapped].text))
                wrapped += 1
            writer.send(renderer.frame_bytes(rows))
    finally:
        writer.close()
    return frames


def render(transcript: Path, output: Path) -> None:
    """Valida la transcripción, crea el directorio de salida y escribe el mp4."""
    lines = parse_transcript(transcript)
    output.parent.mkdir(parents=True, exist_ok=True)
    frames = write_video(lines, output)
    seconds = frames / FPS
    print(f"Vídeo escrito en {output}: {len(lines)} líneas, {frames} fotogramas ({seconds:.1f} s)")


def main(argv: Sequence[str] | None = None) -> None:
    """Punto de entrada: renderiza la transcripción o falla nombrando la línea."""
    parser = argparse.ArgumentParser(
        description="Renderiza una transcripción JSONL de la demo como vídeo mp4."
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
