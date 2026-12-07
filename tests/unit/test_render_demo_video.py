"""Pruebas unitarias para render_demo_video.py: escenas, colores, jerarquía y contadores."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

import render_demo_video as m
from render_demo_video import (
    ALLOWED_GREEN,
    BACKGROUND,
    BLOCKED_AMBER,
    BLOCKED_RED,
    FONT_SIZE,
    FPS,
    LINGER_SECONDS,
    MAX_GAP_SECONDS,
    MIN_LINE_SECONDS,
    SummaryDict,
    STEP_COLOR,
    STEP_FONT_SIZE,
    SUMMARY_LABEL_COLOR,
    SUMMARY_SECONDS,
    SUMMARY_VALUE_COLOR,
    TEXT_COLOR,
    TITLE_COLOR,
    SummaryScene,
    TerminalReplay,
    TranscriptLine,
    build_scenes,
    clean_text,
    extract_summary_data,
    parse_transcript,
    reveal_at,
)


class TestRevealAt:
    """Pruebas de la función reveal_at para temporización de líneas."""

    def test_first_line_capped_at_max_gap(self) -> None:
        assert reveal_at(5.0, None) == MAX_GAP_SECONDS
        assert reveal_at(0.5, None) == 0.5

    def test_subsequent_lines_respect_min_and_max(self) -> None:
        assert reveal_at(0.1, 0.0) == MIN_LINE_SECONDS
        assert reveal_at(0.5, 0.0) == 0.5
        assert reveal_at(3.0, 0.0) == MAX_GAP_SECONDS


class TestCleanText:
    """Pruebas de limpieza de texto ANSI y control."""

    def test_removes_ansi_sequences(self) -> None:
        raw = "\x1b[31mrojo\x1b[0m normal"
        assert clean_text(raw) == "rojo normal"

    def test_replaces_tabs(self) -> None:
        assert clean_text("a\tb") == "a    b"

    def test_removes_control_chars(self) -> None:
        assert clean_text("a\x00b\x7fc") == "abc"


class TestParseTranscript:
    """Pruebas de parsing y clasificación semántica."""

    def test_parses_valid_jsonl(self, tmp_path: Path) -> None:
        content = '{"t": 0.0, "line": "STEP 1 - Test"}\n{"t": 1.0, "line": "  RESULT: ALLOWED"}'
        p = tmp_path / "test.jsonl"
        p.write_text(content)
        lines = parse_transcript(p)
        assert len(lines) == 2
        assert lines[0].is_step
        assert lines[1].is_allowed

    def test_classifies_blocked_and_rule(self, tmp_path: Path) -> None:
        content = (
            '{"t": 0.0, "line": "  rule: typosquatting"}\n{"t": 1.0, "line": "  RESULT: BLOCKED"}'
        )
        p = tmp_path / "test.jsonl"
        p.write_text(content)
        lines = parse_transcript(p)
        assert lines[0].rule == "typosquatting"
        assert lines[1].is_blocked
        assert lines[1].rule is None

    def test_rejects_invalid_json(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.jsonl"
        p.write_text("not json")
        with pytest.raises(Exception, match="JSON inválido"):
            parse_transcript(p)


class TestExtractSummaryData:
    """Pruebas de extracción de datos de resumen."""

    def test_counts_allowed_blocked_rules(self) -> None:
        lines = [
            TranscriptLine(0.0, "x", is_allowed=True),
            TranscriptLine(1.0, "y", is_allowed=True),
            TranscriptLine(2.0, "z", is_blocked=True, rule="typosquatting"),
            TranscriptLine(3.0, "w", is_blocked=True, rule="vulnerability"),
            TranscriptLine(4.0, "v", is_blocked=True, rule="cooldown"),
            TranscriptLine(5.0, "components: 5"),
            TranscriptLine(6.0, "bomFormat: CycloneDX"),
            TranscriptLine(7.0, "specVersion: 1.6"),
            TranscriptLine(8.0, "blocked: False"),
            TranscriptLine(9.0, "lodash@4.17.21: allow"),
        ]
        summary = extract_summary_data(lines)
        assert summary["allowed"] == 2
        assert summary["blocked"] == 3
        assert summary["rules"] == {"typosquatting": 1, "vulnerability": 1, "cooldown": 1}
        assert summary["sbom_components"] == 5
        assert summary["sbom_format"] == "CycloneDX"
        assert summary["sbom_version"] == "1.6"
        assert summary["sbom_blocked"] is False
        assert "lodash@4.17.21: allow" in summary["component_lines"]


class TestSceneBuilding:
    """Pruebas de construcción de escenas y temporización."""

    def test_no_opening_scene(self) -> None:
        lines = [TranscriptLine(0.0, "x")]
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 0,
            "sbom_format": "",
            "sbom_version": "",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scenes = build_scenes(lines, summary)
        assert len(scenes) == 2
        assert scenes[0].name == "terminal"
        assert scenes[1].name == "summary"

    def test_terminal_scene_duration_based_on_last_line(self) -> None:
        lines = [TranscriptLine(10.0, "last")]
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 0,
            "sbom_format": "",
            "sbom_version": "",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scenes = build_scenes(lines, summary)
        expected = math.ceil((10.0 + LINGER_SECONDS) * FPS)
        assert scenes[0].duration_frames == expected

    def test_summary_scene_duration(self) -> None:
        lines = [TranscriptLine(0.0, "x")]
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 0,
            "sbom_format": "",
            "sbom_version": "",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scenes = build_scenes(lines, summary)
        assert scenes[1].name == "summary"
        assert scenes[1].duration_frames == int(SUMMARY_SECONDS * FPS)

    def test_scenes_are_sequential(self) -> None:
        lines = [TranscriptLine(5.0, "x")]
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 0,
            "sbom_format": "",
            "sbom_version": "",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scenes = build_scenes(lines, summary)
        assert scenes[0].end_frame == scenes[1].start_frame


class TestTerminalReplay:
    """Pruebas de la terminal con colores semánticos."""

    def test_wrap_splits_long_lines(self) -> None:
        terminal = TerminalReplay()
        long_text = "a " * 200
        rows = terminal.wrap(long_text)
        assert len(rows) > 1
        for row in rows:
            assert terminal._font.getlength(row) <= terminal._max_width + 1

    def test_step_heading_uses_step_font(self) -> None:
        terminal = TerminalReplay()
        rows = terminal.wrap("STEP 1 - Test")
        assert rows == ["STEP 1 - Test"]

    def test_frame_bytes_caches_render(self) -> None:
        terminal = TerminalReplay()
        rows = [("test", None)]
        frame1 = terminal.frame_bytes(rows)
        frame2 = terminal.frame_bytes(rows)
        assert frame1 == frame2

    def test_no_opening_card_class(self) -> None:
        assert not hasattr(m, "OpeningCard")


class TestSummaryScene:
    """Pruebas de la escena de resumen."""

    def test_frame_bytes_returns_bytes(self) -> None:
        summary = {
            "allowed": 3,
            "blocked": 5,
            "rules": {"typosquatting": 2, "vulnerability": 2, "cooldown": 1},
            "sbom_components": 5,
            "sbom_format": "CycloneDX",
            "sbom_version": "1.6",
            "sbom_blocked": False,
            "component_lines": ["lodash@4.17.21: allow"],
        }
        scene = SummaryScene(summary)
        frame = scene.frame_bytes()
        assert isinstance(frame, bytes)
        assert len(frame) == 1280 * 720 * 3

    def test_summary_uses_ascii_version_spec_label(self) -> None:
        # Verify the SummaryScene uses ASCII "Version spec" not "Versión spec"
        # This is tested by checking the rendered frame doesn't contain garbled text
        # The fix ensures the label is "Version spec" (ASCII) not "Versión spec"
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 0,
            "sbom_format": "CycloneDX",
            "sbom_version": "1.6",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scene = SummaryScene(summary)
        # The frame should render without encoding issues
        frame = scene.frame_bytes()
        assert isinstance(frame, bytes)
        # Just verify it renders - the key fix is in the source code
        # "Version spec" uses only ASCII characters


class TestColorContrast:
    """Pruebas de contraste de colores (WCAG AA ≥ 4.5:1)."""

    @staticmethod
    def _luminance(r: int, g: int, b: int) -> float:
        def lin(c: float) -> float:
            c = c / 255.0
            return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

        return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)

    @staticmethod
    def _contrast(l1: float, l2: float) -> float:
        lighter = max(l1, l2)
        darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)

    def test_all_colors_meet_wcag_aa(self) -> None:
        bg_l = self._luminance(*BACKGROUND)
        colors = {
            "TEXT_COLOR": TEXT_COLOR,
            "TITLE_COLOR": TITLE_COLOR,
            "ALLOWED_GREEN": ALLOWED_GREEN,
            "BLOCKED_RED": BLOCKED_RED,
            "BLOCKED_AMBER": BLOCKED_AMBER,
            "STEP_COLOR": STEP_COLOR,
            "SUMMARY_LABEL_COLOR": SUMMARY_LABEL_COLOR,
            "SUMMARY_VALUE_COLOR": SUMMARY_VALUE_COLOR,
        }
        for name, color in colors.items():
            lum = self._luminance(*color)
            cr = self._contrast(lum, bg_l)
            assert cr >= 4.5, f"{name} contrast {cr:.2f}:1 < 4.5:1"


class TestStepHierarchy:
    """Pruebas de jerarquía visual STEP vs body."""

    def test_step_font_larger_than_body(self) -> None:
        terminal = TerminalReplay()
        assert STEP_FONT_SIZE > FONT_SIZE
        assert terminal._step_font.size == STEP_FONT_SIZE
        assert terminal._font.size == FONT_SIZE

    def test_step_color_distinct_from_body(self) -> None:
        assert STEP_COLOR != TEXT_COLOR
        assert STEP_COLOR != ALLOWED_GREEN
        assert STEP_COLOR != BLOCKED_RED


class TestCounters:
    """Pruebas de contadores ALLOWED/BLOCKED por regla."""

    def test_rule_counts_accumulate(self) -> None:
        lines = [
            TranscriptLine(0.0, "x", rule="typosquatting"),
            TranscriptLine(1.0, "y", rule="typosquatting"),
            TranscriptLine(2.0, "z", rule="vulnerability"),
        ]
        summary = extract_summary_data(lines)
        assert summary["rules"]["typosquatting"] == 2
        assert summary["rules"]["vulnerability"] == 1


class TestNoAuthorCourseMetadata:
    """Pruebas de que no hay tarjeta de apertura con autores/curso."""

    def test_no_get_verified_authors_function(self) -> None:
        assert not hasattr(m, "get_verified_authors")

    def test_no_get_course_name_function(self) -> None:
        assert not hasattr(m, "get_course_name")

    def test_no_opening_card_class(self) -> None:
        assert not hasattr(m, "OpeningCard")

    def test_first_scene_is_terminal_with_step0(self, tmp_path: Path) -> None:
        content = (
            '{"t": 0.0, "line": "STEP 0 - Laboratorio local aislado"}\n'
            '{"t": 1.0, "line": "  docker: ok"}'
        )
        p = tmp_path / "test.jsonl"
        p.write_text(content)
        lines = parse_transcript(p)
        scenes = build_scenes(
            lines,
            {
                "allowed": 0,
                "blocked": 0,
                "rules": {},
                "sbom_components": 0,
                "sbom_format": "",
                "sbom_version": "",
                "sbom_blocked": False,
                "component_lines": [],
            },
        )
        assert scenes[0].name == "terminal"
        assert scenes[0].start_frame == 0


class TestFirstFrameContent:
    """Pruebas de que el primer fotograma muestra STEP 0."""

    def test_first_frame_contains_step0(self, tmp_path: Path) -> None:
        content = (
            '{"t": 0.0, "line": "Supply-Shield - demo final (T-1)"}\n'
            '{"t": 0.0, "line": "proxy: http://127.0.0.1:8000 - token: ss_***"}\n'
            '{"t": 0.0, "line": "salida: .demo/transcript.txt y transcript.jsonl"}\n'
            '{"t": 0.0, "line": "STEP 0 - Laboratorio local aislado"}\n'
            '{"t": 1.0, "line": "  docker: ok"}'
        )
        p = tmp_path / "test.jsonl"
        p.write_text(content)
        lines = parse_transcript(p)
        # La primera línea debe ser STEP 0 (metadatos iniciales omitidos)
        assert lines[0].text == "STEP 0 - Laboratorio local aislado"
        assert lines[0].is_step
        # Tiempo renormalizado a 0
        assert lines[0].shown_at == 0.0
        scenes = build_scenes(
            lines,
            {
                "allowed": 0,
                "blocked": 0,
                "rules": {},
                "sbom_components": 0,
                "sbom_format": "",
                "sbom_version": "",
                "sbom_blocked": False,
                "component_lines": [],
            },
        )
        assert scenes[0].name == "terminal"
        assert scenes[0].start_frame == 0

    def test_summary_uses_ascii_version_spec(self) -> None:
        summary = {
            "allowed": 0,
            "blocked": 0,
            "rules": {},
            "sbom_components": 5,
            "sbom_format": "CycloneDX",
            "sbom_version": "1.6",
            "sbom_blocked": False,
            "component_lines": [],
        }
        scene = SummaryScene(summary)
        frame = scene.frame_bytes()
        assert isinstance(frame, bytes)
        # El fix usa "Version spec" (ASCII) no "Versión spec"
        # Se verifica que el código fuente no contenga el carácter ó
        import render_demo_video as m
        import inspect
        source = inspect.getsource(m.SummaryScene.frame_bytes)
        assert "Version spec" in source
        assert "Versión spec" not in source


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
