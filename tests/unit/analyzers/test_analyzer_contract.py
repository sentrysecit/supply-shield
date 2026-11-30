"""Contrato de los detectores reales: cada uno declara una regla conocida.

Si un detector nuevo no trae ``rule``, el escaneo lee el atributo antes del
``try`` y un fallo de OSV tumba el lockfile entero con ``AttributeError``.
"""

import importlib
import inspect
import pkgutil

import supply_shield.analyzers as analyzers_pkg
from supply_shield.policy.rules import Rule, parse_rule


def _analyzer_classes() -> tuple[type[object], ...]:
    found: list[type[object]] = []
    prefix = analyzers_pkg.__name__ + "."
    for module_info in pkgutil.walk_packages(analyzers_pkg.__path__, prefix):
        module = importlib.import_module(module_info.name)
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj.__module__ != module.__name__:
                continue
            analyze = inspect.getattr_static(obj, "analyze", None)
            if not inspect.iscoroutinefunction(analyze):
                continue
            found.append(obj)
    return tuple(found)


def test_every_real_analyzer_declares_a_known_rule() -> None:
    classes = _analyzer_classes()
    declared: list[str] = []
    for cls in classes:
        assert "rule" in cls.__dict__, cls.__qualname__
        rule = cls.__dict__["rule"]
        assert isinstance(rule, str), cls.__qualname__
        assert parse_rule(rule) is not None, cls.__qualname__
        declared.append(rule)

    assert set(declared) == {item.value for item in Rule}
    assert len(declared) == len(set(declared))
