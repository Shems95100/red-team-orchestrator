"""Tests du moteur d'orchestration (core.engine).

Ce que l'on vérifie : le filtrage de périmètre AVANT toute action, l'ordre des
phases, l'isolation des erreurs (un module qui plante ne tue pas la mission),
et la garantie que le rapport est toujours produit — même après une erreur.
"""

from __future__ import annotations

from core.context import Context
from core.engine import Engine
from core.scope import Scope
from modules.base import PHASE_ORDER, Module


class RecordingModule(Module):
    """Module de test qui enregistre son exécution."""

    def __init__(self, name: str, phase: str, journal: list[str], *, fail: bool = False,
                 active: bool = True, should: bool = True):
        self.name = name
        self.phase = phase
        self.attack_refs = []
        self.journal = journal
        self.fail = fail
        self.enabled = active
        self.dry_run = False
        self.should = should

    def should_run(self, ctx: Context) -> bool:
        return self.should

    def run(self, ctx: Context, scope: Scope) -> None:
        self.journal.append(self.name)
        if self.fail:
            raise RuntimeError("module cassé")


def _scope() -> Scope:
    return Scope(hosts={"lab.local"})


class TestScopeFiltering:
    def test_out_of_scope_targets_are_dropped_before_any_module(self, capsys):
        journal: list[str] = []
        engine = Engine(scope=_scope(), modules=[RecordingModule("recon", "recon", journal)])
        ctx = engine.run(["evil.example"])
        assert ctx.hosts == {}
        assert journal == []
        assert "hors périmètre" in capsys.readouterr().out

    def test_valid_target_is_registered_with_hostname(self):
        engine = Engine(scope=_scope(), modules=[])
        ctx = engine.run(["lab.local"])
        assert list(ctx.hosts) == ["lab.local"]
        assert ctx.hosts["lab.local"].hostname == "lab.local"


class TestPhaseOrder:
    def test_modules_run_in_phase_order_regardless_of_registration(self):
        journal: list[str] = []
        modules = [
            RecordingModule("report", "report", journal),
            RecordingModule("exploit", "exploit", journal),
            RecordingModule("recon", "recon", journal),
            RecordingModule("vuln", "vuln", journal),
            RecordingModule("enum", "enum", journal),
        ]
        Engine(scope=_scope(), modules=modules).run(["lab.local"])
        assert journal == ["recon", "enum", "vuln", "exploit", "report"]
        assert journal[-1] == "report"

    def test_phase_order_constant_is_canonical(self):
        assert PHASE_ORDER == ["recon", "enum", "vuln", "exploit", "post", "report"]


class TestIsolation:
    def test_a_failing_module_does_not_stop_the_mission(self):
        journal: list[str] = []
        modules = [
            RecordingModule("casse", "recon", journal, fail=True),
            RecordingModule("ok", "recon", journal),
            RecordingModule("report", "report", journal),
        ]
        ctx = Engine(scope=_scope(), modules=modules).run(["lab.local"])
        assert journal == ["casse", "ok", "report"]
        assert any("Erreur dans 'casse'" in entry["message"] for entry in ctx.timeline)

    def test_error_in_reporting_is_caught(self):
        journal: list[str] = []
        modules = [RecordingModule("report", "report", journal, fail=True)]
        ctx = Engine(scope=_scope(), modules=modules).run(["lab.local"])
        assert any("Erreur dans le reporting" in entry["message"] for entry in ctx.timeline)

    def test_inactive_module_is_skipped(self):
        journal: list[str] = []
        modules = [RecordingModule("exploit", "exploit", journal, active=False)]
        ctx = Engine(scope=_scope(), modules=modules).run(["lab.local"])
        assert journal == []
        assert any("exploit non autorisé" in entry["message"] for entry in ctx.timeline)

    def test_module_without_work_is_skipped(self):
        journal: list[str] = []
        modules = [RecordingModule("enum", "enum", journal, should=False)]
        ctx = Engine(scope=_scope(), modules=modules).run(["lab.local"])
        assert journal == []
        assert any("sans objet" in entry["message"] for entry in ctx.timeline)


class TestTimeline:
    def test_timeline_records_start_and_end(self):
        ctx = Engine(scope=_scope(), modules=[]).run(["lab.local"])
        messages = [entry["message"] for entry in ctx.timeline]
        assert any("Démarrage mission" in message for message in messages)
        assert any("Mission terminée" in message for message in messages)

    def test_no_target_in_scope_returns_empty_context(self):
        ctx = Engine(scope=_scope(), modules=[]).run(["10.0.0.1"])
        assert isinstance(ctx, Context)
        assert not ctx.findings
