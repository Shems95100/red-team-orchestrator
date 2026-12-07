"""Tests du dédoublonnage des findings par cause racine.

Défaut relevé en lab (DVWA) : deux modules signalaient le même défaut.

    [MOYENNE] En-têtes de sécurité HTTP manquants   (web-probe)
    [FAIBLE]  En-têtes de sécurité manquants        (http-enum)

Deux lignes pour une seule correction. Ces tests figent les trois règles de
fusion (clé explicite, similarité de titre, même CVE) **et** les garde-fous :
deux hôtes différents ne se fusionnent jamais, et une preuve confirmée ne doit
pas être écrasée par une observation « tentative ».
"""

from __future__ import annotations

from core.context import Context, Finding
from core.dedup import (
    MAX_MERGED_EVIDENCE,
    dedupe,
    duplicates,
    similarity,
    tokens_for,
)

HOST = "10.10.10.10"
OTHER = "10.10.10.11"


def _ctx(*findings: Finding) -> Context:
    ctx = Context()
    ctx.add_host(HOST)
    for finding in findings:
        ctx.add_finding(finding)
    return ctx


class TestTokens:
    def test_accents_and_case_are_normalised(self):
        assert tokens_for("En-têtes de Sécurité") == tokens_for("en-tetes de securite")

    def test_plural_and_feminine_are_folded(self):
        """« manquants » / « manquante » doivent se rapprocher."""
        assert similarity(tokens_for("En-têtes manquants"), tokens_for("En-tête manquante")) >= 0.75

    def test_generic_words_are_dropped(self):
        """« http » et « web » ne doivent pas rapprocher deux défauts distincts."""
        assert "http" not in tokens_for("En-têtes HTTP manquants")

    def test_unrelated_titles_are_far_apart(self):
        assert similarity(tokens_for("Injection SQL sur login"), tokens_for("Cookie sans HttpOnly")) < 0.3


class TestExplicitKey:
    def test_same_key_same_host_is_merged(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="security-headers"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="security-headers"),
        )
        assert dedupe(ctx) == 1
        assert len(ctx.findings) == 1

    def test_different_protocols_are_not_merged(self):
        """Régression : « version SMB » et « version web » étaient fusionnées.

        Défaut observé en lab : leurs titres se ressemblent à 0,75 — le seuil
        exact — et la fusion a fait disparaître le constat SMB, qui a hérité de
        la remédiation Apache (« ServerTokens Prod »), inapplicable à Samba.
        """
        ctx = _ctx(
            Finding(host=HOST, title="Version du serveur web divulguée",
                    severity="medium", source_module="web-probe",
                    dedup_key="banner:8080"),
            Finding(host=HOST, title="Version du serveur SMB divulguée — port 4139",
                    severity="low", source_module="smb-enum",
                    dedup_key="smb-version:4139"),
        )
        assert dedupe(ctx) == 0
        assert len(ctx.findings) == 2
        titles = [f.title for f in ctx.findings]
        assert any("SMB" in t for t in titles)
        assert any("web" in t for t in titles)

    def test_same_protocol_still_merges_across_modules(self):
        """Le filtre de protocole ne doit pas casser les constats croisés web."""
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum"),
        )
        assert dedupe(ctx) == 1
        assert ctx.findings[0].merged_from == ["http-enum"]

    def test_same_module_on_two_endpoints_is_not_merged(self):
        """Deux pages injectables = deux constats, malgré des titres presque identiques."""
        ctx = _ctx(
            Finding(host=HOST, title="Injection SQL confirmée (UNION) — paramètre « id »",
                    severity="medium", source_module="web-injection",
                    dedup_key="sqli:/vulnerabilities/sqli/:id"),
            Finding(host=HOST, title="Injection SQL confirmée (aveugle) — paramètre « id »",
                    severity="medium", source_module="web-injection",
                    dedup_key="sqli:/vulnerabilities/sqli_blind/:id"),
        )
        assert dedupe(ctx) == 0
        assert len(ctx.findings) == 2

    def test_same_key_other_host_is_not_merged(self):
        """Deux serveurs mal configurés = deux corrections, jamais une seule ligne."""
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes manquants", severity="low", dedup_key="security-headers"),
            Finding(host=OTHER, title="En-têtes manquants", severity="low", dedup_key="security-headers"),
        )
        assert dedupe(ctx) == 0
        assert len(ctx.findings) == 2


class TestSimilarity:
    def test_similar_titles_are_merged_without_a_key(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum"),
        )
        assert dedupe(ctx) == 1
        assert len(ctx.findings) == 1

    def test_distinct_findings_are_kept(self):
        ctx = _ctx(
            Finding(host=HOST, title="Injection SQL dans le paramètre id",
                    severity="critical", source_module="web-exploit"),
            Finding(host=HOST, title="Cookie de session sans attribut HttpOnly",
                    severity="low", source_module="web-probe"),
        )
        assert dedupe(ctx) == 0
        assert len(ctx.findings) == 2

    def test_single_word_titles_are_never_merged(self):
        ctx = _ctx(
            Finding(host=HOST, title="Timeout", severity="low"),
            Finding(host=HOST, title="Timeout", severity="low"),
        )
        # Un titre d'un seul mot est trop ambigu : on préfère deux lignes à une
        # fusion hasardeuse qui masquerait un défaut distinct.
        assert dedupe(ctx) == 0


class TestSameCve:
    def test_same_cve_is_merged(self):
        ctx = _ctx(
            Finding(host=HOST, title="CVE-2016-8743 détecté sur Apache",
                    severity="high", source_module="cve-lookup", cve="CVE-2016-8743"),
            Finding(host=HOST, title="Apache 2.4.25 vulnérable",
                    severity="high", source_module="nmap-vuln", cve="CVE-2016-8743"),
        )
        assert dedupe(ctx) == 1

    def test_different_cve_is_not_merged(self):
        ctx = _ctx(
            Finding(host=HOST, title="CVE-2016-8743", severity="high", cve="CVE-2016-8743"),
            Finding(host=HOST, title="CVE-2021-41773", severity="critical", cve="CVE-2021-41773"),
        )
        assert dedupe(ctx) == 0


class TestMergeSemantics:
    def test_worst_severity_and_real_cvss_are_kept(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="security-headers"),
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="security-headers",
                    cvss=5.4),
        )
        dedupe(ctx)
        merged = ctx.findings[0]
        assert merged.severity == "medium", "la sévérité la plus grave doit survivre"
        assert merged.cvss == 5.4, "le score CVSS réel ne doit pas être perdu"

    def test_best_confidence_wins(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="k",
                    confidence="tentative"),
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="low", source_module="web-probe", dedup_key="k",
                    confidence="confirmed"),
        )
        dedupe(ctx)
        assert ctx.findings[0].confidence == "confirmed", (
            "une preuve confirmée ne doit jamais être écrasée par une observation non confirmée"
        )

    def test_provenance_is_traceable(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="k"),
        )
        dedupe(ctx)
        merged = ctx.findings[0]
        assert merged.merged_from == ["http-enum"]
        assert any(entry["module"] == "dedup" for entry in ctx.timeline), "la fusion doit être journalisée"

    def test_same_module_merge_does_not_cite_itself(self):
        """Un module ne doit jamais apparaître comme « autre module » de son propre constat.

        Cas réel (lab metasploitable) : Samba écoutait sur deux ports publiés, et le
        constat fusionné affichait « croisé avec 1 autre module (smb-enum) » alors
        que sa source était smb-enum — un artefact qui donne l'impression d'un
        croisement de preuves là où il n'y avait qu'un doublon interne.
        """
        ctx = _ctx(
            Finding(host=HOST, title="Dialecte SMB1 accepté", severity="medium",
                    source_module="smb-enum", dedup_key="smb1-accepted",
                    evidence="négociation SMB1 sur 4445"),
            Finding(host=HOST, title="Dialecte SMB1 accepté", severity="medium",
                    source_module="smb-enum", dedup_key="smb1-accepted",
                    evidence="négociation SMB1 sur 4139"),
        )
        dedupe(ctx)
        merged = ctx.findings[0]
        assert merged.merged_count == 1, "l'occurrence absorbée doit être comptée"
        assert merged.merged_from == [], "un module ne se cite pas lui-même"

    def test_merged_count_accumulates_across_three_occurrences(self):
        ctx = _ctx(*[
            Finding(host=HOST, title="En-têtes de sécurité manquants", severity="low",
                    source_module=module, dedup_key="k")
            for module in ("web-probe", "http-enum", "nmap-vuln")
        ])
        dedupe(ctx)
        merged = ctx.findings[0]
        assert merged.merged_count == 2
        assert sorted(merged.merged_from) == ["http-enum", "nmap-vuln"]

    def test_evidence_lines_are_combined(self):
        """Les preuves des deux modules sont conservées, la répétition exacte non."""
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k",
                    evidence="GET http://h/ -> HTTP 200 | absents : CSP, HSTS"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="k",
                    evidence="GET http://h/ -> HTTP 200 | manquants : CSP, HSTS"),
        )
        dedupe(ctx)
        evidence = ctx.findings[0].evidence
        assert "absents : CSP, HSTS" in evidence
        assert evidence.count("GET http://h/ -> HTTP 200") == 1, (
            "une ligne de preuve identique ne doit pas être répétée"
        )

    def test_different_wording_is_kept_for_traceability(self):
        """Deux modules qui formulent autrement la preuve : on garde les deux.

        Supprimer « manquants : CSP » parce que « absents : CSP » existe déjà
        demanderait un rapprochement sémantique : trop fragile pour un rapport
        d'audit. On conserve la trace de ce que chaque module a réellement vu.
        """
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k",
                    evidence="absents : CSP, HSTS"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="k",
                    evidence="manquants : CSP"),
        )
        dedupe(ctx)
        evidence = ctx.findings[0].evidence
        assert "absents : CSP, HSTS" in evidence
        assert "manquants : CSP" in evidence

    def test_evidence_keeps_every_distinct_target(self):
        """Cas réel : le même défaut sur deux ports doit garder la trace des deux.

        Défaut observé sur le lab : « en-têtes manquants » constaté sur 8080 et 8181,
        fusionné en ne gardant que le 8080. Le rapport affirmait donc couvrir la cible
        en n'en montrant qu'une partie.
        """
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k",
                    evidence="127.0.0.1:8080/tcp | GET http://127.0.0.1:8080/ -> HTTP 200 | absents : CSP"),
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k",
                    evidence="127.0.0.1:8181/tcp | GET http://127.0.0.1:8181/ -> HTTP 200 | absents : CSP"),
        )
        dedupe(ctx)
        evidence = ctx.findings[0].evidence
        assert "8080" in evidence
        assert "8181" in evidence, "le second port ne doit pas disparaître de la preuve"

    def test_evidence_is_capped(self):
        """La preuve fusionnée reste lisible : au plus huit lignes."""
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes manquants", severity="low",
                    source_module="a", dedup_key="k", evidence="preuve 1"),
            Finding(host=HOST, title="En-têtes manquants", severity="low",
                    source_module="b", dedup_key="k", evidence="preuve 2"),
            Finding(host=HOST, title="En-têtes manquants", severity="low",
                    source_module="c", dedup_key="k", evidence="preuve 3"),
            Finding(host=HOST, title="En-têtes manquants", severity="low",
                    source_module="d", dedup_key="k", evidence="preuve 4"),
        )
        dedupe(ctx)
        assert len(ctx.findings[0].evidence.split(" | ")) <= MAX_MERGED_EVIDENCE

    def test_dedupe_is_idempotent(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="k"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="k"),
        )
        assert dedupe(ctx) == 1
        assert dedupe(ctx) == 0, "un second passage ne doit plus rien fusionner"


class TestDiagnostics:
    def test_duplicates_reports_without_mutating(self):
        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", dedup_key="k"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", dedup_key="k"),
        )
        pairs = duplicates(ctx)
        assert len(pairs) == 1
        assert len(ctx.findings) == 2, "duplicates() est un diagnostic, pas une transformation"


class TestReportIntegration:
    def test_report_shows_one_line_per_root_cause(self, tmp_path):
        """Le rapport doit compter un défaut, pas deux lignes pour le même."""
        from core.reporting import generate

        ctx = _ctx(
            Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                    severity="medium", source_module="web-probe", dedup_key="security-headers"),
            Finding(host=HOST, title="En-têtes de sécurité manquants",
                    severity="low", source_module="http-enum", dedup_key="security-headers"),
        )
        report = generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")
        assert report.count("### [") == 1
        assert "Constat croisé" in report
