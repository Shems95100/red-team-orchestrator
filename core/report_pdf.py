"""
report_pdf.py — Export PDF du rapport (via fpdf2).

Le PDF est généré DIRECTEMENT depuis les données structurées du Context
(pas en parsant le Markdown) : plus robuste, et mise en page maîtrisée.
C'est le livrable "à rendre / imprimer" pour la soutenance.

Les chiffres et conclusions proviennent des mêmes fonctions que le Markdown et
le HTML (:mod:`core.reporting`), donc les trois formats restent cohérents.

Dépendance : fpdf2  (pip install fpdf2). Si absente, le module le signale
proprement et on se rabat sur le HTML (imprimable en PDF depuis le navigateur).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from core.attack import describe
from core.context import Context
from core.reporting import (
    CONF_LABEL,
    PRIORITY_LABEL,
    SEV_LABEL,
    SEV_ORDER,
    _authorization_details,
    _finding_evidence,
    _finding_report_fields,
    _finding_steps,
    _risk_score,
    _service_provenance,
    adaptive_paragraphs,
    adaptive_rows,
    attack_step_parts,
    calibration_paragraphs,
    decision_paragraphs,
    detection_rows,
    ensure_analysis,
    executive_paragraphs,
    finding_cvss_text,
    footprint_summary,
    hypothesis_rows,
    hypothesis_status_label,
    hypothesis_target,
    investigation_consequence,
    mitre_rows,
    path_rows,
    plan_rows,
    remediation_rows,
    risk_rows,
    service_provenance_label,
    severity_counts,
    stop_reason_label,
)
from core.scope import Scope

#: Nombre d'entrées de timeline rendues dans le PDF. Le Markdown les garde
#: toutes ; le PDF est un livrable à lire, donc on le borne et on le dit.
TIMELINE_PDF_LIMIT = 60

SEV_RGB = {
    "critical": (127, 29, 29), "high": (185, 28, 28), "medium": (194, 65, 12),
    "low": (161, 98, 7), "info": (51, 65, 85),
}


def _mc(pdf, height: float, text: str) -> None:
    """multi_cell pleine largeur qui ramène toujours le curseur à la marge gauche."""
    pdf.multi_cell(0, height, text, new_x="LMARGIN", new_y="NEXT")


def _latin1(text: str) -> str:
    """fpdf2 (polices core) est en latin-1 : on remplace les caractères hors jeu."""
    repl = {"—": "-", "–": "-", "’": "'", "‘": "'", "“": '"', "”": '"',
            "→": "->", "•": "-", "🛠": "", "👻": "", "…": "..."}
    for k, v in repl.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")


def _clip(text: object, limit: int) -> str:
    """Tronque proprement une cellule : couper un mot en plein milieu se lit
    comme un bug d'affichage dans le document remis au client."""
    value = str(text)
    return value if len(value) <= limit else value[: limit - 3].rstrip() + "..."


def _row(pdf, cells: list[tuple[float, str]], height: float = 5) -> None:
    """Écrit une ligne de tableau (largeur, texte) et revient à la marge."""
    for width, text in cells:
        pdf.cell(width, height, _latin1(text), border=0)
    pdf.ln(height)


def generate_pdf(ctx: Context, out_path: str | Path, stealth_name: str | None = None,
                 scope: Scope | None = None) -> Path | None:
    try:
        from fpdf import FPDF
    except ImportError:
        return None  # fpdf2 absent — l'appelant se rabattra sur le HTML

    ensure_analysis(ctx, scope)
    out = Path(out_path)
    score, label = _risk_score(ctx)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Titre
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, _latin1("Rapport de mission - Red Team Orchestrator"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100)
    pdf.cell(0, 6, _latin1(f"Genere le {now}  |  Profil furtif : {stealth_name or 'n/a'}"),
             new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0)
    pdf.ln(4)

    # Score de risque par cible
    _h2(pdf, "Score de risque par cible")
    rows = risk_rows(ctx)
    if rows:
        pdf.set_font("Helvetica", "B", 10)
        _row(pdf, [(50, "Cible"), (18, "Score"), (30, "Niveau"),
                   (22, "Potentiel"), (30, "Constats"), (20, "CVSS max")])
        pdf.set_font("Helvetica", "", 9)
        for row in rows:
            mark = "" if row["max_cvss_real"] else " *"
            _row(pdf, [
                (50, str(row["host"])[:30]),
                (18, f"{row['score']:.0f}/100"),
                (30, str(row["label"])),
                (22, f"{row['potential']:.0f}"),
                (30, f"{row['findings']} ({row['critical']}/{row['high']})"),
                (20, f"{row['max_cvss']:.1f}{mark}"),
            ])
        if any(not row["max_cvss_real"] for row in rows):
            pdf.set_font("Helvetica", "I", 8)
            _mc(pdf, 4, _latin1("* CVSS estime au milieu de l'intervalle de severite "
                               "(aucun vecteur editeur ni score NVD)."))
        pdf.ln(2)
    pdf.set_font("Helvetica", "B", 11)
    _mc(pdf, 6, _latin1(f"Score global de la mission : {score}/100 ({label})"))
    pdf.ln(2)

    # Résumé exécutif
    _h2(pdf, "Resume executif")
    pdf.set_font("Helvetica", "", 10)
    for paragraph in executive_paragraphs(ctx):
        _mc(pdf, 5, _latin1(paragraph))
        pdf.ln(1)

    _h2(pdf, "Autorisation et perimetre")
    pdf.set_font("Helvetica", "", 10)
    for detail in _authorization_details(ctx, scope):
        _mc(pdf, 5, _latin1("- " + detail))
    pdf.ln(2)

    # 1. Synthese : les chiffres à retenir, avec la provenance des services.
    _h2(pdf, "1. Synthese")
    pdf.set_font("Helvetica", "", 10)
    probed, imported, inferred, unknown = _service_provenance(ctx)
    _mc(pdf, 5, _latin1(f"- Hotes analyses : {len(ctx.hosts)}"))
    _mc(pdf, 5, _latin1(f"- Services recenses : {len(ctx.all_services())}"))
    if imported:
        _mc(pdf, 5, _latin1(
            f"  dont {imported} issu(s) d'un import scanner : presence affirmee par "
            "le fichier, non reverifiee par cet outil"
        ))
    if inferred:
        _mc(pdf, 5, _latin1(f"  dont {inferred} deduit(s) du seul numero de port"))
    if probed:
        _mc(pdf, 5, _latin1(f"  dont {probed} confirme(s) par une reponse du service"))
    if unknown:
        _mc(pdf, 5, _latin1(f"  dont {unknown} sans methode d'identification consignee"))
    _mc(pdf, 5, _latin1(f"- Findings : {len(ctx.findings)}"))
    counts = severity_counts(ctx)
    for severity in ("critical", "high", "medium", "low", "info"):
        if counts.get(severity):
            _mc(pdf, 5, _latin1(f"  {SEV_LABEL[severity]} : {counts[severity]}"))
    pdf.ln(2)

    # Surface d'attaque
    _h2(pdf, "Surface d'attaque")
    for host in ctx.hosts.values():
        pdf.set_font("Helvetica", "B", 11)
        name = host.address + (f" ({host.hostname})" if host.hostname else "")
        pdf.cell(0, 6, _latin1(name), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)
        if host.os_guess:
            pdf.cell(0, 5, _latin1(f"  OS suppose : {host.os_guess}"), new_x="LMARGIN", new_y="NEXT")
        for s in host.services:
            line = f"  {s.port}/{s.proto}  {s.name}  {s.product} {s.version}".rstrip()
            # La reserve de provenance tient sur la meme ligne : un service
            # importe ne doit pas se lire comme un port verifie.
            tag = service_provenance_label(s)
            if tag:
                line += f"  [{tag}]"
            pdf.cell(0, 5, _latin1(line), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    # Findings
    _h2(pdf, "Vulnerabilites & findings")
    for f in sorted(ctx.findings, key=lambda x: SEV_ORDER.get(x.severity, 9)):
        title, detail, remediation = _finding_report_fields(f)
        r, g, b = SEV_RGB.get(f.severity, (51, 65, 85))
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(r, g, b)
        _mc(pdf, 6, _latin1(f"[{SEV_LABEL.get(f.severity, f.severity.upper())}] {title}"))
        pdf.set_text_color(0)
        pdf.set_font("Helvetica", "", 10)
        _mc(pdf, 5, _latin1(f"Hote : {f.host}  |  Confiance : {CONF_LABEL.get(f.confidence, f.confidence)}"))
        if f.merged_count:
            details = f" ({', '.join(f.merged_from)})" if f.merged_from else ""
            _mc(pdf, 5, _latin1(f"Constat croise : {f.merged_count} occurrence(s) "
                               f"supplementaire(s) fusionnee(s){details}"))
        if detail:
            _mc(pdf, 5, _latin1(f"Detail : {detail}"))
        _mc(pdf, 5, _latin1(f"CVSS : {finding_cvss_text(f)}"))
        evidence = _finding_evidence(f)
        if evidence:
            _mc(pdf, 5, _latin1(f"Preuve : {evidence}"))
        steps = _finding_steps(f)
        if steps:
            _mc(pdf, 5, _latin1("Reproduction : " + " -> ".join(steps)))
        if f.attack_refs:
            _mc(pdf, 5, _latin1("MITRE ATT&CK : " + " ; ".join(describe(t) for t in f.attack_refs)))
        if remediation:
            pdf.set_font("Helvetica", "I", 10)
            pdf.set_text_color(5, 102, 102)
            _mc(pdf, 5, _latin1(f"Remediation : {remediation}"))
            pdf.set_text_color(0)
        pdf.ln(2)

    # 3bis. Couverture MITRE ATT&CK (même vue que le Markdown)
    techniques = mitre_rows(ctx)
    if techniques:
        _h2(pdf, "Couverture MITRE ATT&CK")
        pdf.set_font("Helvetica", "", 9)
        for row in techniques:
            _mc(pdf, 5, _latin1(f"- {row['label']} - {row['count']} finding(s)"))
        pdf.ln(2)

    # Chemins d'attaque
    paths = path_rows(ctx)
    if paths:
        _h2(pdf, "Chemins d'attaque probables")
        pdf.set_font("Helvetica", "", 9)
        for index, row in enumerate(paths, start=1):
            _mc(pdf, 5, _latin1(
                f"{index}. {row['name']} - probabilite {row['probability']}%, "
                f"impact CVSS {row['impact']:.1f}, criticite {row['score']:.1f}/10"
            ))
            # Les etapes figuraient dans le Markdown et le HTML mais pas dans le
            # PDF : les quatre formats doivent raconter la meme chose. Meme regle
            # d'affichage de l'hote que les autres formats.
            pdf.set_font("Helvetica", "", 8)
            for step_no, step in enumerate(row["steps"], start=1):
                text, host = attack_step_parts(step)
                suffix = f" [{host}]" if host else ""
                _mc(pdf, 4, _latin1(f"   {index}.{step_no} {text}{suffix}"))
            pdf.set_font("Helvetica", "", 9)
        pdf.ln(2)

    # 3quater. Comment le bot a decide : le recit du raisonnement lui-meme,
    # les hypotheses ponderees et le plan de verification (memes vues que le
    # Markdown). Sans cela, le PDF affirmait des conclusions sans montrer sur
    # quoi elles reposent : impossible a defendre a l'oral.
    decision = decision_paragraphs(ctx)
    hypotheses = hypothesis_rows(ctx)
    if decision or hypotheses:
        _h2(pdf, "Comment le bot a decide")
        pdf.set_font("Helvetica", "", 10)
        for paragraph in decision:
            _mc(pdf, 5, _latin1(paragraph))
            pdf.ln(1)
        calibration = calibration_paragraphs(ctx)
        if calibration:
            pdf.set_font("Helvetica", "B", 9)
            _mc(pdf, 5, _latin1("Calibration des probabilites annoncees"))
            pdf.set_font("Helvetica", "", 9)
            for line in calibration:
                _mc(pdf, 4, _latin1(f"- {line}"))
            pdf.ln(1)
        if hypotheses:
            pdf.set_font("Helvetica", "B", 8)
            # Colonne « Cible » élargie : une hypothèse portée par deux ports
            # s'affiche « 127.0.0.1 (443/tcp, 8443/tcp) » (29 car.) et était
            # tronquée à 18, donc illisible en PDF alors que le Markdown et le
            # HTML affichaient les ports.
            # Colonne « Etat » elargie : un groupe heterogene affiche
            # « ouverte (1/2 confirmee(s)) », qui etait tronque a 20 caracteres.
            _row(pdf, [(44, "Hypothese"), (46, "Cible"), (14, "Prob."),
                       (30, "Etat"), (14, "CVSS"), (20, "Risque attendu")])
            pdf.set_font("Helvetica", "", 8)
            for row in hypotheses:
                _row(pdf, [
                    (44, _clip(row["title"], 31)),
                    (46, _clip(hypothesis_target(row), 30)),
                    (14, f"{row['probability']}%"),
                    (30, _clip(hypothesis_status_label(row), 24)),
                    (14, f"{row['cvss']:.1f}"),
                    (20, f"{row['expected']:.1f}"),
                ])
            pdf.ln(2)
        plan = plan_rows(ctx)
        if plan:
            pdf.set_font("Helvetica", "B", 10)
            _mc(pdf, 6, _latin1("Plan de verification recommande"))
            pdf.set_font("Helvetica", "B", 8)
            _row(pdf, [(10, "#"), (34, "Phase"), (70, "Action"),
                       (30, "Cible"), (26, "Valeur attendue")])
            pdf.set_font("Helvetica", "", 8)
            for action in plan:
                _row(pdf, [
                    (10, str(action["order"])),
                    (34, _clip(action["phase"], 22)),
                    (70, _clip(action["action"], 48)),
                    (30, _clip(action["target"], 20)),
                    (26, f"{action['expected']:.2f}"),
                ])
            pdf.ln(2)
        # Boucle adaptative : ce que le plan a réellement produit comme preuves.
        adaptive = adaptive_paragraphs(ctx)
        if adaptive:
            pdf.set_font("Helvetica", "B", 10)
            _mc(pdf, 6, _latin1("Boucle adaptative : ce que le moteur a appris"))
            pdf.set_font("Helvetica", "", 9)
            for line in adaptive:
                _mc(pdf, 4, _latin1(f"- {line}"))
            pdf.ln(1)
            verifications = adaptive_rows(ctx)
            if verifications:
                pdf.set_font("Helvetica", "B", 8)
                _row(pdf, [(10, "Tour"), (28, "Cible"), (42, "Hypothese"),
                           (38, "Verification"), (28, "Verdict"), (24, "Prob.")])
                pdf.set_font("Helvetica", "", 8)
                for row in verifications:
                    _row(pdf, [
                        (10, str(row["round"])),
                        (28, _clip(row["target"], 20)),
                        (42, _clip(row["title"], 29)),
                        (38, _clip(row["check"], 26)),
                        (28, _clip(row["outcome_label"], 20)),
                        (24, f"{row['probability_before']:.2f} -> {row['probability_after']:.2f}"),
                    ])
                pdf.ln(2)

    # 4. Deroulement de la mission (borne, et tronçature dite explicitement)
    if ctx.timeline:
        _h2(pdf, "Deroulement de la mission")
        pdf.set_font("Helvetica", "", 8)
        shown = list(ctx.timeline)[-TIMELINE_PDF_LIMIT:]
        if len(ctx.timeline) > len(shown):
            _mc(pdf, 4, _latin1(
                f"{len(ctx.timeline)} entrees au total ; les {len(shown)} dernieres "
                "sont listees (le detail complet est dans le rapport Markdown)."
            ))
        for entry in shown:
            _mc(pdf, 4, _latin1(f"{entry['ts']}  [{entry['module']}] {entry['message']}"))
        pdf.ln(2)

    # Investigation adaptative
    investigation = getattr(ctx, "investigation", None)
    if isinstance(investigation, dict):
        summary = investigation.get("summary", {})
        refuted = sum(1 for f in ctx.findings if f.confidence == "refuted")
        _h2(pdf, "Investigation adaptative")
        pdf.set_font("Helvetica", "", 9)
        _mc(pdf, 5, _latin1("Chaque constat est une hypothese a confirmer, pas une verite."))
        _mc(pdf, 5, _latin1(
            f"Hypotheses : {summary.get('hypotheses_total', 0)} | "
            f"confirmees : {summary.get('confirmed', 0)} | "
            f"plausibles : {summary.get('plausible', 0)} | "
            f"tests executes : {summary.get('tests_run', 0)} | "
            f"ecartes : {refuted}"
        ))
        _mc(pdf, 5, _latin1(
            f"Arret : {stop_reason_label(investigation.get('stop_reason'))}"
        ))
        consequence = investigation_consequence(investigation)
        if consequence:
            _mc(pdf, 5, _latin1(consequence))
        pdf.ln(2)

    # Plan de remédiation
    _h2(pdf, "Plan de remediation (Blue Team)")
    items = remediation_rows(ctx)
    if not items:
        pdf.set_font("Helvetica", "", 10)
        _mc(pdf, 5, _latin1("Aucune action de correction n'a pu etre deduite des constats."))
    for priority in ("P1", "P2", "P3", "P4"):
        subset = [row for row in items if row["priority"] == priority]
        if not subset:
            continue
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*SEV_RGB.get("critical" if priority == "P1" else "high", (51, 65, 85)))
        _mc(pdf, 6, _latin1(PRIORITY_LABEL[priority]))
        pdf.set_text_color(0)
        pdf.set_font("Helvetica", "", 9)
        for row in subset:
            targets = ", ".join(row["targets"]) or "-"
            controls = ", ".join(row["controls"]) or "-"
            _mc(pdf, 5, _latin1(f"- {row['title']} [{row['severity_label']}] cibles: {targets}"))
            _mc(pdf, 5, _latin1(f"  Action: {row['action']}"))
            _mc(pdf, 5, _latin1(f"  Verification: {row['verification']}  |  Referentiels: {controls}"))
        pdf.ln(1)

    # Detection & supervision (Blue Team) : mêmes vues que le Markdown.
    _h2(pdf, "Detection & supervision (Blue Team)")
    detection = detection_rows(ctx)
    if not detection:
        pdf.set_font("Helvetica", "", 10)
        _mc(pdf, 5, _latin1(
            "Aucun constat de gravite suffisante ne justifie une regle de detection."))
    for row in detection:
        techniques = " ; ".join(t for t in row["techniques"] if t) or "sans mappage offensif"
        d3fend = ", ".join(row["d3fend"]) or "-"
        sources = "; ".join(row["sources"]) or "-"
        pdf.set_font("Helvetica", "B", 9)
        _mc(pdf, 5, _latin1(f"- {row['title']} [{row['severity_label']}]"))
        pdf.set_font("Helvetica", "", 9)
        _mc(pdf, 4, _latin1(f"  Alerte {row['level']}  |  Technique: {techniques}  |  D3FEND: {d3fend}"))
        _mc(pdf, 4, _latin1(f"  Telemetrie requise: {sources}"))
        _mc(pdf, 4, _latin1(f"  Angle mort: {row['blind_spot']}"))
    pdf.ln(1)

    # 6. Empreinte & furtivite (OPSEC) : meme vue que le Markdown.
    footprint = footprint_summary(ctx, stealth_name)
    _h2(pdf, "Empreinte & furtivite (OPSEC)")
    pdf.set_font("Helvetica", "", 9)
    _mc(pdf, 5, _latin1(f"- Profil de furtivite utilise : {footprint['profile']}"))
    _mc(pdf, 5, _latin1(f"- Scans reseau emis vers les cibles : {footprint['scans']}"))
    _mc(pdf, 5, _latin1(f"- Tentatives d'authentification : {footprint['auth_attempts']}"))
    _mc(pdf, 5, _latin1(
        "- Requetes CVE vers le NIST (pas vers la cible, donc non detectable par "
        f"la blue team) : {footprint['cve_queries']}"
    ))
    _mc(pdf, 5, _latin1(f"- Risque de detection estime : {footprint['detection_risk']}"))
    _mc(pdf, 5, _latin1("Mesures de discretion appliquees :"))
    for measure in footprint["measures"]:
        _mc(pdf, 5, _latin1(f"  - {measure}"))
    pdf.ln(2)

    # Limites de la collecte : ce qui n'a pas pu etre teste, dit explicitement.
    limitations = list(getattr(ctx, "limitations", []) or [])
    if limitations:
        _h2(pdf, "Limites de la collecte")
        pdf.set_font("Helvetica", "", 9)
        _mc(pdf, 5, _latin1(
            "Ces verifications n'ont pas pu etre menees a leur terme : une absence de "
            "resultat ne prouve pas l'absence de vulnerabilite."
        ))
        for item in limitations:
            _mc(pdf, 5, _latin1(f"- {item}"))
        pdf.ln(1)

    pdf.output(str(out))
    return out


def _h2(pdf, title: str) -> None:
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(255)
    pdf.cell(0, 8, _latin1("  " + title), new_x="LMARGIN", new_y="NEXT", fill=True)
    pdf.set_text_color(0)
    pdf.ln(2)
