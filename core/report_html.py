"""
report_html.py — Rapport HTML auto-suffisant (CSS inline, aucune dépendance).

Rendu propre, lisible, imprimable en PDF depuis n'importe quel navigateur
(Ctrl+P). Reprend les mêmes sections que le rapport Markdown, avec des badges
de criticité colorés.

Les données affichées viennent des fonctions de présentation partagées de
:mod:`core.reporting` (score par cible, synthèse exécutive, chemins d'attaque,
plan de remédiation) : le HTML ne peut donc pas afficher une conclusion
différente du Markdown ou du PDF.
"""

from __future__ import annotations

from datetime import UTC, datetime
from html import escape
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
    adaptive_paragraphs,
    adaptive_rows,
    attack_step_parts,
    calibration_paragraphs,
    decision_paragraphs,
    detection_rows,
    ensure_analysis,
    executive_paragraphs,
    finding_cvss_text,
    hypothesis_rows,
    hypothesis_status_label,
    hypothesis_target,
    investigation_consequence,
    path_rows,
    plan_rows,
    remediation_rows,
    risk_rows,
    service_provenance_label,
    stop_reason_label,
)
from core.scope import Scope

SEV_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#c2410c",
    "low": "#a16207", "info": "#334155",
}
PRIORITY_COLOR = {"P1": "#7f1d1d", "P2": "#b91c1c", "P3": "#c2410c", "P4": "#334155"}

CSS = """
:root{
  --bg:#0b1020; --bg2:#111827; --panel:#121b2d; --panel2:#162134; --line:#263244;
  --text:#e5edf9; --muted:#a5b4cf; --good:#22c55e; --warn:#f59e0b; --bad:#ef4444; --info:#60a5fa;
}
body{font-family:Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:1100px;margin:32px auto;padding:0 24px;background:radial-gradient(circle at top,#1a2335 0%,#0b1020 30%,#050b16 100%);color:var(--text);line-height:1.6}
body:before{content:"";position:fixed;top:0;left:0;right:0;height:8px;background:linear-gradient(90deg,#ef4444,#f97316,#facc15,#22c55e,#60a5fa,#a855f7)}
h1{margin:0 0 10px;font-size:2.2rem;border-bottom:2px solid rgba(96,165,250,.7);padding-bottom:10px;letter-spacing:.04em;text-transform:uppercase;color:#f3f7ff;text-shadow:0 0 18px rgba(96,165,250,.5)}
h2{margin-top:30px;padding-bottom:8px;margin-bottom:12px;border-bottom:1px solid rgba(96,165,250,.4);color:#f8fbff;letter-spacing:.06em;text-transform:uppercase}
h3{margin-top:18px;color:#dfe9ff}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;color:#fff;font-size:12px;font-weight:700;letter-spacing:.3px;box-shadow:0 0 15px rgba(239,68,68,.35)}
.finding{border:1px solid rgba(96,165,250,.35);border-left-width:6px;border-radius:12px;padding:14px 16px;margin:14px 0;background:linear-gradient(180deg,rgba(15,23,42,.9),rgba(10,17,29,.98));box-shadow:0 0 25px rgba(59,130,246,.08),0 8px 30px rgba(0,0,0,.22)}
.kpi{display:inline-block;background:linear-gradient(135deg,#111827,#1e293b);color:#fff;border:1px solid rgba(96,165,250,.5);border-radius:12px;padding:14px 18px;margin:6px 8px 6px 0;text-align:center;min-width:150px;box-shadow:0 0 22px rgba(96,165,250,.12),0 12px 20px rgba(0,0,0,.18)}
.kpi .n{font-size:28px;font-weight:800;display:block;color:#f8fbff}
.summary-box{background:linear-gradient(135deg,rgba(17,24,39,.95),rgba(30,41,59,.9));border:1px solid rgba(96,165,250,.35);border-radius:12px;padding:16px 18px;margin:14px 0;color:var(--text);box-shadow:0 0 18px rgba(96,165,250,.08),0 10px 25px rgba(0,0,0,.18)}
.summary-box strong{color:#f8fbff}
.rem{background:rgba(34,197,94,.08);border-left:4px solid var(--good);padding:10px 12px;margin-top:10px;border-radius:6px;color:#dfffe9}
.att{color:var(--muted);font-size:13px}
code{background:#0f172a;border:1px solid rgba(96,165,250,.3);padding:2px 6px;border-radius:6px;font-size:13px;color:#dbeafe}
table{border-collapse:collapse;width:100%;background:rgba(15,23,42,.7);border:1px solid rgba(96,165,250,.25);border-radius:8px;overflow:hidden}td,th{border:1px solid rgba(96,165,250,.2);padding:8px 10px;text-align:left;color:var(--text)}
.muted{color:var(--muted);font-size:13px}
pre{background:linear-gradient(180deg,#0f172a,#0b1020);color:#d8e6ff;padding:14px;border-radius:12px;overflow-x:auto;font-size:12px;border:1px solid rgba(96,165,250,.2);box-shadow:inset 0 0 12px rgba(96,165,250,.05)}
"""


def _badge(text: str, color: str) -> str:
    return f"<span class='badge' style='background:{color}'>{escape(text)}</span>"


def generate_html(ctx: Context, out_path: str | Path, stealth_name: str | None = None,
                  scope: Scope | None = None) -> Path:
    ensure_analysis(ctx, scope)
    out = Path(out_path)
    score, label = _risk_score(ctx)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    h: list[str] = []
    h.append("<!doctype html><html lang='fr'><head><meta charset='utf-8'>")
    h.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    h.append(f"<title>Rapport Red Team</title><style>{CSS}</style></head><body>")
    h.append("<h1>Rapport de mission — Red Team Orchestrator</h1>")
    h.append(f"<p class='muted'>Généré le {now} · Profil furtif : <b>{escape(stealth_name or 'n/a')}</b></p>")

    # --- Score de risque par cible (en tête) -------------------------------- #
    h.append("<h2>Score de risque par cible</h2>")
    rows = risk_rows(ctx)
    if rows:
        h.append(f"<p><b>Score global : {score}/100 — {escape(label)}</b></p>")
        h.append("<table><tr><th>Cible</th><th>Score</th><th>Niveau</th>"
                 "<th>Potentiel</th><th>Constats</th><th>CVSS max (est.)</th></tr>")
        for row in rows:
            mark = "" if row["max_cvss_real"] else " *"
            h.append(
                f"<tr><td><code>{escape(row['host'])}</code></td>"
                f"<td>{row['score']:.0f}</td><td>{escape(row['label'])}</td>"
                f"<td>{row['potential']:.0f}</td>"
                f"<td>{row['findings']} ({row['critical']}/{row['high']})</td>"
                f"<td>{row['max_cvss']:.1f}{mark}</td></tr>"
            )
        h.append("</table>")
        if any(not row["max_cvss_real"] for row in rows):
            h.append("<p class='muted'>CVSS marqué d'un astérisque : score estimé au milieu de "
                     "l'intervalle de la sévérité (aucun vecteur d'éditeur ni score NVD).</p>")
    else:
        h.append("<p class='muted'>Aucune cible évaluée.</p>")

    # --- Résumé exécutif ---------------------------------------------------- #
    h.append("<h2>Résumé exécutif</h2><div class='summary-box'>")
    for paragraph in executive_paragraphs(ctx):
        h.append(f"<p>{escape(paragraph)}</p>")
    h.append("</div>")

    # --- Périmètre ---------------------------------------------------------- #
    h.append("<h2>Autorisation et périmètre</h2><div class='summary-box'>")
    for detail in _authorization_details(ctx, scope):
        h.append(f"<p>{escape(detail)}</p>")
    h.append("</div>")

    # --- KPI ---------------------------------------------------------------- #
    h.append("<div>")
    h.append(f"<div class='kpi'><span class='n'>{len(ctx.hosts)}</span>hôtes</div>")
    h.append(f"<div class='kpi'><span class='n'>{len(ctx.all_services())}</span>services</div>")
    h.append(f"<div class='kpi'><span class='n'>{len(ctx.findings)}</span>findings</div>")
    h.append(f"<div class='kpi'><span class='n'>{score}/100</span>RISQUE ({escape(label)})</div>")
    h.append("</div>")

    # --- Surface d'attaque -------------------------------------------------- #
    h.append("<h2>Surface d'attaque</h2>")
    for host in ctx.hosts.values():
        name = escape(host.address) + (f" ({escape(host.hostname)})" if host.hostname else "")
        h.append(f"<h3>{name}</h3>")
        if host.os_guess:
            h.append(f"<p class='muted'>OS supposé : {escape(host.os_guess)}</p>")
        if host.services:
            # Colonne « provenance » : un service importé ne doit pas se lire
            # comme un port vérifié par la mission.
            h.append("<table><tr><th>Port</th><th>Service</th><th>Produit</th>"
                     "<th>Version</th><th>Provenance</th></tr>")
            for s in host.services:
                # Trois cas distincts : réservé (import/déduction), sondé (le
                # service a répondu) ou provenance non consignée par le module.
                tag = service_provenance_label(s)
                if not tag:
                    tag = "sondé (réponse réelle)" if s.method == "probed" else "non précisée"
                h.append(f"<tr><td>{s.port}/{escape(s.proto)}</td><td>{escape(s.name)}</td>"
                         f"<td>{escape(s.product)}</td><td>{escape(s.version)}</td>"
                         f"<td>{escape(tag)}</td></tr>")
            h.append("</table>")
        else:
            h.append("<p class='muted'>Aucun service ouvert détecté.</p>")

    # --- Findings ----------------------------------------------------------- #
    h.append("<h2>Vulnérabilités &amp; findings</h2>")
    if not ctx.findings:
        h.append("<p class='muted'>Aucun finding enregistré.</p>")
    for f in sorted(ctx.findings, key=lambda x: SEV_ORDER.get(x.severity, 9)):
        title, detail, remediation = _finding_report_fields(f)
        color = SEV_COLOR.get(f.severity, "#334155")
        h.append(f"<div class='finding' style='border-left-color:{color}'>")
        h.append(_badge(SEV_LABEL.get(f.severity, f.severity.upper()), color) + " ")
        h.append(f"<b>{escape(title)}</b>")
        h.append(f"<div class='muted'>Hôte : <code>{escape(f.host)}</code> · "
                 f"Confiance : {escape(CONF_LABEL.get(f.confidence, f.confidence))}</div>")
        if f.merged_count:
            details = f" ({escape(', '.join(f.merged_from))})" if f.merged_from else ""
            h.append(f"<div class='muted'>Constat croisé : {f.merged_count} occurrence(s) "
                     f"supplémentaire(s) fusionnée(s){details}</div>")
        if detail:
            h.append(f"<div>{escape(detail)}</div>")
        h.append(f"<div class='muted'>CVSS : {escape(finding_cvss_text(f))}</div>")
        evidence = _finding_evidence(f)
        if evidence:
            h.append(f"<div class='muted'>Preuve : {escape(evidence)}</div>")
        steps = _finding_steps(f)
        if steps:
            h.append("<div class='muted'>Reproduction : " + escape(" → ".join(steps)) + "</div>")
        if f.attack_refs:
            h.append("<div class='att'>MITRE ATT&amp;CK : " +
                     " ; ".join(escape(describe(t)) for t in f.attack_refs) + "</div>")
        if remediation:
            h.append(f"<div class='rem'>Remédiation : {escape(remediation)}</div>")
        h.append("</div>")

    # --- Limites de la collecte --------------------------------------------- #
    # Placées avant les chemins d'attaque : un lecteur doit savoir ce qui n'a pas
    # été testé avant de lire des déductions bâties sur une surface incomplète.
    if ctx.limitations:
        h.append("<h2>Limites de la collecte</h2><div class='summary-box'>")
        h.append("<p class='muted'>Ces vérifications n'ont pas pu être menées à leur terme. "
                 "Une absence de résultat ne prouve pas l'absence de vulnérabilité.</p><ul>")
        for item in ctx.limitations:
            h.append(f"<li>{escape(item)}</li>")
        h.append("</ul></div>")

    # --- Chemins d'attaque -------------------------------------------------- #
    paths = path_rows(ctx)
    if paths:
        h.append("<h2>Chemins d'attaque probables</h2>")
        h.append("<p class='muted'>Chaînes déduites de la surface observée : elles ne sont pas "
                 "exploitées automatiquement, elles indiquent où une compromission est la plus rentable.</p>")
        h.append("<table><tr><th>#</th><th>Chemin</th><th>Probabilité</th>"
                 "<th>Impact CVSS</th><th>Criticité</th></tr>")
        for index, row in enumerate(paths, start=1):
            h.append(f"<tr><td>{index}</td><td>{escape(row['name'])}</td>"
                     f"<td>{row['probability']}%</td><td>{row['impact']:.1f}</td>"
                     f"<td>{row['score']:.1f}/10</td></tr>")
        h.append("</table>")
        for index, row in enumerate(paths, start=1):
            h.append(f"<h3>Chemin {index} — {escape(row['name'])}</h3><ol>")
            for step in row["steps"]:
                text, host = attack_step_parts(step)
                # L'hôte n'est affiché que s'il n'est pas déjà nommé dans la phrase.
                suffix = f" <code>{escape(host)}</code>" if host else ""
                h.append(f"<li><b>{escape(step['tactic'])}</b> ({escape(step['technique'])}) — "
                         f"{escape(text)}{suffix}</li>")
            h.append("</ol>")

    # --- Raisonnement ------------------------------------------------------- #
    narrative = decision_paragraphs(ctx)
    hypotheses = hypothesis_rows(ctx)
    if narrative or hypotheses:
        h.append("<h2>Comment le bot a décidé</h2><div class='summary-box'>")
        for paragraph in narrative:
            h.append(f"<p>{escape(paragraph)}</p>")
        calibration = calibration_paragraphs(ctx)
        if calibration:
            h.append("<p><b>Calibration des probabilités annoncées</b></p><ul>")
            for line in calibration:
                h.append(f"<li>{escape(line)}</li>")
            h.append("</ul>")
        h.append("</div>")
        if hypotheses:
            h.append("<table><tr><th>Hypothèse</th><th>Cible</th><th>Probabilité</th>"
                     "<th>État</th><th>CVSS</th><th>Risque attendu</th></tr>")
            for row in hypotheses:
                h.append(f"<tr><td>{escape(row['title'])}</td>"
                         f"<td><code>{escape(hypothesis_target(row))}</code></td>"
                         f"<td>{row['probability']}%</td>"
                         f"<td>{escape(hypothesis_status_label(row))}</td>"
                         f"<td>{row['cvss']:.1f}</td><td>{row['expected']:.1f}</td></tr>")
            h.append("</table>")

    # --- Plan de vérification + boucle adaptative --------------------------- #
    # Le HTML n'affichait pas le plan de vérification alors que le Markdown et
    # le PDF le publiaient : les quatre formats doivent raconter la même chose.
    plan = plan_rows(ctx)
    adaptive = adaptive_paragraphs(ctx)
    if plan or adaptive:
        h.append("<h2>Plan de vérification et boucle adaptative</h2>")
        if plan:
            h.append("<table><tr><th>#</th><th>Phase</th><th>Action</th>"
                     "<th>Cible</th><th>Valeur attendue</th></tr>")
            for action in plan:
                h.append(f"<tr><td>{action['order']}</td>"
                         f"<td>{escape(action['phase'])}</td>"
                         f"<td>{escape(action['action'])}</td>"
                         f"<td><code>{escape(action['target'])}</code></td>"
                         f"<td>{action['expected']:.2f}</td></tr>")
            h.append("</table>")
        if adaptive:
            h.append("<h3>Ce que le moteur a appris en agissant</h3><ul>")
            for line in adaptive:
                h.append(f"<li>{escape(line)}</li>")
            h.append("</ul>")
            verifications = adaptive_rows(ctx)
            if verifications:
                h.append("<table><tr><th>Tour</th><th>Cible</th><th>Hypothèse</th>"
                         "<th>Vérification</th><th>Verdict</th><th>Probabilité</th></tr>")
                for row in verifications:
                    h.append(f"<tr><td>{row['round']}</td>"
                             f"<td><code>{escape(row['target'])}</code></td>"
                             f"<td>{escape(row['title'])}</td>"
                             f"<td>{escape(row['check'])}</td>"
                             f"<td>{escape(row['outcome_label'])}</td>"
                             f"<td>{row['probability_before']:.2f} -> "
                             f"{row['probability_after']:.2f}</td></tr>")
                h.append("</table>")

    # --- Investigation adaptative ------------------------------------------- #
    investigation = getattr(ctx, "investigation", None)
    if isinstance(investigation, dict):
        summary = investigation.get("summary", {})
        refuted = sum(1 for f in ctx.findings if f.confidence == "refuted")
        h.append("<h2>Investigation adaptative</h2>")
        h.append("<p>Chaque constat est traité comme une <b>hypothèse à confirmer</b>, pas "
                 "comme une vérité : chaque test rejoue l'observation et peut la confirmer "
                 "ou l'<b>écarter</b>.</p>")
        h.append("<table><tr><th>Hypothèses</th><th>Confirmées</th><th>Plausibles</th>"
                 "<th>Signalées scanner</th><th>Tests exécutés</th><th>Écartés</th>"
                 "<th>Arrêt</th></tr>")
        h.append(
            f"<tr><td>{summary.get('hypotheses_total', 0)}</td>"
            f"<td>{summary.get('confirmed', 0)}</td>"
            f"<td>{summary.get('plausible', 0)}</td>"
            f"<td>{summary.get('scanner_reported', 0)}</td>"
            f"<td>{summary.get('tests_run', 0)}</td>"
            f"<td>{refuted}</td>"
            f"<td>{escape(stop_reason_label(investigation.get('stop_reason')))}</td></tr>"
        )
        h.append("</table>")
        consequence = investigation_consequence(investigation)
        if consequence:
            h.append(f"<p class='muted'>{escape(consequence)}</p>")
        if refuted:
            h.append("<p class='muted'>Les constats écartés restent listés, rétrogradés en "
                     "information : la trace du test négatif est conservée.</p>")

    # --- Remédiation -------------------------------------------------------- #
    h.append("<h2>Plan de remédiation (Blue Team)</h2>")
    items = remediation_rows(ctx)
    if not items:
        h.append("<p class='muted'>Aucune action de correction n'a pu être déduite des constats.</p>")
    for priority in ("P1", "P2", "P3", "P4"):
        subset = [row for row in items if row["priority"] == priority]
        if not subset:
            continue
        h.append(f"<h3>{_badge(PRIORITY_LABEL[priority], PRIORITY_COLOR[priority])}</h3>")
        h.append("<table><tr><th>Action</th><th>Gravité</th><th>Cibles</th>"
                 "<th>Effort</th><th>Référentiels</th><th>Vérification</th></tr>")
        for row in subset:
            targets = ", ".join(escape(t) for t in row["targets"]) or "—"
            controls = escape(", ".join(row["controls"]) or "—")
            quick = " <b>(quick win)</b>" if row["quick_win"] else ""
            h.append(
                f"<tr><td><b>{escape(row['title'])}</b>{quick}<br><span class='muted'>"
                f"{escape(row['action'])}</span></td>"
                f"<td>{escape(row['severity_label'])}</td><td>{targets}</td>"
                f"<td>{escape(row['effort'])}</td><td>{controls}</td>"
                f"<td>{escape(row['verification'])}</td></tr>"
            )
        h.append("</table>")

    # --- Détection (Blue Team) ---------------------------------------------- #
    h.append("<h2>Détection &amp; supervision (Blue Team)</h2>")
    rules = detection_rows(ctx)
    if not rules:
        h.append("<p class='muted'>Aucun constat de gravité suffisante ne justifie "
                 "une règle de détection.</p>")
    else:
        h.append("<p>Chaque constat de gravité suffisante est traduit en règle Sigma "
                 "exportable, avec la technique MITRE ATT&amp;CK et les contre-mesures "
                 "MITRE D3FEND. Les règles sont livrées dans le fichier "
                 "<code>-detection.yml</code> : à tester en mode observation avant "
                 "d'alerter.</p>")
        h.append("<table><tr><th>Règle</th><th>Gravité</th><th>Technique</th>"
                 "<th>D3FEND</th><th>Télémétrie</th><th>Cibles</th></tr>")
        for row in rules:
            techniques = "; ".join(t for t in row["techniques"] if t) or "— (sans mappage offensif)"
            d3fend = ", ".join(row["d3fend"]) or "—"
            sources = "<br>".join(escape(s) for s in row["sources"]) or "—"
            targets = ", ".join(escape(t) for t in row["targets"]) or "—"
            h.append(
                f"<tr><td><b>{escape(row['title'])}</b><br><span class='muted'>"
                f"alerte {escape(row['level'])} · {row['findings_count']} constat(s)"
                f"</span></td><td>{escape(row['severity_label'])}</td>"
                f"<td>{escape(techniques)}</td><td>{escape(d3fend)}</td>"
                f"<td>{sources}</td><td>{targets}</td></tr>"
            )
        h.append("</table>")
        for row in rules:
            h.append(
                f"<p class='muted'><b>{escape(row['title'])}</b><br>"
                f"Signal : {escape(row['signal'])}<br>"
                f"Faux positifs : {escape(row['false_positives'])}<br>"
                f"<b>Angle mort : {escape(row['blind_spot'])}</b></p>"
            )

    # --- Timeline ----------------------------------------------------------- #
    h.append("<h2>Déroulé de la mission</h2><pre>")
    for e in ctx.timeline:
        h.append(escape(f"{e['ts']}  [{e['module']}] {e['message']}"))
    h.append("</pre>")

    h.append("</body></html>")
    out.write_text("\n".join(h), encoding="utf-8")
    return out
