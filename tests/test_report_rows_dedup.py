"""Tableaux du rapport : deux lignes identiques se lisent comme un double comptage.

Défauts constatés sur une mission réelle importée d'OpenVAS (un hôte, deux ports
web) :

1. le tableau des hypothèses affichait **deux fois** la même ligne (même titre,
   même hôte, même probabilité, même CVSS), parce que les hypothèses sont
   instanciées par service et que la colonne « Cible » n'affichait que l'hôte ;
2. trois chemins d'attaque distincts portaient le **même nom**
   (« Compromission de 127.0.0.1 »), donc indissociables dans le tableau ;
3. le récit parlait du chemin « le plus court » alors que le classement se fait
   par criticité, et disait « relie X à X » sur une cible unique.

Ces tests vérifient le rendu, pas seulement l'objet interne.
"""

from types import SimpleNamespace

from core import reporting
from core.context import Context, Service
from core.reasoning import Evidence, reason

HOST = "10.0.0.9"


def _ctx(*services: Service) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.extend(services)
    return ctx


def _http(port: int, method: str = "probed") -> Service:
    return Service(host=HOST, port=port, name="http", product="Apache",
                   version="2.4.49", method=method)


def _ctx_with_reasoning() -> Context:
    """Deux ports web : chaque gabarit produit une hypothèse par service."""
    ctx = _ctx(_http(80), _http(8080))
    ctx.reasoning = reason(ctx)
    return ctx


# --------------------------------------------------------------------------- #
# Tableau des hypothèses
# --------------------------------------------------------------------------- #

def test_same_hypothesis_on_two_ports_yields_a_single_row() -> None:
    rows = reporting.hypothesis_rows(_ctx_with_reasoning())
    titles = [row["title"] for row in rows]

    assert titles, "le raisonneur doit produire des hypothèses"
    assert len(titles) == len(set(titles)), f"titre répété : {titles}"


def test_merged_row_reports_every_service_it_covers() -> None:
    rows = reporting.hypothesis_rows(_ctx_with_reasoning())
    shared = [row for row in rows if row["services_count"] > 1]

    assert shared, "au moins un gabarit doit couvrir les deux ports"
    covered = shared[0]["service"]
    assert "80/tcp" in covered and "8080/tcp" in covered


def test_target_cell_does_not_repeat_the_host() -> None:
    rows = reporting.hypothesis_rows(_ctx_with_reasoning())
    row = next(row for row in rows if row["services_count"] > 1)

    cell = reporting.hypothesis_target(row)

    assert cell == f"{HOST} (80/tcp, 8080/tcp)"
    # « 10.0.0.9 (10.0.0.9:80/tcp, …) » : l'hôte deux fois, illisible.
    assert cell.count(HOST) == 1


def test_single_service_target_stays_bare() -> None:
    """Une hypothèse portée par un seul service n'a pas besoin de détail."""
    ctx = _ctx(Service(host=HOST, port=445, name="microsoft-ds", method="probed"))
    ctx.reasoning = reason(ctx)

    rows = reporting.hypothesis_rows(ctx)

    assert rows
    for row in rows:
        assert reporting.hypothesis_target(row) == HOST


def test_markdown_table_has_no_duplicate_hypothesis_line(tmp_path) -> None:
    ctx = _ctx_with_reasoning()
    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    _, _, table = text.partition("| Hypothèse | Cible |")
    body = [line for line in table.splitlines() if line.startswith("| ")][1:]
    titles = [line.split(" | ")[0].strip("| ") for line in body if line.startswith("| ")]

    assert titles
    assert len(titles) == len(set(titles)), f"lignes dupliquées : {titles}"


# --------------------------------------------------------------------------- #
# Chemins d'attaque
# --------------------------------------------------------------------------- #

def test_path_names_are_mutually_distinguishable() -> None:
    rows = reporting.path_rows(_ctx_with_reasoning())
    names = [row["name"] for row in rows]

    assert len(names) > 1, "le scénario de test doit produire plusieurs chemins"
    assert len(names) == len(set(names)), f"noms identiques : {names}"


def test_disambiguated_name_carries_the_entry_vector() -> None:
    rows = reporting.path_rows(_ctx_with_reasoning())
    suffixed = [row for row in rows if " via " in row["name"]]

    assert suffixed, "au moins un nom ambigu doit être explicité"
    for row in suffixed:
        # Le suffixe vient de la dernière étape, sans son « sur <hôte> » final.
        assert " sur " not in row["name"].split(" via ", 1)[1]


def test_unique_path_name_is_left_untouched() -> None:
    """Un seul chemin : inutile de l'alourdir d'un suffixe."""
    rows = reporting.path_rows(_ctx_with_reasoning())

    assert rows
    if len(rows) == 1:
        assert " via " not in rows[0]["name"]


# --------------------------------------------------------------------------- #
# Récit du raisonnement
# --------------------------------------------------------------------------- #

def test_narrative_announces_the_real_ranking_criterion() -> None:
    narrative = _ctx_with_reasoning().reasoning.narrative
    line = next(line for line in narrative if "chemin d'attaque" in line)

    assert "le plus critique" in line
    # Le classement se fait par probabilité × impact, pas par longueur.
    assert "le plus court" not in line


def test_narrative_does_not_say_link_host_to_itself() -> None:
    narrative = _ctx_with_reasoning().reasoning.narrative
    line = next(line for line in narrative if "chemin d'attaque" in line)

    assert f"relie {HOST} à {HOST}" not in line
    assert f"sur {HOST}" in line


# --------------------------------------------------------------------------- #
# Étapes de chemin : l'hôte n'est pas écrit deux fois
# --------------------------------------------------------------------------- #

def test_step_host_is_not_repeated_when_already_named() -> None:
    # Les étapes sont construites « <titre> sur <hôte> » ; le rendu ajoutait
    # l'hôte une seconde fois en fin de ligne.
    text, host = reporting.attack_step_parts(
        {"description": f"Interface exposée sur {HOST}", "host": HOST}
    )

    assert text == f"Interface exposée sur {HOST}"
    assert host == "", "l'hôte est déjà dans la phrase, il ne doit pas être réaffiché"


def test_step_host_is_shown_when_the_sentence_omits_it() -> None:
    text, host = reporting.attack_step_parts(
        {"description": "Version du serveur web divulguée", "host": HOST}
    )

    assert text == "Version du serveur web divulguée"
    assert host == HOST


def test_rendered_steps_never_repeat_the_host(tmp_path) -> None:
    ctx = _ctx_with_reasoning()
    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    # Forme fautive observée : « … sur 10.0.0.9 `10.0.0.9` ».
    assert f"{HOST} `{HOST}`" not in text


# --------------------------------------------------------------------------- #
# État d'une hypothèse fusionnée
# --------------------------------------------------------------------------- #

def test_merged_hypothesis_reports_the_weakest_status() -> None:
    """Un port confirmé + un port ouvert ne font pas une ligne « confirmée ». """
    group = [SimpleNamespace(status="confirmed"), SimpleNamespace(status="open")]

    assert reporting.hypothesis_status(group) == reporting.STATUS_LABEL["open"]


def test_homogeneous_hypothesis_keeps_its_status() -> None:
    group = [SimpleNamespace(status="supported"), SimpleNamespace(status="supported")]

    assert reporting.hypothesis_status(group) == reporting.STATUS_LABEL["supported"]


def test_merged_row_flags_mixed_statuses() -> None:
    """Le tableau signale un groupe hétérogène pour que le lecteur le sache."""
    rows = reporting.hypothesis_rows(_ctx_with_reasoning())

    assert rows
    assert all("status_mixed" in row for row in rows)
    assert not any(row["status_mixed"] for row in rows)


def _mixed_group(ctx: Context) -> str:
    """Rend hétérogène un groupe de deux ports : un confirmé, l'autre ouvert.

    ``Hypothesis.status`` est une propriété **dérivée de la probabilité** : on ne
    peut pas la fixer à la main sans créer un état qui n'existerait jamais en
    mission. On ajoute donc de vraies preuves fortes à l'un et on retire celles de
    l'autre — exactement ce que produirait un test réussi sur un port et pas sur
    le second.
    """
    grouped: dict[str, list] = {}
    for hyp in ctx.reasoning.hypotheses:
        grouped.setdefault(hyp.title, []).append(hyp)
    title, group = next((t, g) for t, g in grouped.items() if len(g) > 1)
    group[1].evidence.clear()  # aucune preuve : l'état retombe sur le prior
    for _ in range(2):         # deux preuves fortes : au-delà du seuil confirmé
        group[0].evidence.append(Evidence(description="preuve de test", strength=1.0))
    assert group[0].status == "confirmed", group[0].status
    # L'état du port sans preuve dépend du prior du gabarit (parfois « supported ») :
    # on vérifie qu'il n'est pas confirmé, sans supposer lequel des deux il est.
    assert group[1].status != "confirmed", group[1].status
    return title


def test_mixed_label_names_how_many_are_confirmed() -> None:
    """« ouverte » seul laisserait croire qu'aucun port n'est confirmé."""
    ctx = _ctx_with_reasoning()
    title = _mixed_group(ctx)

    row = next(r for r in reporting.hypothesis_rows(ctx) if r["title"] == title)
    label = reporting.hypothesis_status_label(row)

    assert row["status_mixed"] is True
    assert row["status_confirmed"] == 1
    # ``status`` est l'état le plus faible réellement observé (« ouverte » ou
    # « appuyée » selon le prior du gabarit) ; l'étiquette y ajoute le compte.
    assert label.startswith(row["status"] + " ")
    assert label.endswith("(1/2 confirmés)")


def test_mixed_label_fits_the_pdf_column() -> None:
    """Au-delà de 24 caractères, la cellule PDF serait tronquée."""
    ctx = _ctx_with_reasoning()
    title = _mixed_group(ctx)

    row = next(r for r in reporting.hypothesis_rows(ctx) if r["title"] == title)

    assert len(reporting.hypothesis_status_label(row)) <= 24


def test_mixed_status_appears_in_the_markdown_table(tmp_path) -> None:
    ctx = _ctx_with_reasoning()
    _mixed_group(ctx)

    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    assert "(1/2 confirmés)" in text
