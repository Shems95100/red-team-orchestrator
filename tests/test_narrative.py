"""Le récit du raisonnement ne doit ni se répéter ni s'attribuer un travail tiers.

Deux défauts constatés sur une mission réelle importée depuis OpenVAS :

1. « Les risques les plus probables sont : « Version du serveur web divulguée »
   (85%), « Version du serveur web divulguée » (85%), … » — les hypothèses étant
   instanciées par service, deux ports portant la même faiblesse produisaient un
   doublon qui se lit comme une erreur de calcul.
2. « J'ai observé … 3 service(s) exposé(s) » alors que les trois ports venaient
   d'un fichier scanner : le récit s'attribuait une observation qu'il n'avait pas
   faite.
"""

from core.context import Context, Service
from core.reasoning import reason

HOST = "10.0.0.9"


def _ctx(*services: Service) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.extend(services)
    return ctx


def _http(port: int, method: str = "probed") -> Service:
    return Service(host=HOST, port=port, name="http", product="Apache",
                   version="2.4.49", method=method)


def _risks_line(narrative: list[str]) -> str:
    return next(
        line for line in narrative if line.startswith("Les risques prioritaires")
    )


def _titles(line: str) -> list[str]:
    return [part.split("»")[0].strip() for part in line.split("« ")[1:]]


def test_same_weakness_on_two_ports_is_announced_once() -> None:
    result = reason(_ctx(_http(80), _http(8080)))

    line = _risks_line(result.narrative)
    titles = _titles(line)

    assert titles, "la phrase doit citer au moins un risque"
    assert len(titles) == len(set(titles)), f"titre répété dans : {line}"


def test_grouped_weakness_states_how_many_services_are_concerned() -> None:
    result = reason(_ctx(_http(80), _http(8080)))

    line = _risks_line(result.narrative)

    # La même faiblesse sur deux ports : la phrase doit le dire, pas le répéter.
    assert "sur 2 services" in line


def test_single_service_has_no_useless_count() -> None:
    result = reason(_ctx(_http(80)))

    line = _risks_line(result.narrative)

    assert "sur " not in line


def test_narrative_distinguishes_imported_services_from_observed_ones() -> None:
    result = reason(_ctx(_http(443, method="scanner")))

    first = result.narrative[0]

    assert "dont 1 issu(s) d'un import scanner, non recontacté(s)" in first
    # « observé » et « non recontacté » dans la même phrase se contrediraient.
    assert first.startswith("J'ai relevé")
    assert "service(s) exposé(s)" not in first


def test_narrative_stays_plain_when_everything_was_observed() -> None:
    result = reason(_ctx(_http(80)))

    first = result.narrative[0]

    assert "import scanner" not in first
    assert "J'ai observé 1 hôte(s) et 1 service(s)" in first


def test_sentence_states_the_ranking_criterion() -> None:
    """Une probabilité plus faible peut passer devant : encore faut-il l'expliquer."""
    result = reason(_ctx(_http(80), _http(8080)))

    assert "classés par probabilité × impact" in _risks_line(result.narrative)


def test_titles_are_still_ranked_by_expected_risk() -> None:
    """Le regroupement ne doit pas casser le classement : le premier reste le pire."""
    result = reason(_ctx(_http(80), _http(8080)))

    grouped = {}
    for hypothesis in result.hypotheses:
        grouped.setdefault(hypothesis.title, []).append(hypothesis)
    best_title = max(
        grouped.items(), key=lambda item: max(h.expected_risk() for h in item[1])
    )[0]

    assert _titles(_risks_line(result.narrative))[0] == best_title
