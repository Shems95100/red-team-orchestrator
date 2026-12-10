"""Provenance des hypothèses : on ne teste que le service que le rapport nomme.

Défaut observé avant correctif : sur un hôte exposant du HTTP en clair (8081) et
du TLS (8443), la boucle adaptative rapportait une vérification TLS réussie sous
le service 8081. La preuve était réelle — elle avait bien été recueillie sur le
8443 — mais attribuée au mauvais port, ce qui rendait le constat irreproductible
par le lecteur du rapport.

Deux causes, corrigées ici et verrouillées par ces tests :

1. l'hypothèse ``tls-weak-config`` était attachée aux motifs « serveur web »,
   qui couvrent aussi 80/8080/8000/8888, donc du HTTP sans TLS ;
2. la probe choisissait « le premier service TLS de l'hôte » au lieu du service
   porté par l'hypothèse (``service_key``).
"""

from __future__ import annotations

from ipaddress import ip_network

from core.adaptive import run_adaptive
from core.context import Context, Service
from core.investigation import Probe, ProbeOutcome, ProbeResult, Risk
from core.knowledge import hypotheses_for, speaks_tls
from core.reasoning import reason
from core.reporting import plan_rows, plan_target
from core.scope import Scope
from modules.verification_probes import tls_service_for, web_service_for

HOST = "10.0.0.5"
SCOPE = Scope(networks=[ip_network("10.0.0.0/24")])
TLS_KEY = "tls-weak-config"
PLAIN_HTTP = f"{HOST}:8081/tcp"
TLS_SERVICE = f"{HOST}:8443/tcp"


def context_with(*services: Service) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.extend(services)
    return ctx


def template_keys(service: Service) -> set[str]:
    return {template.key for template in hypotheses_for(service)}


# --------------------------------------------------------------------------- #
# 1. La connaissance n'attache plus TLS à du HTTP en clair
# --------------------------------------------------------------------------- #
def test_plain_http_is_not_a_tls_service() -> None:
    assert not speaks_tls(Service(host=HOST, port=8081, name="http"))
    assert not speaks_tls(Service(host=HOST, port=8080, name="http"))
    assert TLS_KEY not in template_keys(Service(host=HOST, port=8081, name="http"))
    assert TLS_KEY not in template_keys(Service(host=HOST, port=8080, name="http"))


def test_tls_service_keeps_the_tls_hypothesis() -> None:
    # Port nu (nmap ``method="table"``) : c'est le port qui tranche.
    assert speaks_tls(Service(host=HOST, port=8443, name="http"))
    assert TLS_KEY in template_keys(Service(host=HOST, port=8443, name="http"))
    assert TLS_KEY in template_keys(Service(host=HOST, port=443, name="https"))
    # TLS sur un port inhabituel, nommé par nmap.
    assert speaks_tls(Service(host=HOST, port=9000, name="https"))
    assert TLS_KEY in template_keys(Service(host=HOST, port=9000, name="https"))


# --------------------------------------------------------------------------- #
# 2. Les probes respectent le service de l'hypothèse
# --------------------------------------------------------------------------- #
def test_tls_probe_only_accepts_the_named_service() -> None:
    ctx = context_with(
        Service(host=HOST, port=8081, name="http"),
        Service(host=HOST, port=8443, name="https"),
    )
    # Sans clé : premier service TLS de l'hôte (compatibilité des appels directs).
    first = tls_service_for(ctx, HOST)
    assert first is not None and first.port == 8443
    # Avec la clé du service en clair, il n'y a rien de TLS à tester.
    assert tls_service_for(ctx, HOST, PLAIN_HTTP) is None
    # Avec la clé du 8443, on teste bien le 8443.
    named = tls_service_for(ctx, HOST, TLS_SERVICE)
    assert named is not None and named.port == 8443


def test_web_probe_returns_the_named_service() -> None:
    ctx = context_with(
        Service(host=HOST, port=8443, name="https"),
        Service(host=HOST, port=8081, name="http"),
    )
    fallback = web_service_for(ctx, HOST)
    assert fallback is not None and fallback.port == 8443
    named = web_service_for(ctx, HOST, PLAIN_HTTP)
    assert named is not None and named.port == 8081


# --------------------------------------------------------------------------- #
# 3. Bout en bout : la boucle adaptative ne teste pas le 8081 en TLS
# --------------------------------------------------------------------------- #
class RecordingTlsProbe(Probe):
    """Probe TLS sans réseau : elle enregistre le service qu'on lui présente."""

    name = "verify-tls-config"
    risk = Risk.SAFE

    def __init__(self) -> None:
        self.services: list[str] = []

    def run(self, hyp, ctx, scope):  # type: ignore[no-untyped-def]
        self.services.append(getattr(hyp, "service", ""))
        return ProbeResult(ProbeOutcome.INCONCLUSIVE, note="mesure non effectuée (test)")


def test_adaptive_loop_never_labels_a_plain_http_service_as_tls() -> None:
    ctx = context_with(
        Service(host=HOST, port=8081, name="http"),
        Service(host=HOST, port=8443, name="https"),
    )
    tls_hypotheses = [
        hyp for hyp in reason(ctx, SCOPE).hypotheses if hyp.template.key == TLS_KEY
    ]
    assert [hyp.service_key for hyp in tls_hypotheses] == [TLS_SERVICE]

    probe = RecordingTlsProbe()
    run_adaptive(ctx, SCOPE, [probe], mapping={TLS_KEY: probe.name})
    assert probe.services == [TLS_SERVICE]


# --------------------------------------------------------------------------- #
# 4. Le rapport affiche le port visé, pas seulement l'hôte
# --------------------------------------------------------------------------- #
def test_verification_plan_names_the_port() -> None:
    ctx = context_with(
        Service(host=HOST, port=443, name="https"),
        Service(host=HOST, port=8443, name="https"),
    )
    ctx.reasoning = reason(ctx, SCOPE, budget=24)
    rows = plan_rows(ctx)

    tls_targets = {row["target"] for row in rows if "TLS" in row["action"]}
    assert tls_targets == {f"{HOST} (443/tcp)", f"{HOST} (8443/tcp)"}
    # Deux actions distinctes ne doivent plus produire deux lignes identiques.
    pairs = [(row["target"], row["action"]) for row in rows]
    assert len(set(pairs)) == len(pairs)


def test_plan_target_falls_back_to_the_host() -> None:
    assert plan_target(HOST, "") == HOST
    assert plan_target(HOST, "autre:443/tcp") == HOST
    assert plan_target(HOST, TLS_SERVICE) == f"{HOST} (8443/tcp)"
