"""Les deux modules qui inventaient des constats critiques sont verrouillés.

Contexte du correctif (audit initial) :

* ``exploit_ssh`` émettait un finding **CRITIQUE** dès qu'un service SSH existait,
  parce que son repli de correspondance CVE retournait une phrase contenant le
  mot « CVE ». Un OpenSSH à jour était donc présenté comme une voie
  d'exploitation validée.
* ``post_exploit`` écrivait des constats critiques « extraction de données » et
  « arrêt de service » alors que ``run()`` ne faisait qu'un ``guard()`` suivi
  d'une pause : rien n'était exécuté.

Ces tests figent le comportement corrigé, y compris l'absence totale de trafic
réseau — c'est la propriété qui rend la formulation « non exécutée » vraie.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import pytest

from core.context import Context, Finding, Service
from core.exploit_policy import ExploitPolicy
from core.scope import Scope, ScopeViolation
from core.stealth import get_profile
from modules.exploit_ssh import ExploitSSH
from modules.post_exploit import PostExploit

HOST = "10.10.10.10"
#: Profil sans latence : ces modules ne doivent rien émettre, on teste la logique.
FAST = get_profile("normal")


def _scope(*hosts: str) -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        hosts=set(hosts),
    )


def _ctx(service: Service | None = None, *, finding: Finding | None = None) -> Context:
    ctx = Context()
    host = ctx.add_host(HOST)
    if service is not None:
        host.services.append(service)
    if finding is not None:
        ctx.add_finding(finding)
    return ctx


def _forbid_network(monkeypatch) -> None:
    """Toute tentative de socket fait échouer le test."""

    def explode(*args, **kwargs):
        raise AssertionError("ce module ne doit émettre aucun trafic réseau")

    monkeypatch.setattr(socket, "socket", explode)
    monkeypatch.setattr(socket, "create_connection", explode)
    monkeypatch.setattr(socket, "getaddrinfo", explode)


# --------------------------------------------------------------------------- #
# exploit_ssh : la sévérité suit la donnée, pas la présence du service
# --------------------------------------------------------------------------- #

def test_current_openssh_is_not_reported_as_a_vulnerability(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx(Service(host=HOST, port=22, name="ssh",
                       product="OpenSSH", version="9.6p1", method="probed"))

    ExploitSSH(stealth=FAST).run(ctx, _scope())

    assert len(ctx.findings) == 1
    finding = ctx.findings[0]
    # Le défaut d'origine : un CRITIQUE systematique. La version n'a aucune CVE
    # connue dans la base : le constat doit être informatif, sans CVE inventée.
    assert finding.severity == "info"
    assert not finding.cve  # le modèle stocke une chaîne vide, pas None
    assert "aucune vulnérabilité confirmée" in finding.title.lower()
    assert "critique" not in finding.title.lower()


def test_vulnerable_version_cites_its_real_cve(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx(Service(host=HOST, port=22, name="ssh",
                       product="OpenSSH", version="8.5", method="probed"))

    ExploitSSH(stealth=FAST).run(ctx, _scope())

    assert ctx.findings, "une version réellement vulnérable doit être signalée"
    finding = ctx.findings[0]
    assert finding.cve == "CVE-2021-41617"
    assert finding.cvss is not None
    # « firm » : la version est observée, l'exploitation n'est pas testée.
    assert finding.confidence == "firm"
    assert finding.severity != "critical"


def test_the_ssh_module_does_not_touch_non_ssh_services(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx(Service(host=HOST, port=80, name="http",
                       product="nginx", version="1.18", method="probed"))

    ExploitSSH(stealth=FAST).run(ctx, _scope())

    assert ctx.findings == []


def test_ssh_out_of_scope_service_is_refused(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx(Service(host=HOST, port=22, name="ssh",
                       product="OpenSSH", version="9.6p1", method="probed"))

    with pytest.raises(ScopeViolation):
        ExploitSSH(stealth=FAST).run(ctx, Scope(hosts={"ailleurs.example"}))

    assert ctx.findings == []


# --------------------------------------------------------------------------- #
# post_exploit : documenter une intention n'est pas constater un fait
# --------------------------------------------------------------------------- #

def _policy(**kwargs: Any) -> ExploitPolicy:
    base: dict[str, Any] = {
        "min_severity": "high",
        "require_evidence": True,
        "allow_exploit": True,
    }
    base.update(kwargs)
    return ExploitPolicy(**base)


def _ctx_with_critical_finding() -> Context:
    return _ctx(finding=Finding(host=HOST, title="Service exposé", severity="critical",
                                confidence="firm", detail="bannière lue",
                                source_module="test"))


def test_planned_action_is_informative_and_states_it_was_not_executed(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx_with_critical_finding()
    module = PostExploit(stealth=FAST, enabled=True,
                         exploit_policy=_policy(allow_data_access=True))

    module.run(ctx, _scope())

    planned = [f for f in ctx.findings if "post-exploitation" in f.title.lower()]
    assert len(planned) == 1
    finding = planned[0]
    # Le défaut d'origine : un constat CRITIQUE « extraction de données ».
    assert finding.severity == "info"
    assert "NON exécutée" in finding.title
    assert "exécutée=non" in finding.evidence


def test_post_exploitation_never_produces_a_severe_finding(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx_with_critical_finding()
    module = PostExploit(stealth=FAST, enabled=True,
                         exploit_policy=_policy(allow_data_access=True,
                                                allow_web_shutdown=True))

    module.run(ctx, _scope())

    severities = {f.severity for f in ctx.findings if f.source_module == "post-exploit"}
    assert severities == {"info"}


def test_no_authorised_action_means_no_finding(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx_with_critical_finding()
    before = len(ctx.findings)
    module = PostExploit(stealth=FAST, enabled=True, exploit_policy=_policy())

    module.run(ctx, _scope())

    assert len(ctx.findings) == before


def test_should_run_requires_enablement_and_policy() -> None:
    policy = _policy(allow_data_access=True)

    assert PostExploit(stealth=FAST, enabled=False, exploit_policy=policy).should_run(
        _ctx_with_critical_finding()) is False
    assert PostExploit(stealth=FAST, enabled=True, exploit_policy=policy,
                       dry_run=True).should_run(_ctx_with_critical_finding()) is False
    assert PostExploit(stealth=FAST, enabled=True).should_run(
        _ctx_with_critical_finding()) is False
    # Toutes les conditions réunies : le module a bien vocation à s'exécuter.
    assert PostExploit(stealth=FAST, enabled=True,
                       exploit_policy=policy).should_run(_ctx_with_critical_finding()) is True


def test_post_exploit_out_of_scope_host_is_refused(monkeypatch) -> None:
    _forbid_network(monkeypatch)
    ctx = _ctx_with_critical_finding()
    module = PostExploit(stealth=FAST, enabled=True,
                         exploit_policy=_policy(allow_data_access=True))

    before = len(ctx.findings)
    with pytest.raises(ScopeViolation):
        module.run(ctx, Scope(hosts={"ailleurs.example"}))

    # Aucun constat ajouté : le refus arrive avant toute écriture.
    assert len(ctx.findings) == before
