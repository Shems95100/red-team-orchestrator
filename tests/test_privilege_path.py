"""Tests du chemin de privilège (`modules/privilege_path.py`).

Le module ne contacte rien : il corrèle des ports déjà connus. Deux exigences
en découlent, verrouillées ici :

* ``should_run`` doit rester un prédicat **pur** — il ne modifie pas le contexte ;
* la preuve doit dire **d'où viennent** les ports (mesurés, importés, ou simples
  correspondances de numéro), sinon une corrélation passe pour une mesure.
"""

from __future__ import annotations

import ipaddress

import pytest

from core.context import Context, Service
from core.scope import Scope, ScopeViolation
from core.stealth import get_profile
from modules.privilege_path import PrivilegePath, _is_admin, _is_domain

HOST = "10.0.0.7"


def _scope(host: str = HOST) -> Scope:
    return Scope(networks=[ipaddress.ip_network(f"{host}/32")])


def _ctx(services: list[Service], host: str = HOST) -> Context:
    ctx = Context()
    ctx.add_host(host).services.extend(services)
    return ctx


def _svc(port: int, name: str, method: str) -> Service:
    return Service(host=HOST, port=port, name=name, method=method)


def _module() -> PrivilegePath:
    return PrivilegePath(stealth=get_profile("normal"))


class TestPredicates:
    @pytest.mark.parametrize(("port", "name"), [(88, "kerberos"), (389, "ldap"), (636, "ldaps")])
    def test_domain_services(self, port, name):
        assert _is_domain(_svc(port, name, "probed")) is True

    @pytest.mark.parametrize(("port", "name"), [(445, "microsoft-ds"), (5985, "wsman"), (3389, "rdp")])
    def test_admin_services(self, port, name):
        assert _is_admin(_svc(port, name, "probed")) is True

    def test_http_is_neither(self):
        service = _svc(80, "http", "probed")
        assert _is_domain(service) is False
        assert _is_admin(service) is False


class TestShouldRun:
    def test_true_when_same_host_has_both(self):
        ctx = _ctx([_svc(88, "kerberos", "probed"), _svc(445, "microsoft-ds", "probed")])
        assert _module().should_run(ctx) is True

    def test_false_when_surfaces_are_on_different_hosts(self):
        ctx = Context()
        ctx.add_host("10.0.0.8").services.append(Service(host="10.0.0.8", port=88, name="kerberos"))
        ctx.add_host("10.0.0.9").services.append(Service(host="10.0.0.9", port=445, name="microsoft-ds"))
        assert _module().should_run(ctx) is False

    def test_false_without_services(self):
        assert _module().should_run(Context()) is False

    def test_predicate_does_not_mutate_the_context(self, monkeypatch):
        ctx = _ctx([_svc(88, "kerberos", "probed"), _svc(445, "microsoft-ds", "probed")])

        def boom(*args, **kwargs):
            raise AssertionError("should_run ne doit pas créer d'hôte")

        monkeypatch.setattr(ctx, "add_host", boom)

        assert _module().should_run(ctx) is True
        assert _module().should_run(ctx) is True
        assert list(ctx.hosts) == [HOST]


class TestRun:
    def test_evidence_states_table_provenance(self):
        ctx = _ctx([_svc(88, "kerberos", "table"), _svc(445, "microsoft-ds", "table")])
        module = _module()

        module.run(ctx, _scope())

        finding = ctx.findings[0]
        assert "déduits du seul numéro de port" in finding.detail
        assert finding.confidence == "tentative"

    def test_evidence_states_probed_provenance(self):
        ctx = _ctx([_svc(88, "kerberos", "probed"), _svc(445, "microsoft-ds", "probed")])

        _module().run(ctx, _scope())

        assert "vus par cet outil" in ctx.findings[0].detail

    def test_evidence_states_scanner_provenance(self):
        ctx = _ctx([_svc(88, "kerberos", "scanner"), _svc(445, "microsoft-ds", "scanner")])

        _module().run(ctx, _scope())

        assert "annoncés par un rapport scanner" in ctx.findings[0].detail

    def test_two_findings_for_smb(self):
        ctx = _ctx([_svc(389, "ldap", "probed"), _svc(445, "microsoft-ds", "probed")])

        _module().run(ctx, _scope())

        assert len(ctx.findings) == 2
        assert all(f.confidence == "tentative" for f in ctx.findings)

    def test_rdp_only_does_not_claim_smb_lateral_movement(self):
        ctx = _ctx([_svc(389, "ldap", "probed"), _svc(3389, "rdp", "probed")])

        _module().run(ctx, _scope())

        titles = [f.title for f in ctx.findings]
        assert len(titles) == 1
        assert "SMB / WinRM" not in titles[0]

    def test_host_without_admin_surface_is_silent(self):
        ctx = _ctx([_svc(389, "ldap", "probed"), _svc(80, "http", "probed")])

        _module().run(ctx, _scope())

        assert ctx.findings == []

    def test_out_of_scope_host_is_refused(self):
        ctx = _ctx([_svc(88, "kerberos", "probed"), _svc(445, "microsoft-ds", "probed")])
        other = Scope(networks=[ipaddress.ip_network("192.0.2.0/24")])

        with pytest.raises(ScopeViolation):
            _module().run(ctx, other)
