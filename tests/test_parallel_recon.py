"""Tests du scan multi-hôtes en parallèle borné.

Le parallélisme est une optimisation, pas un droit d'écrire n'importe où : le
contexte n'est pas conçu pour des écritures concurrentes. Ces tests fixent donc
les quatre propriétés qui rendent l'optimisation utilisable :

1. **la borne est respectée** — jamais plus de ``parallel`` nmap à la fois ;
2. **le résultat ne dépend pas de l'ordre d'arrivée** — même rapport ;
3. **c'est réellement plus rapide** — sinon l'optimisation ne sert à rien ;
4. **un hôte cassé ne coûte qu'un hôte** — la mission continue.

Le profil ``ghost`` est testé à part : il doit rester séquentiel, sinon la
promesse de discrétion du profil serait fausse.
"""

from __future__ import annotations

import ipaddress
import threading
import time

import pytest

from core.context import Context, Service
from core.scope import Scope, ScopeViolation
from core.stealth import StealthProfile, get_profile
from modules.recon_nmap import HostScan, NmapRecon


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    """Neutralise le pacing du profil de furtivité.

    Ces tests mesurent la concurrence, pas l'attente volontaire entre deux
    scans : sans cela, chaque ``run`` paierait plusieurs secondes de sommeil et
    la mesure de vitesse deviendrait bruitée.
    """
    monkeypatch.setattr(StealthProfile, "sleep", lambda self: None)


def _scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")])


def _ctx(*hosts: str) -> Context:
    ctx = Context()
    for host in hosts:
        ctx.add_host(host)
    return ctx


def _scan_of(address: str, delay: float, port: int = 80) -> HostScan:
    """Scan factice : dort ``delay`` puis rend un service."""
    time.sleep(delay)
    return HostScan(
        address=address,
        services=[Service(host=address, port=port, name="http", product="nginx")],
        os_guess="Linux",
        logs=[f"Ouvert {address}:{port} -> http nginx"],
    )


class _Tracker:
    """Compte les scans simultanés pour vérifier la borne."""

    def __init__(self, delay: float = 0.05) -> None:
        self.delay = delay
        self.active = 0
        self.peak = 0
        self.seen: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, address: str, scope: Scope) -> HostScan:
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.seen.append(address)
        try:
            return _scan_of(address, self.delay)
        finally:
            with self._lock:
                self.active -= 1


class TestBound:
    def test_never_more_than_parallel_at_once(self, monkeypatch):
        tracker = _Tracker()
        monkeypatch.setattr(NmapRecon, "_scan_host_data", lambda self, a, s: tracker(a, s))

        hosts = [f"10.10.10.{i}" for i in range(1, 7)]
        NmapRecon(stealth=get_profile("normal"), parallel=2).run(_ctx(*hosts), _scope())

        assert tracker.peak == 2, f"borne dépassée : {tracker.peak} scans simultanés"
        assert sorted(tracker.seen) == hosts, "tous les hôtes doivent être scannés"

    def test_bound_is_capped_by_the_number_of_hosts(self, monkeypatch):
        tracker = _Tracker()
        monkeypatch.setattr(NmapRecon, "_scan_host_data", lambda self, a, s: tracker(a, s))

        NmapRecon(stealth=get_profile("normal"), parallel=8).run(
            _ctx("10.10.10.1", "10.10.10.2"), _scope()
        )
        assert tracker.peak == 2, "inutile d'ouvrir 8 fils pour 2 hôtes"

    def test_ghost_profile_stays_sequential(self, monkeypatch):
        """La discrétion du profil ghost passe avant la vitesse."""
        tracker = _Tracker(delay=0.01)
        monkeypatch.setattr(NmapRecon, "_scan_host_data", lambda self, a, s: tracker(a, s))

        module = NmapRecon(stealth=get_profile("ghost"), parallel=8)
        assert module.worker_count(10) == 1
        module.run(_ctx(*[f"10.10.10.{i}" for i in range(1, 5)]), _scope())

        assert tracker.peak == 1, "le profil ghost ne doit jamais paralléliser"

    def test_zero_or_negative_parallel_is_clamped(self):
        assert NmapRecon(stealth=get_profile("normal"), parallel=0).parallel == 1
        assert NmapRecon(stealth=get_profile("normal"), parallel=-3).parallel == 1


class TestSpeed:
    def test_parallel_is_faster_than_sequential(self, monkeypatch):
        """Quatre hôtes à 0,12 s : ~0,12 s en parallèle contre ~0,48 s en série."""
        monkeypatch.setattr(NmapRecon, "_scan_host_data", lambda self, a, s: _scan_of(a, 0.12))
        hosts = [f"10.10.10.{i}" for i in range(1, 5)]

        fast = NmapRecon(stealth=get_profile("normal"), parallel=4)
        started = time.monotonic()
        fast.run(_ctx(*hosts), _scope())
        parallel_elapsed = time.monotonic() - started

        slow = NmapRecon(stealth=get_profile("normal"), parallel=1)
        started = time.monotonic()
        slow.run(_ctx(*hosts), _scope())
        sequential_elapsed = time.monotonic() - started

        assert parallel_elapsed < sequential_elapsed * 0.6, (
            f"parallèle={parallel_elapsed:.2f}s séquentiel={sequential_elapsed:.2f}s"
        )


class TestDeterminism:
    def test_application_order_follows_host_order(self, monkeypatch):
        """Un hôte lent scanné en premier doit tout de même être appliqué en premier."""

        def uneven(self, address, scope):
            # Le premier hôte est le plus lent : sans réordonnancement explicite,
            # il arriverait dernier et changerait l'ordre du rapport.
            delay = 0.15 if address.endswith(".1") else 0.01
            return _scan_of(address, delay)

        monkeypatch.setattr(NmapRecon, "_scan_host_data", uneven)
        hosts = ["10.10.10.1", "10.10.10.2", "10.10.10.3"]
        ctx = _ctx(*hosts)
        NmapRecon(stealth=get_profile("normal"), parallel=3).run(ctx, _scope())

        applied = [
            entry["message"] for entry in ctx.timeline
            if "service(s) ouvert(s) sur" in entry["message"]
        ]
        assert [msg.split(" sur ")[-1] for msg in applied] == hosts

    def test_two_identical_runs_give_the_same_result(self, monkeypatch):
        monkeypatch.setattr(NmapRecon, "_scan_host_data", lambda self, a, s: _scan_of(a, 0.02))
        hosts = ["10.10.10.3", "10.10.10.1", "10.10.10.2"]

        results = []
        for _ in range(2):
            ctx = _ctx(*hosts)
            NmapRecon(stealth=get_profile("normal"), parallel=3).run(ctx, _scope())
            results.append([(h, [s.port for s in ctx.hosts[h].services]) for h in ctx.hosts])

        assert results[0] == results[1]


class TestFailureIsolation:
    def test_one_broken_host_does_not_stop_the_others(self, monkeypatch):
        def flaky(self, address, scope):
            if address.endswith(".2"):
                raise RuntimeError("boom")
            return _scan_of(address, 0.01)

        monkeypatch.setattr(NmapRecon, "_scan_host_data", flaky)
        ctx = _ctx("10.10.10.1", "10.10.10.2", "10.10.10.3")
        NmapRecon(stealth=get_profile("normal"), parallel=3).run(ctx, _scope())

        assert ctx.hosts["10.10.10.1"].services, "les hôtes sains doivent être remplis"
        assert ctx.hosts["10.10.10.3"].services
        assert not ctx.hosts["10.10.10.2"].services
        assert any(
            "Erreur inattendue sur 10.10.10.2" in entry["message"] for entry in ctx.timeline
        ), "la panne doit être journalisée, pas avalée"

    def test_failed_scan_is_not_recorded_as_an_empty_host(self):
        """Un échec ne doit pas créer « 0 service » : ça se lirait comme un hôte sain."""
        ctx = Context()
        ctx.add_host("10.10.10.1")
        scan = HostScan(address="10.10.10.1", logs=["Timeout après 600s"], error="timeout")
        NmapRecon(stealth=get_profile("normal"))._apply(ctx, scan)

        assert any("Timeout" in entry["message"] for entry in ctx.timeline)
        assert not any("service(s) ouvert(s)" in entry["message"] for entry in ctx.timeline)


class TestScopeStillEnforced:
    def test_out_of_scope_host_is_refused_before_any_scan(self, monkeypatch):
        called: list[str] = []
        monkeypatch.setattr(
            NmapRecon, "_scan_host_data",
            lambda self, a, s: (called.append(a), _scan_of(a, 0))[1],
        )
        ctx = Context()
        ctx.add_host("192.0.2.10")  # hors du /24 autorisé

        with pytest.raises(ScopeViolation):
            NmapRecon(stealth=get_profile("normal"), parallel=4).run(ctx, _scope())

        assert called == [], "aucun scan ne doit partir sur un hôte hors périmètre"
