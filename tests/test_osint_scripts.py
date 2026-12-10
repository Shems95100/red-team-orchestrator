"""Tests de la collecte des scripts liés (`modules/osint.py`).

Le module annonçait « rechercher les affectations clé = valeur dans le HTML et
le JS lié » dans ses étapes de reproduction, sans jamais télécharger le JS : la
fuite la plus fréquente en pratique (une clé laissée dans un bundle) était donc
invisible, et l'étape annoncée n'était pas reproductible avec l'outil.

Ces tests verrouillent : extraction des ``<script src>`` de même origine, refus
des CDN tiers, borne du nombre de fichiers, et non-divulgation de la valeur.
"""

from __future__ import annotations

from core.context import Context
from core.scope import Scope
from modules.osint import OsintRecon, script_urls

PAGE = "http://10.0.0.5:8080/"

#: Bundle qui contient une clé d'API — le cas que le module ne voyait pas.
APP_JS = """
(function () {
  const API_KEY = "sk_live_9f8e7d6c5b4a";
  fetch("/api/v1/users", {headers: {Authorization: API_KEY}});
})();
"""

HTML_WITH_SCRIPTS = """
<!doctype html>
<html><head>
  <script src="/static/app.js"></script>
  <script src="/static/app.js"></script>
  <script src="https://cdn.example.net/jquery.js"></script>
  <script src="//cdn.example.net/other.js"></script>
  <script src="javascript:void(0)"></script>
  <script src='./static/vendor.js'></script>
</head><body>Contact : support@example.test</body></html>
"""


class _FakeOsint(OsintRecon):
    """``OsintRecon`` dont le réseau est remplacé par une table d'URL."""

    def __init__(self, pages: dict[str, str], **kwargs) -> None:
        super().__init__(**kwargs)
        self.pages = pages
        self.requested: list[str] = []

    def _get(self, url: str, scope: Scope) -> str:
        self.requested.append(url)
        return self.pages.get(url, "")


def _secret_finding(ctx: Context):
    return next(
        (f for f in ctx.findings if "Secret" in f.title),
        None,
    )


class TestScriptUrls:
    def test_keeps_only_same_origin_scripts(self):
        urls = script_urls(HTML_WITH_SCRIPTS, PAGE, limit=10)

        assert urls == [
            "http://10.0.0.5:8080/static/app.js",
            "http://10.0.0.5:8080/static/vendor.js",
        ]

    def test_limit_is_enforced(self):
        assert len(script_urls(HTML_WITH_SCRIPTS, PAGE, limit=1)) == 1

    def test_zero_limit_disables_collection(self):
        assert script_urls(HTML_WITH_SCRIPTS, PAGE, limit=0) == []

    def test_absolute_same_origin_is_kept(self):
        html = '<script src="http://10.0.0.5:8080/static/app.js"></script>'
        assert script_urls(html, PAGE, limit=5) == ["http://10.0.0.5:8080/static/app.js"]

    def test_other_origin_absolute_is_dropped(self):
        html = '<script src="https://10.0.0.6:8080/app.js"></script>'
        assert script_urls(html, PAGE, limit=5) == []


class TestHarvest:
    def test_secret_in_bundle_is_found_and_located(self):
        module = _FakeOsint({
            PAGE: HTML_WITH_SCRIPTS,
            "http://10.0.0.5:8080/static/app.js": APP_JS,
        })
        ctx = Context()

        module._harvest(ctx, "10.0.0.5", PAGE, Scope())

        finding = _secret_finding(ctx)
        assert finding is not None
        assert "static/app.js" in finding.detail
        assert "API_KEY" in finding.detail
        # La valeur elle-même ne doit jamais être recopiée dans le rapport.
        assert "sk_live_9f8e7d6c5b4a" not in finding.detail
        assert "sk_live_9f8e7d6c5b4a" not in finding.evidence

    def test_duplicate_script_is_fetched_once(self):
        module = _FakeOsint({
            PAGE: HTML_WITH_SCRIPTS,
            "http://10.0.0.5:8080/static/app.js": "",
            "http://10.0.0.5:8080/static/vendor.js": "",
        })

        module._harvest(Context(), "10.0.0.5", PAGE, Scope())

        assert module.requested.count("http://10.0.0.5:8080/static/app.js") == 1

    def test_third_party_cdn_is_never_requested(self):
        module = _FakeOsint({PAGE: HTML_WITH_SCRIPTS})

        module._harvest(Context(), "10.0.0.5", PAGE, Scope())

        assert not any("cdn.example.net" in url for url in module.requested)

    def test_html_without_script_only_fetches_the_page(self):
        module = _FakeOsint({PAGE: "<html><body>rien</body></html>"})

        module._harvest(Context(), "10.0.0.5", PAGE, Scope())

        assert module.requested == [PAGE]

    def test_max_scripts_zero_disables_download(self):
        module = _FakeOsint({PAGE: HTML_WITH_SCRIPTS}, max_scripts=0)

        module._harvest(Context(), "10.0.0.5", PAGE, Scope())

        assert module.requested == [PAGE]

    def test_emails_come_from_page_and_bundle(self):
        module = _FakeOsint({
            PAGE: HTML_WITH_SCRIPTS,
            "http://10.0.0.5:8080/static/app.js": '// contact: dev@example.test\n' + APP_JS,
            "http://10.0.0.5:8080/static/vendor.js": "/* vendor */",
        })
        ctx = Context()

        module._harvest(ctx, "10.0.0.5", PAGE, Scope())

        finding = next(f for f in ctx.findings if "e-mail" in f.title)
        assert "support@example.test" in finding.detail
        assert "dev@example.test" in finding.detail
        assert finding.evidence == f"{PAGE} (+2 script(s) lié(s))"

    def test_aws_key_in_bundle_is_high_confidence(self):
        module = _FakeOsint({
            PAGE: '<script src="/static/app.js"></script>',
            "http://10.0.0.5:8080/static/app.js": 'const k = "AKIA7Q4W2E9R1T6Y3U8I";',
        })
        ctx = Context()

        module._harvest(ctx, "10.0.0.5", PAGE, Scope())

        finding = _secret_finding(ctx)
        assert finding.severity == "high"
        assert finding.confidence == "firm"

    def test_empty_page_is_silent(self):
        module = _FakeOsint({})
        ctx = Context()

        module._harvest(ctx, "10.0.0.5", PAGE, Scope())

        assert ctx.findings == []

    def test_placeholder_in_bundle_is_not_a_finding(self):
        module = _FakeOsint({
            PAGE: '<script src="/static/config.js"></script>',
            "http://10.0.0.5:8080/static/config.js": 'const API_KEY = "VOTRE_CLE_ICI";',
        })
        ctx = Context()

        module._harvest(ctx, "10.0.0.5", PAGE, Scope())

        assert _secret_finding(ctx) is None
