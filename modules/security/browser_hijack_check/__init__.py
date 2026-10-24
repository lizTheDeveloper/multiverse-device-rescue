import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from rescue.models import (
    Action,
    CheckResult,
    Finding,
    FixResult,
    Mode,
    Platform,
    RiskLevel,
    Severity,
    SystemProfile,
)
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "browser_hijack_check"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "2s"

    emits_codes = [
        "security.browser_hijack_check.safari_homepage_suspicious",
        "security.browser_hijack_check.safari_search_engine_suspicious",
        "security.browser_hijack_check.chrome_managed_by_policy",
        "security.browser_hijack_check.chrome_homepage_suspicious",
        "security.browser_hijack_check.chrome_search_engine_suspicious",
        "security.browser_hijack_check.firefox_homepage_suspicious",
        "security.browser_hijack_check.firefox_search_engine_suspicious",
        "security.browser_hijack_check.all_browsers_clean",
        "security.browser_hijack_check.couldnt_check",
    ]

    # Registrable domains of well-known search engines and start pages. A host
    # matches only if it IS one of these or a subdomain of one (never a substring,
    # so "google.evil-search.xyz" does not match).
    LEGITIMATE_DOMAINS = (
        "bing.com",
        "duckduckgo.com",
        "yahoo.com",
        "yahoo.co.jp",
        "apple.com",
        "ecosia.org",
        "brave.com",
        "startpage.com",
        "qwant.com",
        "kagi.com",
        "msn.com",
        "live.com",
    )
    # Google's search/home domains: google.com plus Google's published country
    # domains (an explicit list, not a pattern). Only the bare domain and www. count;
    # sites.google.com, docs.google.com etc. host content anyone can publish.
    GOOGLE_COUNTRY_SUFFIXES = frozenset("ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co.ao co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th co.tz co.ug co.uk co.uz co.ve co.vi co.za co.zm co.zw com.af com.ag com.ai com.ar com.au com.bd com.bh com.bn com.bo com.br com.bz com.co com.cu com.cy com.do com.ec com.eg com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa com.pe com.pg com.ph com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr com.tw com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn ms mu mv mw ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tk tl tm tn to tt vg vu ws".split())

    # Hosts typical of browser hijackers.
    HIJACKER_HOST_RE = re.compile(
        r"(trovi|conduit|babylon|delta-?search|mysearch|search-?marquis|searchbaron|"
        r"yessearch|hao123|webssearches|izito|myway|mystart|search-?(?:results|hub)|"
        r"[a-z0-9-]*-search\.[a-z]+$)"
    )

    LEGITIMATE_PAGES = {
        "about:blank",
        "about:home",
        "about:newtab",
        "about:welcome",
        "chrome://newtab",
        "chrome://new-tab-page",
        "chrome-search://local-ntp/local-ntp.html",
        "edge://newtab",
        "favorites://",
        "topsites://",
    }

    # Exact Safari/Chrome/Firefox search-engine identifiers (compared whole, not as substrings).
    LEGITIMATE_SEARCH_ENGINES = {
        "com.google.www",
        "com.google.chrome",
        "com.bing.www",
        "com.duckduckgo",
        "com.yahoo.www",
        "com.ecosia.www",
        "google",
        "bing",
        "duckduckgo",
        "yahoo",
        "ecosia",
        "startpage",
        "qwant",
        "brave",
        "kagi",
    }

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._checked: list[str] = []
        self._not_checked: list[str] = []

        findings.extend(self._check_safari())
        findings.extend(self._check_chrome())
        findings.extend(self._check_firefox())

        if self._not_checked:
            findings.append(
                Finding(
                    title="Couldn't check part of your browser settings",
                    description=(
                        "These were not checked, which is not the same as being fine: "
                        + "; ".join(self._not_checked)
                        + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_hijack_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": list(self._not_checked)},
                )
            )

        if not self._checked and not findings:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason="No browser settings could be read on this Mac.",
            )

        # Nothing suspicious: say exactly what was looked at.
        if not any(f.severity != Severity.INFO for f in findings):
            findings.append(
                Finding(
                    title="No signs of browser hijacking in the settings checked",
                    description=(
                        "Checked: "
                        + "; ".join(self._checked)
                        + ". All of these point to well-known sites. This only covers "
                        "home pages, start-up pages and the default search engine; "
                        "a browser extension that redirects searches is covered by "
                        "the browser extensions check."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_hijack_check.all_browsers_clean",
                    data={"check": "all_browsers_clean", "checked": list(self._checked)},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "safari_homepage_suspicious":
                homepage = finding.data.get("homepage", "unknown")
                actions.append(
                    Action(
                        title="Reset Safari homepage",
                        description=(
                            f"Current homepage: {homepage}\n"
                            "To reset Safari homepage:\n"
                            "1. Open Safari\n"
                            "2. Go to Safari > Settings > General\n"
                            "3. Set 'Homepage' to 'about:blank' or a trusted site (e.g., google.com)\n"
                            "4. Click OK"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "safari_search_engine_suspicious":
                engine = finding.data.get("engine", "unknown")
                actions.append(
                    Action(
                        title="Reset Safari search engine",
                        description=(
                            f"Current search engine: {engine}\n"
                            "To reset Safari search engine:\n"
                            "1. Open Safari\n"
                            "2. Go to Safari > Settings > Search\n"
                            "3. Select a legitimate search engine (Google, Bing, DuckDuckGo, Yahoo)\n"
                            "4. Click OK"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "chrome_homepage_suspicious":
                homepage = finding.data.get("homepage", "unknown")
                actions.append(
                    Action(
                        title="Reset Chrome homepage",
                        description=(
                            f"Current homepage: {homepage}\n"
                            "To reset Chrome homepage:\n"
                            "1. Open Chrome\n"
                            "2. Go to Chrome > Settings > On startup\n"
                            "3. Select 'Open the New Tab page' or a trusted URL\n"
                            "4. If needed, uninstall suspicious extensions in Settings > Extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "chrome_search_engine_suspicious":
                engine = finding.data.get("engine", "unknown")
                actions.append(
                    Action(
                        title="Reset Chrome search engine",
                        description=(
                            f"Current search engine: {engine}\n"
                            "To reset Chrome search engine:\n"
                            "1. Open Chrome\n"
                            "2. Go to Chrome > Settings > Search engine\n"
                            "3. Select Google or another legitimate search engine from the list\n"
                            "4. If necessary, uninstall suspicious extensions in Settings > Extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "chrome_managed_by_policy":
                actions.append(
                    Action(
                        title="Review Chrome enterprise policy",
                        description=(
                            "Chrome is managed by enterprise policy. Verify that the policies "
                            "are from your organization and that you trust them. "
                            "Check Chrome > Settings > About Chrome to see policy details."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "firefox_homepage_suspicious":
                homepage = finding.data.get("homepage", "unknown")
                actions.append(
                    Action(
                        title="Reset Firefox homepage",
                        description=(
                            f"Current homepage: {homepage}\n"
                            "To reset Firefox homepage:\n"
                            "1. Open Firefox\n"
                            "2. Go to Firefox > Settings > Home\n"
                            "3. Set 'Homepage and new windows' to a trusted page (Google, Bing, etc.)\n"
                            "4. If needed, uninstall suspicious add-ons in Settings > Extensions & Themes"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "firefox_search_engine_suspicious":
                engine = finding.data.get("engine", "unknown")
                actions.append(
                    Action(
                        title="Reset Firefox search engine",
                        description=(
                            f"Current search engine: {engine}\n"
                            "To reset Firefox search engine:\n"
                            "1. Open Firefox\n"
                            "2. Go to Firefox > Settings > Search\n"
                            "3. Select a legitimate search engine from the dropdown\n"
                            "4. Remove any suspicious search engines from the list"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _warn(self, browser: str, kind: str, value: str, display: str | None = None, code: str = "") -> Finding:
        """Build a homepage/search-engine finding. kind is 'homepage' or 'search_engine'."""
        shown = display or value
        if kind == "homepage":
            noun, what = "opening to a website", "open to"
            tail = "when you start it"
            advice = {
                "Safari": "Open Safari, go to Settings (or Preferences) > General, and change the 'Homepage' back to a site you trust, like apple.com or your preferred search engine.",
                "Chrome": "Open Chrome, go to Settings > On startup, and change the setting to 'Open the New Tab page' or enter a site you trust.",
                "Firefox": "Open Firefox, go to Settings > Home, and change the 'Homepage and new windows' option back to a site you trust.",
            }[browser]
        else:
            noun, what = "a search engine", "use"
            tail = "for your searches"
            advice = {
                "Safari": "Open Safari, go to Settings (or Preferences) > Search, and select a search engine you trust, like Google, Bing, or DuckDuckGo.",
                "Chrome": "Open Chrome, go to Settings > Search engine > Search engine used in the address bar, and select a search engine you trust.",
                "Firefox": "Open Firefox, go to Settings > Search, and select a search engine you trust from the 'Default Search Engine' dropdown.",
            }[browser]
        verb = "is opening to" if kind == "homepage" else "is using"
        code_kind = "homepage" if kind == "homepage" else "search_engine"
        key = "homepage" if kind == "homepage" else "engine"
        return Finding(
            title=f"{browser} {verb} {'a website' if kind == 'homepage' else 'a search engine'} you may not recognize ({shown})",
            description=(
                f"Your {browser} browser is set to {what} {shown} {tail}. "
                "This is not one of the standard, well-known sites. It may be your own "
                "choice; it also often happens when a piece of software changes your "
                "browser settings without asking.\n\n"
                f"What to do: {advice}"
            ),
            severity=Severity.WARNING,
            category=self.category,
            code=code,
            data={"check": f"{browser.lower()}_{code_kind}_suspicious", key: shown},
        )

    def _check_safari(self) -> list[Finding]:
        findings = []
        homepage, ok1 = self._get_safari_default("HomePage")
        engine, ok2 = self._get_safari_default("SearchProviderIdentifier")
        if not (ok1 and ok2):
            self._not_checked.append("Safari's settings (the `defaults` tool did not answer)")
            return findings
        self._checked.append("Safari home page and search engine")
        if homepage and not self._is_legitimate_homepage(homepage):
            findings.append(self._warn("Safari", "homepage", homepage, code="security.browser_hijack_check.safari_homepage_suspicious"))
        if engine and not self._is_legitimate_search_engine(engine):
            findings.append(self._warn("Safari", "search_engine", engine, code="security.browser_hijack_check.safari_search_engine_suspicious"))
        return findings

    def _chrome_dir(self) -> Path:
        return Path.home() / "Library/Application Support/Google/Chrome"

    def _chrome_profiles(self) -> list[Path]:
        base = self._chrome_dir()
        if not base.exists():
            return []
        try:
            dirs = [
                d for d in base.iterdir()
                if d.is_dir() and (d.name == "Default" or d.name.startswith("Profile "))
            ]
        except OSError:
            return []
        return sorted(d for d in dirs if (d / "Preferences").exists())

    def _check_chrome(self) -> list[Finding]:
        findings = []
        profiles = self._chrome_profiles()
        if not profiles:
            return findings

        managed = Path("/Library/Managed Preferences/com.google.Chrome.plist").exists()
        read = 0
        search_read = 0
        startup_pages: list[str] = []
        for prof in profiles:
            try:
                with open(prof / "Preferences", "r") as f:
                    prefs = json.load(f)
            except (OSError, ValueError):
                self._not_checked.append(f"Chrome profile '{prof.name}' (its settings file could not be read)")
                continue
            read += 1
            if prefs.get("managed_configuration_hash") or "policy" in prefs:
                managed = True

            urls = []
            home = prefs.get("homepage")
            if home and not prefs.get("homepage_is_newtabpage", False):
                urls.append(home)
            session = prefs.get("session", {}) or {}
            if session.get("restore_on_startup") == 4:
                urls.extend(u for u in (session.get("startup_urls") or []) if isinstance(u, str))
            for u in urls:
                if not self._is_legitimate_homepage(u):
                    if u not in startup_pages:
                        startup_pages.append(u)

            sp = prefs.get("default_search_provider_data", {}) or {}
            tpl = sp.get("template_url_data") or sp.get("mirrored_template_url_data") or {}
            if "default_search_provider" in prefs and not (
                isinstance(tpl, dict) and (tpl.get("url") or tpl.get("keyword"))
            ):
                # Chrome keeps an engine choice for this profile but we found no
                # readable record of which one.
                self._not_checked.append(
                    f"Chrome search engine in profile '{prof.name}' (no readable record of it)"
                )
            else:
                search_read += 1
            if isinstance(tpl, dict) and (tpl.get("url") or tpl.get("keyword")):
                url = tpl.get("url") or ""
                ok = self._is_legitimate_homepage(url) if url else self._is_legitimate_homepage(tpl.get("keyword", ""))
                if not ok:
                    host = (urlparse(url).hostname if url else tpl.get("keyword")) or url
                    name = tpl.get("short_name") or host
                    findings.append(self._warn("Chrome", "search_engine", f"{name} ({host})", code="security.browser_hijack_check.chrome_search_engine_suspicious"))

        if read:
            self._checked.append(
                f"Chrome home page and start-up pages ({read} profile{'s' if read != 1 else ''}), "
                f"search engine ({search_read} of {read})"
            )
        ordinary = [u for u in startup_pages if self._is_ordinary_page(u)]
        for u in startup_pages:
            if u not in ordinary:
                findings.append(self._warn(
                    "Chrome", "homepage", u,
                    code="security.browser_hijack_check.chrome_homepage_suspicious"))
        if ordinary:
            findings.append(
                Finding(
                    title="Chrome opens specific pages when it starts",
                    description=(
                        "Chrome is set to open these pages: "
                        + ", ".join(ordinary[:5])
                        + ". Many people choose this on purpose.\n\n"
                        "What to do: If you did not set them, check Chrome > Settings > "
                        "On startup."
                    ),
                    severity=Severity.WARNING if managed else Severity.INFO,
                    category=self.category,
                    code="security.browser_hijack_check.chrome_homepage_suspicious",
                    data={"check": "chrome_homepage_suspicious", "homepage": ", ".join(ordinary[:5])},
                )
            )
        if managed:
            findings.append(
                Finding(
                    title="Chrome is controlled by an organization policy",
                    description=(
                        "Your Chrome browser is managed by 'enterprise policy' settings. "
                        "This usually happens if you use a work or school computer. If "
                        "this is your personal device, it is unusual. Sometimes, unwanted "
                        "software uses these settings to force your browser to visit certain "
                        "sites or block your changes, so something is controlling your "
                        "browser.\n\n"
                        "What to do: If this is a work or school device, ask your IT team "
                        "if this is normal. If it is your personal device, check if you "
                        "recently installed any new software or extensions that might "
                        "have added this."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.browser_hijack_check.chrome_managed_by_policy",
                    data={"check": "chrome_managed_by_policy"},
                )
            )
        return findings

    def _check_firefox(self) -> list[Finding]:
        findings = []
        base = Path.home() / "Library/Application Support/Firefox/Profiles"
        if not base.exists():
            return findings
        try:
            profiles = sorted(
                d for d in base.iterdir()
                if d.is_dir() and not d.name.startswith(".") and (d / "prefs.js").exists()
            )
        except OSError:
            self._not_checked.append("Firefox (its profiles folder could not be listed)")
            return findings
        read = 0
        engine_unreadable = False
        for prof in profiles:
            try:
                text = (prof / "prefs.js").read_text(errors="replace")
            except OSError:
                self._not_checked.append(f"a Firefox profile ({prof.name}; its settings file could not be read)")
                continue
            read += 1
            m = re.search(r'user_pref\("browser\.startup\.homepage",\s*"([^"]*)"\)', text)
            if m:
                for u in m.group(1).split("|"):
                    if u and not self._is_legitimate_homepage(u):
                        findings.append(self._warn("Firefox", "homepage", u, code="security.browser_hijack_check.firefox_homepage_suspicious"))
            m = re.search(r'user_pref\("browser\.search\.defaultenginename",\s*"([^"]*)"\)', text)
            if m:
                name = m.group(1)
                if not self._is_legitimate_firefox_engine(name):
                    findings.append(self._warn("Firefox", "search_engine", name, code="security.browser_hijack_check.firefox_search_engine_suspicious"))
            elif (prof / "search.json.mozlz4").exists():
                engine_unreadable = True
        if read:
            self._checked.append(f"Firefox home page ({read} profile{'s' if read != 1 else ''})")
        if engine_unreadable:
            self._not_checked.append(
                "Firefox's default search engine (it is kept in a compressed file this check cannot read)"
            )
        return findings

    def _get_safari_default(self, key: str) -> tuple[str | None, bool]:
        """Read a Safari preference. Returns (value or None if unset, could_read)."""
        try:
            result = subprocess.run(
                ["defaults", "read", "com.apple.Safari", key],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None, False
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip(), True
        # A missing key means "default setting"; that exits non-zero with
        # "does not exist". Any other failure is a failed read.
        if result.returncode != 0 and "does not exist" not in (result.stderr or ""):
            if (result.stderr or "").strip():
                return None, False
        return None, True

    @staticmethod
    def _host_allowed(host: str) -> bool:
        host = host.lower().rstrip(".")
        if not host:
            return False
        for lead in ("", "www."):
            if host.startswith(lead) and lead + "google." == host[: len(lead) + 7]:
                rest = host[len(lead) + 7:]
                if rest == "com" or rest in Module.GOOGLE_COUNTRY_SUFFIXES:
                    return True
        return any(host == d or host.endswith("." + d) for d in Module.LEGITIMATE_DOMAINS)

    def _is_legitimate_homepage(self, homepage: str) -> bool:
        """True if the URL is a blank/new-tab page or a host that is (a subdomain of) a known site."""
        if not homepage:
            return True
        value = homepage.strip()
        low = value.lower()
        if low.rstrip("/") in self.LEGITIMATE_PAGES or low in self.LEGITIMATE_PAGES:
            return True
        if low.startswith("{google:"):
            # Only Chrome's own Google template: {google:baseURL} followed by a
            # path, with nothing that points somewhere else.
            rest = low[len("{google:baseurl}"):]
            return (
                low.startswith("{google:baseurl}")
                and "://" not in rest
                and not rest.startswith(("@", "/", "\\"))
                and "@" not in rest.split("?", 1)[0]
            )
        if low.startswith(("about:", "chrome:", "edge:", "file:", "javascript:", "data:")):
            return False
        if "://" not in low:
            low = "http://" + low
        try:
            host = urlparse(low).hostname
        except ValueError:
            return False
        return bool(host) and self._host_allowed(host)

    def _is_ordinary_page(self, url: str) -> bool:
        """A plain http(s) page on a host that does not look like a hijacker's."""
        low = url.strip().lower()
        if not low.startswith(("https://", "http://")):
            return False
        try:
            host = urlparse(low).hostname or ""
        except ValueError:
            return False
        return bool(host) and not self.HIJACKER_HOST_RE.search(host)

    # Firefox's built-in engine names (browser.search.defaultenginename), judged
    # as a whole name: "Google Search Plus" is not Google.
    FIREFOX_ENGINES = {
        "google", "bing", "duckduckgo", "ddg", "ecosia", "qwant", "startpage",
        "wikipedia (en)", "amazon.com", "ebay", "yahoo", "brave", "kagi",
    }

    def _is_legitimate_firefox_engine(self, name: str) -> bool:
        key = name.strip().lower().lstrip("@")
        return not key or key in self.FIREFOX_ENGINES

    def _is_legitimate_search_engine(self, engine: str) -> bool:
        """True only if the identifier IS a known search engine (whole-value match)."""
        if not engine:
            return True
        return engine.strip().lower() in self.LEGITIMATE_SEARCH_ENGINES
