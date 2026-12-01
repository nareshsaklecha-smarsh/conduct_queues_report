#!/usr/bin/env python3
"""
Conduct queue report for Smarsh Enterprise Archive.

For every queue it prints these tables:
  1. Administrators
  2. Reviewers and their roles
  3. Monitored Groups (supervisees)       [+ Monitored Participants, only if a queue has any]
  4. Policies: type, lexicon file, scenario name, scenario version

API part (Digest authentication, API client ID + password):
  GET {base}/rest-api/v2/supervision/queues               all queues, paged
  GET {base}/rest-api/v2/supervision/queues/{queue-id}    admins, reviewers, groups, policies
  GET {base}/rest-api/v2/supervision/policies/{policy-id} lexiconFile (cached per policy)

UI part (Playwright, read-only):
  The scenario name and scenario version are not available through the API, so the script
  opens a browser, signs in to the portal and visits
      {base}/portola/conduct/config/policies
  For each distinct policy it clicks the row's ellipsis (...) menu, then Edit, and reads the
  "Scenario Name" and "Scenario Version" fields. It never clicks Save, Delete or Update.

Credentials are never hard-coded in this script. For each of the API and the UI they come from, in order:
  1. command-line options   --username/--password   --ui-username/--ui-password
  2. environment variables  CONDUCT_API_USER / CONDUCT_API_PASSWORD
                            CONDUCT_UI_USER  / CONDUCT_UI_PASSWORD
  3. a JSON config file     --config PATH, or conduct_config.json in the current folder or next
                            to this script (see conduct_config.example.json for the keys)
  4. an interactive prompt  (passwords are hidden as you type) - used for anything still missing
The base URL comes from --base-url, CONDUCT_BASE_URL or the config file's "base_url".
If no config file is given or found, everything missing is requested interactively.
Prefer the environment variables or prompts: a password typed on the command line can end up
in your shell history, and a config file holds passwords in plain text - keep it outside
synced folders (OneDrive etc.) and out of source control.

Reporting: progress is logged to stderr as INFO, WARNING and ERROR lines with timestamps (the report
itself goes to stdout or -o). Add -v/--verbose for DEBUG detail (every API call, UI step and safety
check) and --log-file PATH to keep a copy. Passwords are never logged. Exit code is 0 when every queue
was reported, 1 if any queue failed, 2 if required inputs or software were missing.

Requirements: Python 3, the 'requests' package and, for the scenario lookup, the 'playwright' package
plus its Chromium browser. The script installs nothing itself: at start-up it checks for them and, if
any are missing, lists exactly what to install and exits with code 2. Use --skip-scenario to run with
only 'requests' (no browser).

Examples
  python conduct_queue_report.py --base-url https://tenant.example.com
  python conduct_queue_report.py --base-url https://tenant.example.com --format csv -o report.csv
  python conduct_queue_report.py --skip-scenario                 # API only, no browser
  python conduct_queue_report.py --headed                        # watch the browser / finish SSO or MFA by hand
"""

import argparse
import csv
import getpass
import importlib.util
import io
import json
import logging
import os
import re
import sys
import time

API_PREFIX = "/rest-api/v2/supervision"
UI_POLICIES_PATH = "/portola/conduct/config/policies"
UI_QUEUES_PATH = "/portola/conduct/config/queues"
TIMEOUT_SECONDS = 30
DEFAULT_CONFIG_NAME = "conduct_config.json"
# config file key -> command-line argument it fills in (only when that argument is still empty)
CONFIG_KEYS = {
    "base_url": "base_url",
    "api_username": "username",
    "api_password": "password",
    "ui_username": "ui_username",
    "ui_password": "ui_password",
}

# --------------------------------------------------------------------------- #
# Reporting (logging). Messages go to stderr (and optionally a file), so the report
# itself on stdout / in the -o file stays clean. Passwords are never logged.
#   INFO    progress: what the script is doing, counts, timings of the main phases
#   WARNING something failed for one item but the run continues (e.g. one policy lookup)
#   ERROR   something failed that makes part of the report missing, or stops the run
#   DEBUG   (only with --verbose) every API call, UI step and safety check
# --------------------------------------------------------------------------- #
log = logging.getLogger("conduct")


class _Warnings(list):
    """A list that also logs each item as a WARNING the moment it is added."""

    def append(self, message):
        log.warning(message)
        super().append(message)


def setup_logging(verbose=False, log_file=None, run_log=None):
    """Console: INFO (DEBUG with --verbose). --log-file: same level as the console.
    Run-folder log (run_log): always DEBUG, so a finished run can be diagnosed without re-running."""
    log.handlers.clear()
    log.setLevel(logging.DEBUG)
    log.propagate = False
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    console_level = logging.DEBUG if verbose else logging.INFO
    handlers = [(logging.StreamHandler(sys.stderr), console_level)]
    for path, level in ((log_file, console_level), (run_log, logging.DEBUG)):
        if path:
            try:
                handlers.append((logging.FileHandler(path, encoding="utf-8"), level))
            except OSError as exc:
                print(f"Could not open log file '{path}': {exc}", file=sys.stderr)
    for handler, level in handlers:
        handler.setLevel(level)
        handler.setFormatter(fmt)
        log.addHandler(handler)


def create_run_folder(base_dir):
    """Create a new folder for this run, <base_dir>/run-YYYYMMDD-HHMMSS (a -2, -3 ... suffix if it exists).
    Returns its path, or None if it could not be created (the run then carries on without one)."""
    from datetime import datetime
    stem = os.path.join(base_dir, f"run-{datetime.now():%Y%m%d-%H%M%S}")
    for n in range(1, 100):
        path = stem if n == 1 else f"{stem}-{n}"
        try:
            os.makedirs(path)
            return path
        except FileExistsError:
            continue
        except OSError as exc:
            print(f"WARNING: could not create the run folder '{path}': {exc}. Continuing without one.",
                  file=sys.stderr)
            return None
    return None


# --------------------------------------------------------------------------- #
# Prerequisites. This script never installs anything itself: it checks what is missing,
# tells the user exactly what to install, and stops.
# --------------------------------------------------------------------------- #
try:
    import requests
    from requests.auth import HTTPDigestAuth
except ImportError:                      # reported by check_prerequisites() when the script starts
    requests = None
    HTTPDigestAuth = None


def check_prerequisites(need_browser, need_pdf=False):
    """Return a list of (what is missing, how to install it). Installs nothing."""
    missing = []
    if requests is None:
        missing.append(("Python package 'requests'", f"{sys.executable} -m pip install requests"))
    if need_pdf and importlib.util.find_spec("reportlab") is None:
        missing.append(("Python package 'reportlab' (needed for --pdf)", f"{sys.executable} -m pip install reportlab"))
    if need_browser:
        if importlib.util.find_spec("playwright") is None:
            missing.append(("Python package 'playwright'", f"{sys.executable} -m pip install playwright"))
            missing.append(("Chromium browser for Playwright (install after the package above)",
                            f"{sys.executable} -m playwright install chromium"))
        else:
            try:
                from playwright.sync_api import sync_playwright
                with sync_playwright() as pw:
                    if not os.path.exists(pw.chromium.executable_path):
                        missing.append(("Chromium browser for Playwright",
                                        f"{sys.executable} -m playwright install chromium"))
            except Exception as exc:     # could not check; the real launch will explain any problem
                log.debug(f"Could not check for the Playwright browser: {exc}")
    return missing


class ApiError(Exception):
    """Raised when an API call fails in a way we can explain to the user."""


class UiError(Exception):
    """Raised when the browser part fails in a way we can explain to the user."""


def _server_message(resp):
    """Pull the server's own explanation out of an error response."""
    try:
        errors = resp.json().get("errors") or []
        text = "; ".join(f"{e.get('title', '')}: {e.get('message', '')}".strip(": ") for e in errors)
        if text:
            return text
    except ValueError:
        pass
    return (resp.text or "").strip()[:300] or "no message returned"


# --------------------------------------------------------------------------- #
# API client
# --------------------------------------------------------------------------- #
class ConductClient:
    def __init__(self, base_url, username, password, verify=True):
        base = base_url.strip().rstrip("/")
        # Tolerate a base URL that already includes the API path.
        for suffix in (API_PREFIX, "/rest-api/v2", "/rest-api"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        self.base = base
        self.session = requests.Session()
        self.session.auth = HTTPDigestAuth(username, password)
        self.session.verify = verify
        self._policy_cache = {}

    def _get(self, path, params=None):
        url = f"{self.base}{API_PREFIX}{path}"
        started = time.time()
        try:
            resp = self.session.get(url, params=params, timeout=TIMEOUT_SECONDS)
        except requests.RequestException as exc:
            log.debug(f"GET {url} failed after {time.time() - started:.2f}s")
            raise ApiError(f"Request failed for {url}: {exc}") from exc
        log.debug(f"GET {resp.url} -> HTTP {resp.status_code} in {time.time() - started:.2f}s")

        if resp.status_code == 401:
            raise ApiError(
                "401 Unauthorized. Check the API client ID and password, that the "
                "API client is enabled, and that the base URL is correct."
            )
        if resp.status_code != 200:
            raise ApiError(f"HTTP {resp.status_code} for {resp.url} - {_server_message(resp)}")
        try:
            return resp.json()
        except ValueError as exc:
            raise ApiError(f"Response from {url} was not valid JSON") from exc

    def list_queues(self):
        """Return every queue summary, following pagination."""
        queues, offset = [], 0
        while True:
            # First call sends no paging parameters, exactly like the request that
            # works in Postman. Only if the server reports more queues than it
            # returned do we ask for the next page using offset.
            body = self._get("/queues", {"offset": offset} if offset else None)
            page = body.get("data") or []
            queues.extend(page)
            total = (body.get("pagination") or {}).get("total")
            offset += len(page)
            if not page or total is None or offset >= total:
                break
        return queues

    def get_queue(self, queue_id):
        return (self._get(f"/queues/{queue_id}")).get("data") or {}

    def get_policy(self, policy_id):
        if policy_id in self._policy_cache:
            log.debug(f"Policy {policy_id}: served from cache")
        else:
            self._policy_cache[policy_id] = (self._get(f"/policies/{policy_id}")).get("data") or {}
        return self._policy_cache[policy_id]


# --------------------------------------------------------------------------- #
# UI part: read scenario name / version with Playwright (read-only)
# --------------------------------------------------------------------------- #
SCENARIO_NAME_RE = re.compile(r"scenario\s*name", re.I)
SCENARIO_VERSION_RE = re.compile(r"scenario\s*version", re.I)
NOT_ON_PAGE = "(not on edit page)"
UNAVAILABLE = "(unavailable)"

# Username fields on a SIGN-IN form only. A bare `input[type=text]` is deliberately NOT here: it also
# matches ordinary search boxes, and an earlier version typed the portal username into the
# Case Management "My Cases" Name search box and pressed Enter (the portal can land there after sign-in).
USER_FIELD_CSS = ("input[type=email]:visible, input[autocomplete=username]:visible, input[name*=user i]:visible, "
                  "input[id*=user i]:visible, input[name*=login i]:visible, input[id*=login i]:visible")
LOGIN_BUTTON_RE = re.compile(r"^\s*(log ?in|sign ?in|next|continue)\s*$", re.I)


def _has_login_button(page):
    """True if a sign-in style button is visible. Second guard before typing a username: a real
    sign-in step has one, a search page ('Search' / 'Reset' buttons) does not."""
    if page.get_by_role("button", name=LOGIN_BUTTON_RE).count():
        return True
    return page.locator("input[type=submit]:visible").evaluate_all(
        "els => els.some(e => /^\\s*(log ?in|sign ?in|next|continue)\\s*$/i.test(e.value || ''))")


def launch_browser(pw, headed):
    from playwright.sync_api import Error as PlaywrightError
    try:
        return pw.chromium.launch(headless=not headed)
    except PlaywrightError as exc:
        text = str(exc)
        if "Executable doesn't exist" in text or "playwright install" in text:
            raise UiError("the Playwright browser is not installed. Run: "
                          f"{sys.executable} -m playwright install chromium")
        raise


def _submit(page, field):
    """Press the sign-in / next button, or hit Enter if there is no obvious button.

    The portal's login page covers the form with a loading overlay (<div class="spinerDiv">) that
    blocks clicks, and the page can navigate away mid-click. So: wait for the overlay to go, give
    the click a short timeout, and if it fails fall back to Enter instead of failing the whole run.
    """
    from playwright.sync_api import Error as PlaywrightError
    try:
        page.locator(".spinerDiv").first.wait_for(state="hidden", timeout=15000)
    except PlaywrightError:
        log.debug("The loading overlay did not clear within 15s; trying the sign-in button anyway")
    # Whole-label match only: a loose "next" would also hit the data grid's "Next Page" button.
    named = page.get_by_role("button", name=re.compile(r"^\s*(log ?in|sign ?in|submit|continue|next)\s*$", re.I))
    button = page.locator("button[type=submit]:visible, input[type=submit]:visible")
    try:
        if button.count():
            button.first.click(timeout=10000)
            return
        if named.count():
            named.first.click(timeout=10000)
            return
    except PlaywrightError as exc:
        log.debug(f"Clicking the sign-in button did not work ({str(exc).splitlines()[0]}); trying Enter")
    try:
        field.press("Enter", timeout=5000)
    except PlaywrightError as exc:
        log.debug(f"Enter did not work either ({str(exc).splitlines()[0]}); the sign-in may already be under way")


def _goto(page, url, timeout_ms, attempts=3):
    """Open a page, retrying on a timeout. The portal is sometimes slow to answer (seen on the demo
    tenant: a 30s load timeout on one run and success on the next), so wait longer and try again
    before giving up."""
    from playwright.sync_api import Error as PlaywrightError
    for attempt in range(1, attempts + 1):
        try:
            # "commit" = the server has answered. The portal can take minutes to fire "domcontentloaded"
            # (seen in run logs), so callers wait for the specific element they need instead.
            page.goto(url, wait_until="commit", timeout=timeout_ms)
            return
        except PlaywrightError as exc:
            if "Timeout" not in str(exc) or attempt == attempts:
                raise
            log.warning(f"The portal did not finish loading within {timeout_ms // 1000}s "
                        f"(attempt {attempt}/{attempts}); trying again ...")


def _on_policies_page(page):
    """True only when the Policies LIST itself is on screen, i.e. its Name filter box is visible.
    The URL is NOT evidence: the portal keeps the Policies URL while it shows its 'session expired'
    and sign-in screens (a run log showed the script wrongly deciding it was signed in after 4s).
    This also stops the grid's filter box being mistaken for a username field."""
    return page.locator(NAME_FILTER_CSS + ":visible").count() > 0


def _policies_page_ready(page):
    if not _on_policies_page(page) or page.locator("input[type=password]:visible").count():
        return False
    return page.locator("tr:visible, [role=row]:visible").count() > 1


SESSION_EXPIRED_RE = re.compile(r"session has expired", re.I)
LOGIN_AGAIN_RE = re.compile(r"^\s*log ?in again\s*$", re.I)


def _handle_session_expired(page):
    """The portal often lands on a 'Your session has expired!' page (/portola/notification) with a
    LOGIN AGAIN button, and waits there. Click that button so the real sign-in screen appears.
    Returns True if the button was clicked. (It is a plain sign-in button, not a destructive one.)"""
    from playwright.sync_api import Error as PlaywrightError
    try:
        if not page.get_by_text(SESSION_EXPIRED_RE).count():
            return False
        for finder in (lambda: page.get_by_role("button", name=LOGIN_AGAIN_RE),
                       lambda: page.get_by_role("link", name=LOGIN_AGAIN_RE),
                       lambda: page.get_by_text(LOGIN_AGAIN_RE)):
            target = finder()
            if target.count():
                target.first.click(timeout=10000)
                return True
    except PlaywrightError as exc:               # page changed while we looked; the caller loops and retries
        log.debug(f"Session-expired handling skipped: {exc}")
    return False


APP_SWITCHER_RE = re.compile(r"app\s*switcher", re.I)
CONDUCT_RE = re.compile(r"^\s*conduct\s*$", re.I)
CONFIGURE_RE = re.compile(r"^\s*configure\s*$", re.I)
POLICIES_ITEM_RE = re.compile(r"^\s*policies\s*$", re.I)


def _go_to_policies(page, policies_url):
    """Get from wherever the portal landed after sign-in (often Case Management > My Cases) to the
    Conduct Policies list the way a person does: App Switcher > Conduct > Configure > Policies.
    These are plain navigation clicks; each label is also run through the destructive-label check.
    If a menu item cannot be found, fall back to opening the Policies URL."""
    from playwright.sync_api import Error as PlaywrightError

    def click_item(finders, what, wait_ms=15000):
        for finder in finders:
            target = finder()
            try:
                target.first.wait_for(state="visible", timeout=wait_ms)
            except PlaywrightError:
                continue
            _assert_safe(target.first, what)
            target.first.click(timeout=10000)
            log.debug(f"Clicked {what}")
            return True
        return False

    try:
        if not click_item([lambda: page.get_by_role("menuitem", name=APP_SWITCHER_RE),
                           lambda: page.locator("[aria-label*='switcher' i]:visible")], "the App Switcher"):
            raise UiError("the App Switcher button was not found")
        if not click_item([lambda: page.get_by_role("menuitem", name=CONDUCT_RE),
                           lambda: page.get_by_role("link", name=CONDUCT_RE),
                           lambda: page.get_by_text(CONDUCT_RE)], "'Conduct' in the App Switcher"):
            raise UiError("'Conduct' was not found in the App Switcher")
        configure_finders = [lambda: page.get_by_role("menuitem", name=CONFIGURE_RE),
                             lambda: page.get_by_role("link", name=CONFIGURE_RE),
                             lambda: page.get_by_text(CONFIGURE_RE)]
        if not click_item(configure_finders, "'Configure' in the Conduct menu", wait_ms=45000):
            raise UiError("'Configure' was not found after switching to Conduct")
        policies_finders = [lambda: page.get_by_role("menuitem", name=POLICIES_ITEM_RE),
                            lambda: page.get_by_role("link", name=POLICIES_ITEM_RE),
                            lambda: page.get_by_text(POLICIES_ITEM_RE)]
        if not click_item(policies_finders, "'Policies' under Configure", wait_ms=5000):
            # the submenu may open on hover instead of on click
            page.get_by_role("menuitem", name=CONFIGURE_RE).first.hover(timeout=5000)
            if not click_item(policies_finders, "'Policies' under Configure", wait_ms=10000):
                raise UiError("'Policies' was not found under Configure")
        page.locator(NAME_FILTER_CSS).first.wait_for(state="visible", timeout=60000)
        log.info("Reached Conduct > Configure > Policies through the portal menus")
        return
    except (UiError, PlaywrightError) as exc:
        first_line = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
        log.info(f"Menu navigation to Policies did not work ({first_line}); opening the Policies URL instead")
    _goto(page, policies_url, 90000)


def _on_portal_app_page(page, policies_url):
    """True if the browser is on a normal page of the same portal (same host, under /portola/) that is
    not the session-expired page - i.e. signed in, just not on the Policies list."""
    from urllib.parse import urlparse
    here, target = urlparse(page.url), urlparse(policies_url)
    path = here.path.lower()
    if not (here.netloc == target.netloc and path.startswith("/portola/")
            and not path.startswith("/portola/notification")):
        return False
    # The Policies URL itself is the TARGET: the portal keeps it while it is still loading or showing
    # a sign-in screen (run logs: this wrongly fired 4s after opening). Only count it as "some other
    # app page" if it is not that URL AND the portal's own navigation (App Switcher) is on screen.
    if path.startswith(target.path.lower()):
        return False
    return page.get_by_role("menuitem", name=APP_SWITCHER_RE).count() > 0


def _wait_login_step(page, gone_css, seconds, appear_css=None):
    """After submitting a sign-in step, wait for the page to actually move on (the field we used goes
    away, the next field appears, the session-expired page or the Policies list shows) instead of
    submitting again after 2 seconds. Returns True if it moved on within `seconds`."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if appear_css and page.locator(appear_css).count():
            return True
        if not page.locator(gone_css).count():
            return True
        if page.locator(NAME_FILTER_CSS + ":visible").count() or page.get_by_text(SESSION_EXPIRED_RE).count():
            return True
        page.wait_for_timeout(500)
    return False


# Every screen the sign-in flow can meet, and the one-line description used in the log.
STATE_LABELS = {
    "list": "the Policies list",
    "expired": "the 'Your session has expired' page",
    "password": "a sign-in form (password)",
    "username": "a sign-in form (username)",
    "app": "another portal page (signed in, not the Policies list)",
    "loading": "a loading or unrecognised screen",
}


def _page_state(page, policies_url):
    """Say which screen the browser is on, from what is actually visible (never from the URL alone;
    the portal keeps one address across its loading, session-expired and sign-in screens).
    Checked in this order, strictest evidence first."""
    if page.locator(NAME_FILTER_CSS + ":visible").count():
        return "list"
    if page.get_by_text(SESSION_EXPIRED_RE).count():
        return "expired"
    if page.locator("input[type=password]:visible").count():
        return "password"
    if page.locator(USER_FIELD_CSS).count() and _has_login_button(page):
        return "username"
    if _on_portal_app_page(page, policies_url):
        return "app"
    return "loading"


def ui_login(page, url, username, password, timeout_s, navigate=True):
    """Open the policies URL (unless navigate=False: sign in from the page we are already on) and get to
    the Policies list. Each pass works out which screen is showing (_page_state), logs it whenever it
    changes, and does only the one thing that screen calls for:
      expired  -> click LOGIN AGAIN          password / username -> fill and submit, then wait
      app      -> navigate App Switcher > Conduct > Configure > Policies (after 3s on the same screen)
      list     -> done once its rows are there          loading -> wait
    """
    from urllib.parse import urlparse
    log.info(f"{'Opening the portal Policies page and signing' if navigate else 'Signing'} in "
             f"(waiting up to {timeout_s}s) ...")
    if navigate:
        _goto(page, url, max(timeout_s, 60) * 1000)
    deadline = time.time() + timeout_s
    attempts = expired_clicks = list_loops = 0
    went_to_policies = False
    last_state, since = None, time.time()
    while time.time() < deadline:
        state = _page_state(page, url)
        if state != last_state:
            log.info(f"Portal screen: {STATE_LABELS[state]}  [{urlparse(page.url).path}]")
            last_state, since = state, time.time()

        if state == "list":
            list_loops += 1
            if _policies_page_ready(page):
                log.info("Signed in; the Policies page is ready")
                return
            if list_loops >= 6:       # list is showing but looks unusual (empty / different rows): carry on
                log.info("Signed in; the Policies list is open (rows not recognised, continuing)")
                return
        else:
            list_loops = 0

        if state == "expired":
            if _handle_session_expired(page):
                expired_clicks += 1
                log.info(f"Clicked LOGIN AGAIN ({expired_clicks}/3)")
                if expired_clicks >= 3:
                    page.wait_for_timeout(4000)
                    if _page_state(page, url) == "expired":
                        raise UiError("The portal keeps returning to 'Your session has expired'. Re-run with "
                                      "--headed and sign in by hand, or check the portal login.")
                page.wait_for_timeout(2500)
                continue
        elif state == "password":
            if attempts >= 3:
                raise UiError("The portal kept asking for credentials after 3 sign-in attempts. Check the UI "
                              "username/password, or re-run with --headed to sign in by hand (SSO/MFA).")
            user_field = page.locator(USER_FIELD_CSS)
            if user_field.count() and not user_field.first.input_value():
                user_field.first.fill(username)
            page.locator("input[type=password]:visible").first.fill(password)
            _submit(page, page.locator("input[type=password]:visible").first)
            attempts += 1
            _wait_login_step(page, "input[type=password]:visible", 40)
            continue
        elif state == "username":
            if attempts >= 3:
                raise UiError("Could not get past the sign-in screen. Re-run with --headed to sign in by hand.")
            user_field = page.locator(USER_FIELD_CSS)
            user_field.first.fill(username)
            _submit(page, user_field.first)
            attempts += 1
            _wait_login_step(page, USER_FIELD_CSS, 25, appear_css="input[type=password]:visible")
            continue
        elif state == "app" and not went_to_policies and time.time() - since >= 3:
            log.info("Signed in, but the portal opened a different page; navigating to Conduct > Configure > Policies")
            went_to_policies = True
            _go_to_policies(page, url)
            continue
        page.wait_for_timeout(500)
    raise UiError(f"Timed out after {timeout_s}s; the last screen seen was {STATE_LABELS.get(last_state, 'none')}. "
                  f"If your portal uses SSO or MFA, re-run with --headed and complete the sign-in in the browser window.")


NAME_FILTER_CSS = "input[aria-label='Name Filter Input']"


def _open_policies_list(page, policies_url, relogin=None):
    """Make sure the Policies LIST (grid with its Name filter) is showing, without reloading the page
    when possible. A full reload of the portal can hang for minutes (seen in run logs), and right
    after sign-in or after viewing a policy we are normally one click away from the list:
      1. already showing the list            -> nothing to do
      2. on the Edit Policy tab              -> click the 'Policies' tab
      3. anywhere else                       -> load the Policies URL (waits for the server only)
    If the list still does not appear (for example the portal has logged us out and is showing
    'session expired' or a sign-in form), `relogin` is called to sign in again, then we wait once more."""
    from playwright.sync_api import Error as PlaywrightError

    def wait_for_list(seconds):
        try:
            page.locator(NAME_FILTER_CSS).first.wait_for(state="visible", timeout=seconds * 1000)
            return True
        except PlaywrightError:
            return False

    if page.locator(NAME_FILTER_CSS + ":visible").count() and "/config/queues" not in page.url:
        return
    tab = page.get_by_role("tab", name=re.compile(r"^\s*policies\s*$", re.I))
    if tab.count():
        log.debug("Returning to the Policies list via the 'Policies' tab")
        tab.first.click(timeout=10000)
    else:
        log.debug("Opening the Policies list by URL")
        _goto(page, policies_url, 90000)
    if wait_for_list(30):
        return
    if relogin is not None:
        log.info("The Policies list did not appear; the portal may have signed us out. Signing in again ...")
        relogin()
        if wait_for_list(60):
            return
    log.debug("The Policies list did not show its Name filter")


def _apply_name_filter(page, name):
    """Type the policy name into the grid's Name filter box. Read-only: it only narrows the list,
    so the policy is found even when it is on a later page of a long, alphabetical grid."""
    from playwright.sync_api import Error as PlaywrightError
    # The portal is a single-page app: the grid and its filter row appear a moment AFTER the page
    # "loads", so wait for them instead of checking once. In the saved portal page the box is
    # <input class="ag-text-field-input" aria-label="Name Filter Input">, so target that exactly
    # (other text inputs on the page, such as the column-chooser search, must not be used).
    # The generic selectors below are only a fallback if that label ever changes.
    exact = page.locator("input[aria-label='Name Filter Input']")
    generic = page.locator(".ag-floating-filter input[type=text], .ag-header-row-column-filter input[type=text]")
    box = None
    for candidate, wait_ms in ((exact, 15000), (generic, 3000)):
        try:
            candidate.first.wait_for(state="visible", timeout=wait_ms)
            box = candidate
            break
        except PlaywrightError:
            continue
    if box is None:
        log.debug("No Name filter box appeared; searching the grid page by page")
        return
    wanted = name.strip()
    row_text = re.compile(r"^\s*" + re.escape(wanted) + r"\s*$")
    try:
        # Type the name, then wait until the policy's row actually shows. In a failed run the grid
        # finished loading AFTER the text was typed and cleared the box (screenshot: empty filter,
        # page 7 of 7), so check the result and type again if needed instead of assuming it worked.
        for attempt in range(1, 4):
            box.first.fill(wanted)
            try:
                page.get_by_text(row_text).first.wait_for(state="visible", timeout=10000)
                log.debug(f"Filtered the grid on '{wanted}'")
                return
            except PlaywrightError:
                shown = box.first.input_value()
                log.debug(f"Filter attempt {attempt}/3: row not showing yet "
                          f"({'the filter box was cleared' if shown != wanted else 'filter text is in place'})")
        log.debug("The filter did not bring up the policy; searching the grid page by page")
    except Exception as exc:
        log.debug(f"Could not use the Name filter ({exc}); searching page by page")


def _find_policy_row(page, name):
    """Return the grid row for `name`, using the Name filter and then paging if necessary."""
    from playwright.sync_api import Error as PlaywrightError
    pattern = re.compile(r"^\s*" + re.escape(name.strip()) + r"\s*$")
    _apply_name_filter(page, name)
    wait_ms = 8000                       # first page may still be loading its data
    for _ in range(25):
        cell = page.get_by_text(pattern)
        try:
            cell.first.wait_for(state="visible", timeout=wait_ms)
            row = cell.first.locator("xpath=ancestor-or-self::*[self::tr or @role='row'][1]")
            if not row.count():
                row = cell.first.locator("xpath=ancestor::*[.//button][1]")
            return row.first
        except PlaywrightError:
            pass
        wait_ms = 1500
        nxt = page.get_by_role("button", name=re.compile(r"^\s*(next( page)?|go to next page|[>\u203a\u00bb])\s*$", re.I))
        if not nxt.count():
            nxt = page.locator("[aria-label*='next' i]:visible")
        if not nxt.count() or not nxt.first.is_enabled() or nxt.first.get_attribute("aria-disabled") == "true":
            break
        nxt.first.click()
        page.wait_for_timeout(600)
    raise UiError(f"policy '{name.strip()}' was not found in the policies grid")


# Safety guard: the script is read-only. Never click anything whose visible text, aria-label,
# title or tooltip suggests a destructive or state-changing action.
DESTRUCTIVE_RE = re.compile(r"delet|remov|discard|deactivat|disabl|archiv|trash|purge|save|update|apply|submit|confirm",
                            re.I)


def _control_text(locator):
    """All human-readable text that identifies a control (text, aria-label, title)."""
    try:
        return locator.evaluate(
            "e => [e.innerText, e.getAttribute('aria-label'), e.getAttribute('title'), e.value]"
            ".filter(Boolean).join(' ').trim()")
    except Exception:
        return ""


def _assert_safe(locator, what):
    """Raise instead of clicking if the control looks destructive."""
    text = _control_text(locator)
    if DESTRUCTIVE_RE.search(text):
        log.error(f"Safety guard blocked a click on {what}: label '{text[:60]}' looks destructive")
        raise UiError(f"refusing to click {what}: its label '{text[:60]}' looks destructive")
    log.debug(f"Safety check passed for {what} (label: '{text[:60]}')")
    return text


def _open_row_menu(page, row):
    """Click the row's ellipsis (three-dot) button, after checking its label is not destructive."""
    candidates = [
        row.get_by_role("button", name=re.compile(r"more|action|menu|option|ellipsis|kebab", re.I)),
        row.locator("button:has-text('\u22ee'), button:has-text('\u2026'), button:has-text('...')"),
        row.locator("[aria-haspopup]"),
        row.locator("button").last,
    ]
    for candidate in candidates:
        if candidate.count():
            _assert_safe(candidate.first, "the row's ellipsis button")
            candidate.first.click()
            return
    raise UiError("could not find the ellipsis (...) button on the policy row")


def _click_edit(page):
    """Click the menu item whose text is exactly 'Edit'; refuse to click anything else."""
    from playwright.sync_api import Error as PlaywrightError
    exact_edit = re.compile(r"^\s*edit\s*$", re.I)
    candidates = [
        page.get_by_role("menuitem", name=exact_edit),
        page.get_by_role("button", name=exact_edit),
        page.get_by_role("link", name=exact_edit),
        page.get_by_text(exact_edit),
    ]
    for candidate in candidates:
        try:
            candidate.first.wait_for(state="visible", timeout=3000)
        except PlaywrightError:
            continue
        text = _assert_safe(candidate.first, "the 'Edit' menu item")
        if not exact_edit.match(text):
            raise UiError(f"refusing to click menu item '{text[:60]}': it is not exactly 'Edit'")
        candidate.first.click()
        return
    raise UiError("the ellipsis menu has no exact 'Edit' option")


def _confirm_edit_page(page):
    """After clicking Edit, make sure we are really on an edit form before reading anything."""
    from playwright.sync_api import Error as PlaywrightError
    # In this portal the "Edit Policy" tab only exists while a policy is being edited, and the form
    # shows Scenario Name / Scenario Version fields. (The Policies grid's own filter box is a visible
    # input too, so "any visible input" is not good enough evidence that the edit form opened.)
    edit_tab = page.get_by_text(re.compile(r"^\s*edit policy\s*$", re.I))
    scenario_label = page.get_by_text(re.compile(r"scenario\s*name", re.I))
    try:
        edit_tab.or_(scenario_label).first.wait_for(state="visible", timeout=10000)
    except PlaywrightError:
        raise UiError("clicked Edit but the Edit Policy form did not appear; stopping for this policy")


def _read_control(control):
    tag = control.evaluate("e => e.tagName.toLowerCase()")
    if tag in ("input", "textarea"):
        return control.input_value().strip()
    if tag == "select":
        return control.evaluate("e => (e.options[e.selectedIndex] || {}).text || ''").strip()
    return control.inner_text().strip()


# Reads the value of the one visible form control that belongs to a label. The portal uses Angular
# Material fields: <mat-label>Scenario Name</mat-label> sits in the same wrapper as an
# <input role="combobox">, and that input's accessible name is its VALUE, so get_by_label() cannot
# be used. Strategy: find the visible label text, climb to the nearest ancestor that holds exactly
# one visible control, and return that control's value. Read-only; nothing is clicked or changed.
_READ_FIELD_JS = """([src]) => {
  const re = new RegExp(src, 'i');
  const visible = e => e.offsetParent !== null;
  const labels = [...document.querySelectorAll('*')].filter(e => e.children.length === 0
      && (e.textContent || '').trim().length < 40 && re.test((e.textContent || '').trim()) && visible(e));
  const val = c => {
    if (c.tagName === 'SELECT') return ((c.options[c.selectedIndex] || {}).text || '').trim();
    if (typeof c.value === 'string' && c.value !== '') return c.value.trim();
    const inner = c.querySelector && c.querySelector('input, textarea, select');
    if (inner && inner.value) return inner.value.trim();
    return (c.getAttribute('aria-label') || c.innerText || '').trim();
  };
  for (const lab of labels) {
    let node = lab.parentElement;
    for (let i = 0; i < 6 && node; i++, node = node.parentElement) {
      const ctls = [...node.querySelectorAll('input, textarea, select, [role=combobox]')].filter(visible);
      if (ctls.length === 1) return val(ctls[0]);
      if (ctls.length > 1) break;
    }
  }
  return null;
}"""


def _read_field(page, label_re):
    """Read a form field by its label. Returns None when the label/field is not on the page."""
    value = page.evaluate(_READ_FIELD_JS, [label_re.pattern])
    return None if value is None else str(value).strip()


def read_policy_scenario(page, policies_url, name, relogin=None):
    """Open the policy's Edit page and return (scenario name, scenario version). Never saves."""
    from playwright.sync_api import Error as PlaywrightError
    _open_policies_list(page, policies_url, relogin)
    row = _find_policy_row(page, name)
    log.debug(f"Found grid row for policy '{name.strip()}'")
    _open_row_menu(page, row)
    _click_edit(page)
    _confirm_edit_page(page)
    log.debug(f"Edit form is open for policy '{name.strip()}'")
    try:
        page.get_by_text(re.compile(r"scenario\s*(name|version)", re.I)).first.wait_for(state="visible", timeout=10000)
    except PlaywrightError:
        pass                                   # policy type may have no scenario fields
    # The fields fill in a moment after the form appears, so wait briefly for a non-empty value.
    scenario_name = scenario_version = None
    for _ in range(10):
        scenario_name = _read_field(page, SCENARIO_NAME_RE)
        scenario_version = _read_field(page, SCENARIO_VERSION_RE)
        if scenario_name and scenario_version:
            break
        page.wait_for_timeout(500)
    return (NOT_ON_PAGE if scenario_name is None else scenario_name,
            NOT_ON_PAGE if scenario_version is None else scenario_version)


_QUEUE_POLICY_CHECKBOXES_JS = """(names) => {
  const norm = t => (t || '').replace(/\\s+/g, ' ').trim();
  const wanted = names.map(n => [n, norm(n)]);
  const out = {};
  for (const c of document.querySelectorAll('input[type=checkbox]')) {
    let row = c;
    for (let i = 0; i < 8 && row.parentElement; i++) {       // widest ancestor holding only this checkbox
      const p = row.parentElement;
      if (p.querySelectorAll('input[type=checkbox]').length > 1) break;
      row = p;
    }
    // With a single policy the climb above runs past the row into the whole panel (no second checkbox
    // stops it), so the text may begin with the panel heading: match by "contains", longest name wins.
    const text = norm(row.innerText);
    let best = null;
    for (const [orig, n] of wanted) {
      if (n && text.includes(n) && (best === null || n.length > best[1].length)) best = [orig, n];
    }
    if (best !== null) out[best[0]] = !!c.checked;
  }
  return out;
}"""


def _queues_url(policies_url):
    if policies_url.rstrip("/").endswith("/policies"):
        return policies_url.rstrip("/")[: -len("policies")] + "queues"
    return policies_url.replace("policies", "queues")


def _open_queues_list(page, queues_url, relogin=None):
    """Show the Configure > Queues list (grid with Name filter). Leaves an open Edit Queue page by its
    'Queues' tab (nothing is saved). Falls back to the URL, then to signing in again."""
    from playwright.sync_api import Error as PlaywrightError

    def wait_for_list(seconds):
        try:
            page.locator(NAME_FILTER_CSS).first.wait_for(state="visible", timeout=seconds * 1000)
            return True
        except PlaywrightError:
            return False

    on_queues = "/config/queues" in page.url
    tab = page.get_by_role("tab", name=re.compile(r"^\s*queues\s*$", re.I))
    if on_queues and tab.count():
        if page.locator(NAME_FILTER_CSS + ":visible").count():
            return
        log.debug("Returning to the Queues list via the 'Queues' tab")
        tab.first.click(timeout=10000)
    else:
        log.debug("Opening the Queues list by URL")
        _goto(page, queues_url, 90000)
    if wait_for_list(30):
        return
    if relogin is not None:
        log.info("The Queues list did not appear; the portal may have signed us out. Signing in again ...")
        relogin()
        if wait_for_list(60):
            return
    raise UiError("the Queues list did not show its Name filter")


def read_queue_policy_states(page, queues_url, queue_name, policy_names, relogin=None):
    """Open the queue's Edit page and return {policy name: STATUS_ENABLED/STATUS_DISABLED} from the
    checkbox beside each policy on its Policies panel. Never saves anything."""
    from playwright.sync_api import Error as PlaywrightError
    _open_queues_list(page, queues_url, relogin)
    try:
        row = _find_policy_row(page, queue_name)
    except UiError:
        raise UiError(f"queue '{queue_name.strip()}' was not found in the Queues grid")
    _open_row_menu(page, row)
    _click_edit(page)
    try:
        page.get_by_text(re.compile(r"^\s*edit queue\s*$", re.I)).first.wait_for(state="visible", timeout=10000)
    except PlaywrightError:
        raise UiError("clicked Edit but the Edit Queue page did not appear")
    states = {}
    for _ in range(30):                          # the policy rows fill in after the page appears
        found = page.evaluate(_QUEUE_POLICY_CHECKBOXES_JS, list(policy_names))
        states = {n: (STATUS_ENABLED if on else STATUS_DISABLED) for n, on in found.items()}
        if len(states) == len(policy_names):
            break
        page.wait_for_timeout(500)
    return states


def _save_debug(page, debug_dir, name):
    try:
        os.makedirs(debug_dir, exist_ok=True)
        stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", name.strip())[:60] or "policy"
        page.screenshot(path=os.path.join(debug_dir, f"{stem}.png"), full_page=True)
        with open(os.path.join(debug_dir, f"{stem}.html"), "w", encoding="utf-8") as fh:
            fh.write(page.content())
        return os.path.join(debug_dir, stem)
    except Exception:                          # debugging aid only; never let it hide the real error
        return None


def fetch_ui_data(policy_names, queue_policies, policies_url, username, password, headed, login_timeout,
                  debug_dir, warnings):
    """One browser session. Returns (scenarios, queue_states):
      scenarios    {policy name: (scenario name, scenario version)} from each policy's Edit page
      queue_states {queue name: {policy name: Enabled/Disabled}} from each queue's Edit page (the per-queue
                   checkbox on its Policies panel)
    `queue_policies` is {queue name: [policy names]}."""
    from playwright.sync_api import sync_playwright

    results, queue_states = {}, {}
    with sync_playwright() as pw:
        browser = launch_browser(pw, headed)
        try:
            page = browser.new_context().new_page()
            page.set_default_timeout(30000)
            page.on("dialog", lambda dialog: dialog.accept())      # e.g. "leave this page?" prompts
            ui_login(page, policies_url, username, password, login_timeout)

            def relogin():
                ui_login(page, policies_url, username, password, login_timeout, navigate=False)

            for i, name in enumerate(policy_names, 1):
                log.info(f"[{i}/{len(policy_names)}] Reading scenario for policy '{name.strip()}'")
                started = time.time()
                try:
                    results[name] = read_policy_scenario(page, policies_url, name, relogin)
                    log.debug(f"Policy '{name.strip()}': scenario={results[name][0]!r} "
                              f"version={results[name][1]!r} ({time.time() - started:.1f}s)")
                except Exception as exc:                            # one bad policy must not stop the rest
                    results[name] = (UNAVAILABLE, UNAVAILABLE)
                    saved = _save_debug(page, debug_dir, name)
                    hint = f" (screenshot/HTML saved as {saved}.png/.html)" if saved else ""
                    warnings.append(f"Scenario lookup for policy '{name.strip()}' failed: {exc}{hint}")

            queues_url = _queues_url(policies_url)
            for i, (qname, pnames) in enumerate(queue_policies.items(), 1):
                if not pnames:
                    queue_states[qname] = {}
                    continue
                log.info(f"[{i}/{len(queue_policies)}] Reading policy status for queue '{qname.strip()}'")
                try:
                    found = read_queue_policy_states(page, queues_url, qname, pnames, relogin)
                    queue_states[qname] = found
                    log.debug(f"Queue '{qname.strip()}': policy states {found}")
                    missing = [n for n in pnames if n not in found]
                    if missing:
                        warnings.append(f"Queue '{qname.strip()}': no checkbox found for policy(ies): "
                                        f"{', '.join(missing)}; their Policy Status shows Unknown")
                except Exception as exc:
                    queue_states[qname] = {}
                    saved = _save_debug(page, debug_dir, "queue_" + qname)
                    hint = f" (screenshot/HTML saved as {saved}.png/.html)" if saved else ""
                    warnings.append(f"Policy status lookup for queue '{qname.strip()}' failed: {exc}{hint}")
        finally:
            browser.close()
    return results, queue_states


# --------------------------------------------------------------------------- #
# Building the report data
# --------------------------------------------------------------------------- #
def _label(person):
    """Display name for an {id, name} object, falling back to the id."""
    if not person:
        return ""
    return person.get("name") or person.get("id") or ""


def _type_label(value):
    return {"flag": "Flag", "ignore": "Ignore"}.get((value or "").lower(), value or "")


STATUS_ENABLED, STATUS_DISABLED, STATUS_UNKNOWN = "Enabled", "Disabled", "Unknown"


def _queue_state(detail, summary):
    """Whether the queue is enabled, i.e. the 'Enabled' toggle on Configure > Queues in the portal.

    The queue API carries this as a boolean `disabled` (true = the toggle is off). It is read from
    the single-queue response, falling back to the queue-list entry. If neither has it the answer
    is "Unknown" - it is never guessed.
    """
    for source in (detail, summary):
        value = (source or {}).get("disabled")
        if isinstance(value, bool):
            return STATUS_DISABLED if value else STATUS_ENABLED
    return STATUS_UNKNOWN


def _queue_policy_flag(entry):
    """Per-queue enabled/disabled flag carried on the policy entry inside the queue response
    (the checkbox on the queue's Policies tab). Returns STATUS_* or None if the entry has no such flag.
    Which key the API uses is not documented, so several likely names are tried and the one used is logged."""
    for key, inverted in (("disabled", True), ("enabled", False), ("active", False), ("isActive", False),
                          ("isEnabled", False), ("isDisabled", True)):
        value = (entry or {}).get(key)
        if isinstance(value, bool):
            return (STATUS_DISABLED if value else STATUS_ENABLED) if inverted else \
                   (STATUS_ENABLED if value else STATUS_DISABLED), key
    return None, None


def _policy_status(policy_detail):
    """Whether the policy itself is enabled, from the `disabled` flag documented on the policy details
    endpoint (GET /rest-api/v2/supervision/policies/{policy-id}). This is the policy's own setting,
    the same for every queue that uses it. "Unknown" if the flag is absent; never guessed."""
    value = (policy_detail or {}).get("disabled")
    if isinstance(value, bool):
        return STATUS_DISABLED if value else STATUS_ENABLED
    return STATUS_UNKNOWN


_LEVEL_KEYS = ("level", "levelNumber", "reviewLevel", "levelId", "order", "sequence", "name")


def _review_level_label(level, position):
    """Review level number for display. Uses an explicit level field if the API supplies one;
    otherwise the 1-based position in the queue's reviewLevels list (assumption: list order = level order)."""
    for key in _LEVEL_KEYS:
        value = level.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(int(value))
        if isinstance(value, str) and value.strip():
            return value.strip()
    return str(position)


def _level_sort_key(label):
    return (0, int(label), "") if label.isdigit() else (1, 0, label.lower())


def build_tables(client, queue, warnings, scenarios=None, policy_states=None):
    """Return a list of (title, headers, rows) for one queue.

    `scenarios` is None when the scenario columns are switched off. `policy_states` maps policy name ->
    Enabled/Disabled for THIS queue (the checkbox in the portal); policies without an entry show Unknown.
    """
    admins = sorted({_label(a) for a in queue.get("admins") or []}, key=str.lower)

    reviewers = set()
    for pos, level in enumerate(queue.get("reviewLevels") or [], 1):
        label = _review_level_label(level, pos)
        for entry in level.get("reviewers") or []:
            reviewers.add((label, _label(entry.get("reviewer")), _label(entry.get("role"))))
    reviewers = sorted(reviewers, key=lambda r: (_level_sort_key(r[0]), r[1].lower(), r[2].lower()))

    supervisees = queue.get("supervisees") or {}
    groups = sorted({_label(g) for g in supervisees.get("groups") or []}, key=str.lower)
    participants = sorted({_label(p) for p in supervisees.get("participants") or []}, key=str.lower)

    policies = []
    for pol in queue.get("policies") or []:
        pid = pol.get("id")
        pname = pol.get("name") or pid or ""
        lexicon, status = "", STATUS_UNKNOWN
        queue_flag, flag_key = _queue_policy_flag(pol)
        log.debug(f"Queue policy entry '{pname}' raw: {json.dumps(pol, ensure_ascii=False, default=str)[:1500]}")
        log.debug(f"Queue policy entry '{pname}': keys={sorted(pol)}; per-queue flag="
                  f"{queue_flag or 'none'}{f' (from {flag_key!r})' if flag_key else ''}")
        if pid:
            try:
                policy_detail = client.get_policy(pid)
                lexicon = policy_detail.get("lexiconFile", "") or ""
                status = (policy_states or {}).get(pname) or queue_flag or STATUS_UNKNOWN
            except ApiError as exc:
                lexicon = UNAVAILABLE
                status = (policy_states or {}).get(pname) or queue_flag or STATUS_UNKNOWN
                warnings.append(f"Policy '{pname}' ({pid}): {exc}")
        if not pid:
            status = (policy_states or {}).get(pname) or queue_flag or STATUS_UNKNOWN
        row = [pname, _type_label(pol.get("type")), status, lexicon]
        if scenarios is not None:
            row += list(scenarios.get(pname, (UNAVAILABLE, UNAVAILABLE)))
        policies.append(row)
    policies.sort(key=lambda p: p[0].lower())
    policy_headers = ["Policy", "Type", "Policy Status", "Lexicon File"]
    if scenarios is not None:
        policy_headers += ["Scenario Name", "Scenario Version"]

    tables = [
        ("Administrators", ["Administrator"], [[a] for a in admins]),
        ("Reviewers", ["Review Level", "Reviewer", "Role"], [list(r) for r in reviewers]),
        ("Monitored Groups", ["Monitored Groups"], [[g] for g in groups]),
    ]
    if participants:
        tables.append(("Monitored Participants", ["Monitored Participants"], [[p] for p in participants]))
    tables.append(("Policies", policy_headers, policies))
    return tables


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def render_grid(headers, rows):
    rows = rows or [["(none)"] + [""] * (len(headers) - 1)]
    widths = [max(len(str(c)) for c in col) for col in zip(headers, *rows)]
    rule = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(cells):
        return "| " + " | ".join(str(c).ljust(w) for c, w in zip(cells, widths)) + " |"

    return "\n".join([rule, line(headers), rule] + [line(r) for r in rows] + [rule])


def render_markdown(headers, rows):
    rows = rows or [["(none)"] + [""] * (len(headers) - 1)]
    esc = lambda c: str(c).replace("|", "\\|")
    out = ["| " + " | ".join(esc(h) for h in headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def render_csv(headers, rows):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    writer.writerows(rows)
    return buf.getvalue().rstrip("\n")


RENDERERS = {"table": render_grid, "markdown": render_markdown, "csv": render_csv}


def render_report(report, fmt, header=None):
    render = RENDERERS[fmt]
    blocks = []
    if header:
        blocks.append("\n".join(header) + "\n")
    for queue_name, queue_status, tables in report:
        parts = [f"Queue Name: {queue_name}", f"Queue Status: {queue_status}", ""]
        for title, headers, rows in tables:
            if fmt == "markdown":
                parts.append(f"**{title}**\n")
            else:
                parts.append(title)
            parts.append(render(headers, rows))
            parts.append("")
        blocks.append("\n".join(parts))
    return "\n".join(blocks)


# --------------------------------------------------------------------------- #
# PDF export (optional, --pdf FILE). Needs only the 'reportlab' package.
# Colours follow the Smarsh palette (Deep Blue, Bright Blue, neutral tones). Manrope, the Smarsh
# typeface, is not bundled with reportlab, so the PDF uses Helvetica, the neutral sans-serif fallback.
# --------------------------------------------------------------------------- #
PDF_IN_RUN_FOLDER = "@run"   # value of a bare --pdf: save report.pdf in the run folder
PDF_DEEP_BLUE = "#170035"      # Smarsh Deep Blue: text and table header
PDF_BRIGHT_BLUE = "#1500FF"    # Smarsh Bright Blue: one accent rule per queue
PDF_ROW_TINT = "#EAF3F9"       # Neutral Tone 3: alternate row shading
PDF_GRID = "#C6CEE0"           # Extended Neutral Light: table lines
PDF_MUTED = "#6D73AD"          # Extended Neutral Dark: footer and small print
# Helvetica has no Japanese or Korean glyphs. reportlab's built-in CID fonts cover them without any
# font file (the PDF viewer supplies the glyphs). Other scripts (Cyrillic, Arabic, ...) are not covered.
PDF_CJK_FONTS = (
    (re.compile("([\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]+)"), "HeiseiKakuGo-W5"),
    (re.compile("([\uac00-\ud7af\u1100-\u11ff]+)"), "HYSMyeongJo-Medium"),
)


def _pdf_text(value):
    """Text made safe for a reportlab Paragraph: XML-escaped, with Japanese/Korean runs in a CID font."""
    from xml.sax.saxutils import escape
    text = escape(str(value))
    for pattern, font in PDF_CJK_FONTS:
        text = pattern.sub(lambda m, font=font: f'<font name="{font}">{m.group(1)}</font>', text)
    return text


def render_pdf(report, header, path, source=""):
    """Write the report as a PDF: a summary page, then each queue on its own page with its tables."""
    from datetime import datetime
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import HRFlowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    for _, font in PDF_CJK_FONTS:
        pdfmetrics.registerFont(UnicodeCIDFont(font))
    deep, bright = colors.HexColor(PDF_DEEP_BLUE), colors.HexColor(PDF_BRIGHT_BLUE)
    tint, grid, muted = colors.HexColor(PDF_ROW_TINT), colors.HexColor(PDF_GRID), colors.HexColor(PDF_MUTED)

    def style(name, font, size, lead, color=deep, **kw):
        return ParagraphStyle(name, fontName=font, fontSize=size, leading=lead, textColor=color, **kw)
    s_title = style("title", "Helvetica-Bold", 22, 27)
    s_small = style("small", "Helvetica", 9, 12, muted)
    s_h1 = style("h1", "Helvetica-Bold", 15, 19, spaceAfter=2)
    s_h2 = style("h2", "Helvetica-Bold", 11, 14, spaceBefore=10, spaceAfter=4)
    s_body = style("body", "Helvetica", 9.5, 13)
    s_cell = style("cell", "Helvetica", 8.5, 11)
    s_head = style("head", "Helvetica-Bold", 8.5, 11, colors.white)

    page_w = landscape(A4)[0] - 3 * cm

    def make_table(headers, rows, weights=None):
        rows = rows or [["(none)"] + [""] * (len(headers) - 1)]
        if weights is None:                       # column width follows content length, within limits
            weights = [min(max([len(str(h))] + [len(str(r[i])) for r in rows]), 60) + 4 for i, h in enumerate(headers)]
        total = float(sum(weights))
        data = [[Paragraph(_pdf_text(h), s_head) for h in headers]]
        data += [[Paragraph(_pdf_text(c), s_cell) for c in r] for r in rows]
        table = Table(data, colWidths=[page_w * w / total for w in weights], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), deep),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, tint]),
            ("GRID", (0, 0), (-1, -1), 0.4, grid),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ]))
        return table

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(muted)
        canvas.drawString(1.5 * cm, 0.9 * cm, "Conduct Queue Report")
        canvas.drawRightString(landscape(A4)[0] - 1.5 * cm, 0.9 * cm, f"Page {doc.page}")
        canvas.restoreState()

    story = [Paragraph("Conduct Queue Report", s_title),
             Paragraph(_pdf_text(f"Generated {datetime.now():%Y-%m-%d %H:%M}" + (f"  |  Source: {source}" if source else "")),
                       s_small),
             Spacer(1, 10)]
    story += [Paragraph(_pdf_text(line), s_body) for line in header]
    if report:
        story += [Spacer(1, 6), Paragraph("Queues in this report", s_h2)]
        rows = []
        for name, status, tables in report:
            n_pol = sum(len(rows_) for title, _, rows_ in tables if title == "Policies")
            rows.append([name, status, str(n_pol)])
        story.append(make_table(["Queue", "Status", "Policies"], rows, weights=[70, 15, 15]))
    for queue_name, queue_status, tables in report:
        story += [PageBreak(),
                  Paragraph(_pdf_text(f"Queue: {queue_name}"), s_h1),
                  HRFlowable(width="100%", thickness=1.5, color=bright, spaceBefore=2, spaceAfter=5),
                  Paragraph(f"Queue Status: <b>{_pdf_text(queue_status)}</b>", s_body)]
        for title, headers, rows in tables:
            story += [Paragraph(_pdf_text(title), s_h2), make_table(headers, rows)]
    doc = SimpleDocTemplate(path, pagesize=landscape(A4), leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.7 * cm, title="Conduct Queue Report")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #
def _positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a whole number")
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def load_config(path):
    """Read the JSON config file. Returns ({key: value}, path_used) or ({}, None) if none applies.

    An explicit --config path that cannot be read is an error. With no --config, the default
    file name is looked for in the current folder, then next to this script; if it is not
    there, we simply return nothing and the caller falls back to prompting.
    """
    if path is None:
        for folder in (os.getcwd(), os.path.dirname(os.path.abspath(__file__))):
            candidate = os.path.join(folder, DEFAULT_CONFIG_NAME)
            if os.path.isfile(candidate):
                path = candidate
                break
        else:
            return {}, None
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise SystemExit(f"Could not read config file '{path}': {exc}")
    except ValueError as exc:
        raise SystemExit(f"Config file '{path}' is not valid JSON: {exc}")
    if not isinstance(data, dict):
        raise SystemExit(f"Config file '{path}' must contain a JSON object of key/value pairs.")
    unknown = sorted(k for k in data if k not in CONFIG_KEYS)
    if unknown:
        log.warning(f"Ignoring unknown keys in {path}: {', '.join(unknown)}")
    values = {k: str(v).strip() for k, v in data.items() if k in CONFIG_KEYS and v not in (None, "")}
    return values, path


def apply_config(args):
    """Fill any still-empty credential arguments from the config file."""
    values, used = load_config(args.config)
    if used:
        log.info(f"Using config file: {used}")
        if any(k.endswith("password") for k in values):
            log.warning("The config file holds passwords in plain text; keep it private and out of "
                        "synced folders and source control.")
    else:
        log.info("No config file found; missing credentials will be requested.")
    for key, attr in CONFIG_KEYS.items():
        if not getattr(args, attr) and key in values:
            setattr(args, attr, values[key])
            log.debug(f"'{key}' taken from the config file")   # the value itself is never logged
    return args


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Report administrators, reviewers, monitored groups and policies "
                    "(with scenario name/version) for each Conduct queue.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--config", metavar="PATH",
                   help=f"JSON file with base_url, api_username, api_password, ui_username, ui_password "
                        f"(default: {DEFAULT_CONFIG_NAME} in the current folder or next to this script, "
                        f"if present). Anything missing is prompted for.")
    p.add_argument("--base-url", default=os.environ.get("CONDUCT_BASE_URL"),
                   help="Tenant base URL, e.g. https://tenant.example.com (or env CONDUCT_BASE_URL)")
    p.add_argument("--username", default=os.environ.get("CONDUCT_API_USER"),
                   help="API client ID (or env CONDUCT_API_USER)")
    p.add_argument("--password", default=os.environ.get("CONDUCT_API_PASSWORD"),
                   help="API client password (or env CONDUCT_API_PASSWORD; omit to be prompted)")
    p.add_argument("--ui-username", default=os.environ.get("CONDUCT_UI_USER"),
                   help="Portal (UI) username (or env CONDUCT_UI_USER)")
    p.add_argument("--ui-password", default=os.environ.get("CONDUCT_UI_PASSWORD"),
                   help="Portal (UI) password (or env CONDUCT_UI_PASSWORD; omit to be prompted)")
    p.add_argument("--ui-policies-url",
                   help=f"Override the policies page URL (default: <base-url>{UI_POLICIES_PATH})")
    p.add_argument("--skip-scenario", action="store_true",
                   help="API only: do not open a browser. Scenario name/version are then not looked up and Policy Status "
                        "(read from the portal) shows Unknown")
    p.add_argument("--headed", action="store_true",
                   help="Show the browser window (use this if sign-in needs SSO/MFA or to watch what happens)")
    p.add_argument("--ui-timeout", type=int, default=180,
                   help="Seconds to wait for sign-in to finish and the policies page to load")
    p.add_argument("--ui-debug-dir", default=None,
                   help="Where to save a screenshot and the page HTML when a scenario lookup fails "
                        "(default: 'scenario_debug' inside the run folder)")
    p.add_argument("--format", choices=sorted(RENDERERS), default="table", help="Output format")
    p.add_argument("-o", "--output", help="Write the report to this file instead of the screen")
    p.add_argument("--pdf", nargs="?", const=PDF_IN_RUN_FOLDER, metavar="FILE",
                   help="Also write the report as a PDF (needs the 'reportlab' package). Without a file name "
                        "it is saved as report.pdf in the run folder")
    p.add_argument("--output-dir", default="conduct_runs", metavar="DIR",
                   help="Every run gets its own folder, DIR/run-YYYYMMDD-HHMMSS, holding run.log (full DEBUG "
                        "log), the report and (with --pdf) report.pdf")
    p.add_argument("--no-run-folder", action="store_true",
                   help="Do not create a folder for this run (old behaviour: only -o, --pdf FILE and --log-file "
                        "write files)")
    p.add_argument("--exclude", action="append", default=[], metavar="QUEUE_NAME",
                   help="Skip this queue (repeatable), e.g. --exclude 'Standard Test Plan Smarsh Queue'")
    p.add_argument("--queue", action="append", default=[], metavar="QUEUE_NAME",
                   help="Only report this queue. Repeat for several: --queue 'A' --queue 'B'")
    p.add_argument("--queues-file", metavar="FILE",
                   help="Text file with one queue name per line (blank lines and lines starting with # are "
                        "ignored); combined with any --queue options")
    p.add_argument("--active-only", action="store_true", help="Skip disabled queues")
    p.add_argument("--limit", type=_positive_int, metavar="N",
                   help="Show details for only the first N queues (alphabetical, after --exclude/--queue/"
                        "--active-only filters). The report header still gives the total number of queues. "
                        "Default: all queues")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Also log DEBUG detail: every API call, UI step and safety check (to stderr)")
    p.add_argument("--log-file", metavar="PATH",
                   help="Also write the log (INFO/WARNING/ERROR, plus DEBUG with --verbose) to this file")
    p.add_argument("--no-verify-ssl", action="store_true",
                   help="Do not verify the TLS certificate for API calls (only if you must; not recommended)")
    args = p.parse_args(argv)
    args.run_dir = None if args.no_run_folder else create_run_folder(args.output_dir)
    setup_logging(args.verbose, args.log_file, os.path.join(args.run_dir, "run.log") if args.run_dir else None)
    if args.run_dir:
        log.info(f"Run folder: {os.path.abspath(args.run_dir)}")
    return apply_config(args)


def main(argv=None):
    args = parse_args(argv)

    # Pre-flight: verify required software before asking for anything. Nothing is installed here.
    missing = check_prerequisites(need_browser=not args.skip_scenario, need_pdf=bool(args.pdf))
    if missing:
        log.error("Cannot start: required software is missing.")
        for what, fix in missing:
            log.error(f"  Missing: {what}")
            log.error(f"    Install with: {fix}")
        log.error("Install the item(s) above, then run the script again. "
                  "This script does not install anything by itself.")
        names = " ".join(what for what, _ in missing)
        if requests is not None and "playwright" in names.lower():
            log.error("To run without the portal scenario lookup (API data only), add --skip-scenario.")
        if "reportlab" in names:
            log.error("To run without the PDF export, leave out --pdf.")
        return 2

    # Prompts: API credentials first, then the portal (UI) credentials.
    base_url = args.base_url or input("Base URL (e.g. https://tenant.example.com): ").strip()
    username = args.username or input("API client ID: ").strip()
    password = args.password or getpass.getpass("API client password: ")
    if not (base_url and username and password):
        log.error("Base URL, API client ID and password are all required.")
        return 2

    scenario_enabled = not args.skip_scenario
    ui_user = ui_password = ""
    if scenario_enabled:
        ui_user = args.ui_username or input("UI username (leave blank to skip scenario lookup): ").strip()
        if ui_user:
            ui_password = args.ui_password or getpass.getpass("UI password: ")
        if not (ui_user and ui_password):
            log.warning("No UI credentials given - skipping scenario name/version lookup.")
            scenario_enabled = False
    elif args.skip_scenario:
        log.info("--skip-scenario set: API only, no browser lookup.")

    client = ConductClient(base_url, username, password, verify=not args.no_verify_ssl)

    run_started = time.time()
    log.info(f"Listing queues from {client.base} ...")
    try:
        summaries = client.list_queues()
    except ApiError as exc:
        log.error(f"Could not list queues: {exc}")
        return 1
    log.info(f"API returned {len(summaries)} queue(s)")

    excluded = {n.lower() for n in args.exclude}
    names = list(args.queue)
    if args.queues_file:
        try:
            with open(args.queues_file, encoding="utf-8-sig") as fh:
                names += [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
        except OSError as exc:
            log.error(f"Could not read --queues-file '{args.queues_file}': {exc}")
            return 2
    wanted = {n.strip().lower() for n in names}
    if wanted:
        known = {(q.get("name") or "").lower() for q in summaries}
        for n in names:
            if n.strip().lower() not in known:
                log.warning(f"Requested queue '{n}' was not found (names are matched exactly, ignoring case)")
        log.info(f"{len(wanted)} queue name(s) requested")
    selected = []
    for q in summaries:
        name = (q.get("name") or "").lower()
        if name in excluded or (wanted and name not in wanted):
            log.info(f"Skipping queue '{q.get('name')}' (--exclude / --queue)")
            continue
        if q.get("deleted"):
            log.info(f"Skipping queue '{q.get('name')}' (deleted)")
            continue
        if args.active_only and q.get("disabled"):
            log.info(f"Skipping queue '{q.get('name')}' (disabled, --active-only)")
            continue
        selected.append(q)
    selected.sort(key=lambda q: (q.get("name") or "").lower())
    matched = len(selected)
    log.info(f"{matched} queue(s) match the filters")
    if args.limit and matched > args.limit:
        skipped = [q.get("name") for q in selected[args.limit:]]
        selected = selected[:args.limit]
        log.info(f"--limit {args.limit}: details for the first {len(selected)} queue(s) only; "
                 f"{len(skipped)} not shown: {', '.join(str(n) for n in skipped)}")
    log.info(f"{len(selected)} queue(s) selected for the report")

    # Pass 1: fetch every queue's details from the API.
    details, warnings, failures = [], _Warnings(), []
    for i, q in enumerate(selected, 1):
        qid, qname = q.get("id"), q.get("name") or q.get("id")
        log.info(f"[{i}/{len(selected)}] Fetching queue '{qname}'")
        try:
            detail = client.get_queue(qid)
        except ApiError as exc:
            msg = f"Queue '{qname}' ({qid}): {exc}"
            log.error(msg)
            failures.append(msg)
            continue
        details.append((qname, q, detail))

    debug_dir = args.ui_debug_dir or os.path.join(args.run_dir or ".", "scenario_debug")

    # Pass 2: one browser session: scenario name/version per distinct policy, and the per-queue
    # policy checkbox (Enabled/Disabled) for every reported queue.
    scenarios, queue_states = None, {}
    if scenario_enabled:
        names, queue_policies = [], {}
        for qname, _, detail in details:
            pols = []
            for pol in detail.get("policies") or []:
                pname = pol.get("name") or pol.get("id")
                if pname:
                    pols.append(pname)
                    if pname not in names:
                        names.append(pname)
            queue_policies[qname] = pols
        if names:
            ui_url = args.ui_policies_url or f"{client.base}{UI_POLICIES_PATH}"
            log.info(f"Looking up scenario name/version for {len(names)} distinct policies and the policy "
                     f"status for {len(queue_policies)} queue(s) in the portal ...")
            try:
                scenarios, queue_states = fetch_ui_data(names, queue_policies, ui_url, ui_user, ui_password,
                                                        args.headed, args.ui_timeout, debug_dir, warnings)
            except UiError as exc:
                log.error(f"Portal lookup skipped: {exc}")
                warnings.append(f"Portal lookup skipped: {exc}")
                scenarios = {n: (UNAVAILABLE, UNAVAILABLE) for n in names}
            except SystemExit:
                raise
            except Exception as exc:
                log.error(f"Portal lookup failed: {exc}")
                warnings.append(f"Portal lookup failed: {exc}")
                scenarios = {n: (UNAVAILABLE, UNAVAILABLE) for n in names}
        else:
            scenarios = {}
    else:
        warnings.append("Policy Status is read from the portal (the per-queue checkbox), which was not used in "
                        "this run, so every Policy Status shows Unknown.")

    # Pass 3: build and print the report.
    report = []
    for qname, q, detail in details:
        status = _queue_state(detail, q)
        report.append((qname, status, build_tables(client, detail, warnings, scenarios,
                                                      queue_states.get(qname))))

    n_on = sum(1 for _, s, _ in report if s == STATUS_ENABLED)
    n_off = sum(1 for _, s, _ in report if s == STATUS_DISABLED)
    unknown = [n for n, s, _ in report if s == STATUS_UNKNOWN]
    if unknown:
        warnings.append(f"The API returned no 'disabled' flag for {len(unknown)} queue(s), so their Queue Status "
                        f"shows Unknown: {', '.join(unknown)}")

    header = [f"Total queues on {client.base}: {len(summaries)}"]
    if matched != len(summaries):
        header.append(f"Queues matching the filters: {matched}")
    shown = f"Queues shown in detail: {len(report)}"
    if args.limit and matched > args.limit:
        shown += f" (limited to {args.limit} by --limit)"
    if failures:
        shown += f" ({len(failures)} failed to load)"
    header.append(shown)
    header.append(f"Queue status among those shown: {n_on} enabled, {n_off} disabled"
                  + (f", {len(unknown)} unknown" if unknown else ""))
    text = render_report(report, args.format, header)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(text + "\n")
        log.info(f"Report for {len(report)} queue(s) written to {args.output}")
    else:
        print(text)

    if args.run_dir:                      # the result is always kept in the run folder as well
        ext = {"table": "txt", "markdown": "md", "csv": "csv"}[args.format]
        copy_path = os.path.join(args.run_dir, f"report.{ext}")
        try:
            with open(copy_path, "w", encoding="utf-8", newline="") as fh:
                fh.write(text + "\n")
            log.info(f"Report saved to {copy_path}")
        except OSError as exc:
            msg = f"Could not save the report in the run folder: {exc}"
            log.error(msg)
            failures.append(msg)

    if args.pdf:
        pdf_path = (os.path.join(args.run_dir or ".", "report.pdf")
                    if args.pdf == PDF_IN_RUN_FOLDER else args.pdf)
        try:
            render_pdf(report, header, pdf_path, client.base)
            log.info(f"PDF report written to {pdf_path}")
        except Exception as exc:                   # a PDF problem must not lose the text report above
            msg = f"PDF export failed: {exc}"
            log.error(msg)
            failures.append(msg)

    # Warnings and errors were already logged as they happened; finish with a summary.
    summary = (f"Done in {time.time() - run_started:.1f}s: {len(report)} queue(s) reported, "
               f"{len(warnings)} warning(s), {len(failures)} error(s)")
    (log.error if failures else log.warning if warnings else log.info)(summary)
    if args.run_dir:
        log.info(f"Everything from this run is in: {os.path.abspath(args.run_dir)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
