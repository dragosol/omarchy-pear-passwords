"""Offline tests for the idmsa web-session auth (icp.auth.webauth).

No network: `WebAuthSession.http` is a real `requests.Session`, but its `get`/`post`
methods are monkeypatched per-test with fakes returning canned responses. `signin()`
itself is exercised via its private steps (`_auth_start`/`_federate`/`_srp_init`) mocked
out, since a full run needs a real SRP server on the other end.

Run: .venv/bin/python -m unittest tests.test_webauth
"""

import base64
import contextlib
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import requests

from icp.auth import webauth
from icp.auth.webauth import WebAuthError, WebAuthSession, _derive_password_key


class _FakeResponse:
    def __init__(self, status_code=200, json_body=None, headers=None, ok=None):
        self.status_code = status_code
        self._json = json_body
        self.headers = headers or {}
        self.ok = ok if ok is not None else 200 <= status_code < 300
        self.reason = "error" if not self.ok else "OK"
        self.text = ""

    def json(self):
        if self._json is None:
            raise ValueError("no json body")
        return self._json


def _session(**kw) -> WebAuthSession:
    return WebAuthSession("auth-test-frame", **kw)


class TransportSecurityTests(unittest.TestCase):
    def test_web_session_uses_verified_tls(self):
        self.assertIs(_session().http.verify, True)

    @mock.patch.dict(os.environ, {
        "REQUESTS_CA_BUNDLE": "/tmp/attacker-ca.pem",
        "CURL_CA_BUNDLE": "/tmp/attacker-ca.pem",
        "HTTP_PROXY": "http://attacker-proxy.invalid:8080",
        "HTTPS_PROXY": "http://attacker-proxy.invalid:8080",
        "ALL_PROXY": "http://attacker-proxy.invalid:8080",
    })
    def test_environment_ca_and_proxy_settings_are_ignored(self):
        sess = _session()
        settings = sess.http.merge_environment_settings(
            "https://idmsa.apple.com", {}, None, None, None)

        self.assertFalse(sess.http.trust_env)
        self.assertIs(settings["verify"], True)
        self.assertEqual(settings["proxies"], {})

    def test_cookie_export_preserves_scope_and_expiry(self):
        sess = _session()
        sess.http.cookies.set("aasp", "secret", domain="idmsa.apple.com", path="/",
                             secure=True, expires=2000000000)
        sess.http.cookies.set("hme", "alias", domain=".icloud.com", path="/v2",
                             secure=True, expires=None)

        restored = WebAuthSession("auth-test-frame", cookies=sess.export()["cookies"])
        self.assertFalse(restored.cookies_need_reauth)
        self.assertEqual(restored.http.cookies.get("aasp", domain="idmsa.apple.com", path="/"),
                         "secret")
        self.assertEqual(restored.http.cookies.get("hme", domain=".icloud.com", path="/v2"),
                         "alias")
        aasp = next(c for c in restored.http.cookies if c.name == "aasp")
        self.assertEqual(aasp.expires, 2000000000)
        self.assertTrue(aasp.secure)

        request = requests.Request("GET", "https://evil.example/").prepare()
        request.prepare_cookies(restored.http.cookies)
        self.assertIsNone(request.headers.get("Cookie"))

    def test_legacy_unscoped_cookie_dict_is_discarded(self):
        sess = _session(session_data={"session_token": "stale"},
                        cookies={"aasp": "secret"})
        self.assertTrue(sess.cookies_need_reauth)
        self.assertEqual(list(sess.http.cookies), [])
        with self.assertRaisesRegex(WebAuthError, "reauthentication"):
            sess.account_login()

    def test_malformed_scoped_cookie_list_is_discarded(self):
        sess = _session(cookies=[{"name": "aasp", "value": "secret"}])
        self.assertTrue(sess.cookies_need_reauth)
        self.assertEqual(list(sess.http.cookies), [])


class RedirectTests(unittest.TestCase):
    def test_auth_redirects_are_rejected_without_capturing_headers(self):
        for status in (300, 301, 302, 303, 307, 308):
            with self.subTest(status=status):
                sess = _session()
                seen = {}

                def fake_post(url, **kwargs):
                    seen.update(kwargs)
                    return _FakeResponse(
                        status, json_body={"ignored": True},
                        headers={"Location": "https://evil.example/collect",
                                 "X-Apple-Session-Token": "attacker-token"})

                sess.http.post = fake_post
                with self.assertRaises(WebAuthError):
                    sess._post("https://idmsa.apple.com/appleauth/auth/federate",
                               headers={}, body={"securityCode": {"code": "123456"}})
                self.assertFalse(seen["allow_redirects"])
                self.assertNotIn("session_token", sess.session_data)


class DerivePasswordKeyTests(unittest.TestCase):
    """Must match gsa.py's `_encrypt_password` exactly - same KDF, different transport."""

    def test_matches_gsa_encrypt_password(self):
        from icp.auth.gsa import _encrypt_password
        salt, iterations = b"some-salt", 20000
        for protocol in ("s2k", "s2k_fo"):
            self.assertEqual(
                _derive_password_key("hunter2", salt, iterations, protocol),
                _encrypt_password("hunter2", salt, iterations, protocol))

    def test_unknown_protocol_falls_back_to_s2k(self):
        """No protocol validation, deliberately - matches gsa.py's `_encrypt_password`,
        which treats anything other than "s2k_fo" as plain "s2k"."""
        from icp.auth.gsa import _encrypt_password
        self.assertEqual(_derive_password_key("hunter2", b"salt", 1000, "bogus"),
                         _encrypt_password("hunter2", b"salt", 1000, "bogus"))


class AuthStartTests(unittest.TestCase):
    def test_failure_raises(self):
        sess = _session()
        sess.http.get = lambda *a, **k: _FakeResponse(503, json_body=None)
        with self.assertRaises(WebAuthError):
            sess._auth_start()

    def test_success_captures_cookies_no_raise(self):
        sess = _session()
        sess.http.get = lambda *a, **k: _FakeResponse(200, json_body=None)
        sess._auth_start()  # must not raise


class FederateTests(unittest.TestCase):
    def test_failure_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(400, json_body=None)
        with self.assertRaises(WebAuthError):
            sess._federate("user@example.com")


class SrpInitTests(unittest.TestCase):
    def test_success_returns_parsed_body(self):
        sess = _session()
        body = {"iteration": 20000, "salt": base64.b64encode(b"salt").decode(),
                "protocol": "s2k", "b": base64.b64encode(b"B" * 32).decode(), "c": "chal-1"}
        sess.http.post = lambda *a, **k: _FakeResponse(200, json_body=body)
        self.assertEqual(sess._srp_init("user@example.com", b"A"), body)

    def test_error_body_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(
            200, json_body={"errorMessage": "Invalid ID or password."})
        with self.assertRaisesRegex(WebAuthError, "Invalid ID or password"):
            sess._srp_init("user@example.com", b"A")


class SigninTests(unittest.TestCase):
    """The multi-step signin() orchestration, with the network steps mocked out."""

    def _patched(self, sess, *, complete_status):
        init_resp = {"iteration": 1000, "salt": base64.b64encode(b"some-salt").decode(),
                    "protocol": "s2k", "b": base64.b64encode((7).to_bytes(256, "big")).decode(),
                    "c": "chal-1"}
        patches = [
            mock.patch.object(sess, "_auth_start"),
            mock.patch.object(sess, "_federate"),
            mock.patch.object(sess, "_srp_init", return_value=init_resp),
            mock.patch.object(sess, "_post",
                              return_value=_FakeResponse(complete_status, json_body={})),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_success_clears_needs_2fa(self):
        sess = _session()
        self._patched(sess, complete_status=200)
        sess.signin("user@example.com", "hunter2")
        self.assertFalse(sess.needs_2fa)

    def test_409_sets_needs_2fa_without_raising(self):
        sess = _session()
        self._patched(sess, complete_status=409)
        sess.signin("user@example.com", "hunter2")
        self.assertTrue(sess.needs_2fa)

    def test_other_failure_raises(self):
        sess = _session()
        self._patched(sess, complete_status=403)
        with self.assertRaises(WebAuthError):
            sess.signin("user@example.com", "wrongpassword")

    def test_username_is_lowercased_for_the_srp_proof(self):
        sess = _session()
        seen = {}

        def fake_federate(username):
            seen["username"] = username

        init_resp = {"iteration": 1000, "salt": base64.b64encode(b"some-salt").decode(),
                    "protocol": "s2k", "b": base64.b64encode((7).to_bytes(256, "big")).decode(),
                    "c": "chal-1"}
        with mock.patch.object(sess, "_auth_start"), \
             mock.patch.object(sess, "_federate", side_effect=fake_federate), \
             mock.patch.object(sess, "_srp_init", return_value=init_resp), \
             mock.patch.object(sess, "_post", return_value=_FakeResponse(200, json_body={})):
            sess.signin("User@Example.COM", "hunter2")
        self.assertEqual(seen["username"], "user@example.com")


class RequestPushNotificationTests(unittest.TestCase):
    def test_success(self):
        sess = _session()
        calls = []

        def fake_put(url, **k):
            calls.append(url)
            return _FakeResponse(200, json_body=None)

        sess.http.put = fake_put
        sess.request_push_notification()  # must not raise
        self.assertTrue(calls[0].endswith("/verify/trusteddevice/securitycode"))

    def test_failure_raises(self):
        sess = _session()
        sess.http.put = lambda *a, **k: _FakeResponse(500, json_body=None)
        with self.assertRaises(WebAuthError):
            sess.request_push_notification()


class TwoFactorTests(unittest.TestCase):
    def test_submit_2fa_then_trusts_session(self):
        sess = _session(session_data={"session_id": "sid-1", "scnt": "scnt-1"})
        calls = []

        def fake_post(url, **k):
            calls.append(("post", url))
            return _FakeResponse(204, json_body=None)

        def fake_get(url, **k):
            calls.append(("get", url))
            return _FakeResponse(200, json_body={},
                                 headers={"X-Apple-TwoSV-Trust-Token": "trust-1"})

        sess.http.post = fake_post
        sess.http.get = fake_get
        sess.needs_2fa = True
        sess.submit_2fa("123456")
        self.assertEqual(sess.session_data["trust_token"], "trust-1")
        self.assertFalse(sess.needs_2fa)
        self.assertTrue(calls[0][1].endswith("/verify/trusteddevice/securitycode"))
        self.assertTrue(calls[1][1].endswith("/2sv/trust"))

    def test_wrong_code_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(
            400, json_body={"errorMessage": "Incorrect verification code."})
        with self.assertRaisesRegex(WebAuthError, "Incorrect verification code"):
            sess.submit_2fa("000000")

    def test_trust_call_failure_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(204, json_body=None)
        sess.http.get = lambda *a, **k: _FakeResponse(500, json_body=None)
        with self.assertRaises(WebAuthError):
            sess.submit_2fa("123456")


class AccountLoginTests(unittest.TestCase):
    def test_returns_parsed_data(self):
        sess = _session(session_data={"session_token": "tok-1"})
        data = {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": True, "webservices": {}}
        sess.http.post = lambda *a, **k: _FakeResponse(200, json_body=data)
        self.assertEqual(sess.account_login(), data)

    def test_non_json_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(200, json_body=None)
        with self.assertRaises(WebAuthError):
            sess.account_login()

    def test_error_body_raises(self):
        sess = _session()
        sess.http.post = lambda *a, **k: _FakeResponse(
            200, json_body={"errorMessage": "Authentication required for Account."})
        with self.assertRaises(WebAuthError):
            sess.account_login()


class HsaChallengeTests(unittest.TestCase):
    def test_hsa1_never_challenges(self):
        self.assertFalse(webauth.hsa_challenge_required({"dsInfo": {"hsaVersion": 1}}))

    def test_trusted_browser_no_challenge(self):
        data = {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": True}
        self.assertFalse(webauth.hsa_challenge_required(data))

    def test_untrusted_browser_challenges(self):
        data = {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": False}
        self.assertTrue(webauth.hsa_challenge_required(data))

    def test_explicit_challenge_flag_wins(self):
        data = {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": True,
                "hsaChallengeRequired": True}
        self.assertTrue(webauth.hsa_challenge_required(data))


class ExtractWebservicesTests(unittest.TestCase):
    def test_flattens_url_and_drops_off_services(self):
        data = {"webservices": {
            "premiummailsettings": {"url": "https://p1-maildomainws.icloud.com", "status": "active"},
            "drivews": {"url": "https://p1-drivews.icloud.com", "status": "off"},
            "noturl": {"status": "active"},
        }}
        self.assertEqual(webauth.extract_webservices(data),
                         {"premiummailsettings": "https://p1-maildomainws.icloud.com"})

    def test_drops_untrusted_webservice_urls(self):
        data = {"webservices": {
            "valid": {"url": "https://P1-MAILDOMAINWS.ICLOUD.COM", "status": "active"},
            "plain_http": {"url": "http://p1-maildomainws.icloud.com", "status": "active"},
            "wrong_domain": {"url": "https://icloud.com.attacker.test", "status": "active"},
            "user_info": {"url": "https://attacker.test@p1-maildomainws.icloud.com",
                           "status": "active"},
            "wrong_port": {"url": "https://p1-maildomainws.icloud.com:8443", "status": "active"},
        }}
        self.assertEqual(webauth.extract_webservices(data),
                         {"valid": "https://P1-MAILDOMAINWS.ICLOUD.COM"})


class ExportTests(unittest.TestCase):
    def test_export_round_trips_frame_tag_and_session_data(self):
        sess = _session(session_data={"session_token": "tok-1"})
        exported = sess.export()
        self.assertEqual(exported["frame_tag"], "auth-test-frame")
        self.assertEqual(exported["session_data"]["session_token"], "tok-1")
        self.assertIn("cookies", exported)

        restored = WebAuthSession(exported["frame_tag"], session_data=exported["session_data"],
                                  cookies=exported["cookies"])
        self.assertEqual(restored.session_data["session_token"], "tok-1")


class TlsVerificationTests(unittest.TestCase):
    """The session carries session/trust tokens, cookies and 2FA codes. It verified nothing at
    all until 1.0.2, which also silently disabled verification for Hide My Email, since
    HmeClient is handed this very session."""

    def test_session_verifies_certificates(self):
        self.assertIs(_session().http.verify, True)

    def test_hme_client_inherits_a_verifying_session(self):
        from icp.hme.client import HmeClient
        sess = _session()
        client = HmeClient("https://p1-maildomainws.icloud.com", sess.http)
        self.assertIs(client.http.verify, True)

    def test_module_does_not_silence_tls_warnings(self):
        """`urllib3.disable_warnings()` at import time hides InsecureRequestWarning for the
        whole process, so a future accidental bypass anywhere would fail silently."""
        import inspect
        for mod in (webauth, __import__("icp.auth.icloud", fromlist=["x"])):
            src = inspect.getsource(mod)
            self.assertNotIn("disable_warnings", src, f"{mod.__name__} silences urllib3 warnings")


class QmlTextFormatTests(unittest.TestCase):
    """Vault entry titles, usernames, domains and field values are rendered in QML labels. A
    label left on the default Text.AutoText parses them as markup, so an entry whose title or
    notes contain an <img> would make Qt fetch that URL when the vault is opened: an outbound
    request against README.md's "Requests go to Apple only", and a signal that the vault was
    opened and which entry was viewed. Entries can come from a shared iCloud group or be
    authored by a website through autofill, so their text is not all the owner's own."""

    QML = [os.path.join(os.path.dirname(__file__), "..", "..", d)
           for d in ("app", "plugin")]
    # A word boundary, not a line anchor: `delegate: Text {` and `component Foo: Text {` are
    # elements too. A ^ anchor skipped them, this test still passed, and the reviewer then
    # found one of them. TextInput has no textFormat property, so it is excluded by name.
    ELEMENT = re.compile(r"(?<![A-Za-z0-9_])(TextEdit|TextArea|TextInput|Text)\s*\{")

    def _files(self):
        for folder in self.QML:
            for name in sorted(os.listdir(folder)):
                if name.endswith(".qml"):
                    with open(os.path.join(folder, name)) as fh:
                        yield name, fh.read().split("\n")

    def test_every_text_element_declares_a_format(self):
        missing = []
        for name, lines in self._files():
            for i, line in enumerate(lines):
                found = self.ELEMENT.search(line)
                if (found and found.group(1) != "TextInput"
                        and "textFormat" not in " ".join(lines[i:i + 16])):
                    missing.append(f"{name}:{i + 1} {line.strip()[:50]}")
        self.assertEqual(missing, [], "on the AutoText default:\n" + "\n".join(missing))

    def test_markup_is_only_rendered_for_fixed_text(self):
        """StyledText and RichText fetch remote <img> just as AutoText does. 2.0 has no markup
        element at all: the one fixed escrow warning that used StyledText is plain text now
        (test_qml_text_plain.py holds the full rule)."""
        rich = []
        for name, lines in self._files():
            for i, line in enumerate(lines):
                if re.search(r"textFormat:\s*\w+\.(RichText|StyledText|AutoText)", line):
                    rich.append((name, i + 1))
        self.assertEqual(rich, [], "a markup element came back")

    def test_secret_word_is_clamped(self):
        """secretWord() is interpolated into that one markup element and takes its value from
        an Apple API response, so it must only ever return a word this file branches on."""
        shell = dict(self._files())["shell.qml"]
        start = next(i for i, l in enumerate(shell) if "function secretWord()" in l)
        body = "\n".join(shell[start:start + 12])
        self.assertIn("indexOf(root.signinDevice.secret)", body,
                      "secretWord() returns signinDevice.secret unchecked")


class OneCommandInstallTest(unittest.TestCase):
    """`omarchy plugin add` used to leave a plugin that did nothing but post a notification
    telling you to find a terminal. The plugin now lays the window down itself and the window
    asks before building the backend, so the install is one command plus one button."""

    ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

    def _read(self, *parts):
        with open(os.path.join(self.ROOT, *parts)) as fh:
            return fh.read()

    def test_installer_has_an_app_only_mode(self):
        body = self._read("install.sh")
        self.assertIn("--app-only", body, "the window-only install mode is gone")
        self.assertRegex(body, r'app_only=1', "the flag is not set anywhere")
        # app-only must not build the venv or install services
        after = body[body.index("if [ \"$app_only\" -eq 1 ]; then"):]
        self.assertIn("exit 0", after, "app-only no longer stops before the services")

    def test_app_only_does_not_need_the_heavy_dependencies(self):
        body = self._read("install.sh")
        self.assertRegex(body, r'\[ "\$app_only" -eq 1 \] && needed="quickshell"',
                         "app-only still demands podman/systemctl it does not use")

    def test_the_plugin_provisions_the_window(self):
        # 2.0: the window is installed root-owned by the system step, so the plugin copies
        # nothing; it checks that pear-exec is installed set-gid and says what to run.
        qml = self._read("plugin", "Service.qml")
        self.assertNotIn("--app-only", qml, "the plugin still lays a user copy of the window down")
        self.assertIn('"0 pear-client 2755"', qml, "the plugin no longer checks pear-exec")
        self.assertNotIn("venv", qml,
                         "the plugin must not build the backend")

    def test_the_plugin_compares_the_installed_snapshot_not_just_shell_qml(self):
        # installer-plugin-update-detection-ignores-version: a backend-only update (same
        # shell.qml, new SHA256SUMS) must be reported as outdated.
        import re
        import subprocess
        import tempfile
        qml = self._read("plugin", "Service.qml")
        block = qml[qml.index("property Process compare"):]
        m = re.search(r"command: (\[.*?\])\n\s*running:", block, re.S)
        self.assertIsNotNone(m, "the compare Process has no command")
        with tempfile.TemporaryDirectory() as d:
            checkout, prefix = os.path.join(d, "checkout"), os.path.join(d, "prefix")
            os.makedirs(os.path.join(checkout, "app"))
            os.makedirs(os.path.join(prefix, "app"))
            for base in (checkout, prefix):
                with open(os.path.join(base, "app", "shell.qml"), "w") as f:
                    f.write("// same window\n")
            with open(os.path.join(checkout, "manifest.json"), "w") as f:
                f.write('{\n  "version": "2.0.1"\n}\n')
            with open(os.path.join(checkout, "SHA256SUMS"), "w") as f:
                f.write("a" * 64 + "  backend/icp/daemon/peer.py\n")
            argv = eval(m.group(1), {}, {"root": type("R", (), {"checkout": checkout,
                                                                 "prefix": prefix})})
            run = lambda: subprocess.run(argv, capture_output=True, timeout=10).returncode
            self.assertNotEqual(run(), 0, "no VERSION installed reads as current")
            with open(os.path.join(checkout, "SHA256SUMS"), "rb") as f:
                sums = __import__("hashlib").sha256(f.read()).hexdigest()
            with open(os.path.join(prefix, "VERSION"), "w") as f:
                f.write(f"version=2.0.1\nsums={sums}\n")
            self.assertEqual(run(), 0, "the installed snapshot is this checkout's")
            with open(os.path.join(checkout, "SHA256SUMS"), "w") as f:
                f.write("b" * 64 + "  backend/icp/daemon/peer.py\n")   # backend-only change
            self.assertNotEqual(run(), 0, "a backend-only update was not noticed")

    def test_the_window_gates_on_the_backend(self):
        # 2.0: the window gates on reaching the daemon, and says what is missing.
        qml = self._read("app", "shell.qml")
        for state in ('"not-installed"', '"daemon-failed"', '"abi-mismatch"'):
            self.assertIn(state, qml, f"the {state} screen is gone")
        self.assertNotIn("root.icp", qml, "the window still runs the 1.x backend")

    def test_installer_output_is_stripped_before_display(self):
        """2.0: the window never runs the installer (it needs sudo), so no installer output
        can reach a Text; it only shows the command to run."""
        qml = self._read("app", "shell.qml")
        self.assertNotIn("install.sh\"", qml, "the window runs the installer again")
        self.assertNotIn("setupProc", qml)


class AnisetteProvenanceTest(unittest.TestCase):
    """The anisette image is built here from one pinned apple-crates commit and Pear's own
    loader, and Apple's CoreADI64.dll only ever runs if it is the exact file that was reviewed.
    These keep that chain intact."""

    ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

    def _read(self, *parts):
        with open(os.path.join(self.ROOT, *parts)) as fh:
            return fh.read()

    def _rev(self):
        found = re.search(r"^ARG APPLE_CRATES_REV=([0-9a-f]{40})$",
                          self._read("anisette", "Containerfile"), re.M)
        self.assertIsNotNone(found, "the pinned revision is gone or is not a full 40-char SHA")
        return found.group(1)

    def test_the_revision_is_a_full_sha_and_appears_once(self):
        """An abbreviated SHA is not a pin, and a second copy of it is a thing that drifts."""
        rev = self._rev()
        unit = self._read("systemd", "pear-passwords-anisette.service")
        self.assertIn(f"localhost/pear-passwords-anisette:{rev}", unit,
                      "the service runs an image the Containerfile does not build")
        self.assertNotIn(rev, self._read("anisette", "build.sh"),
                         "build.sh hardcodes the revision instead of reading the Containerfile")

    def test_the_build_checks_out_exactly_that_commit(self):
        cf = self._read("anisette", "Containerfile")
        self.assertIn('test "${#APPLE_CRATES_REV}" -eq 40', cf)
        self.assertIn('test "$(git -C apple-crates rev-parse HEAD)" = "${APPLE_CRATES_REV}"', cf)
        self.assertIn("cargo build --locked --release --target x86_64-pc-windows-gnu", cf,
                      "the loader is built without its lock file")

    def test_no_published_image_is_run(self):
        """Comments may name images; no line the unit executes pulls one from a registry."""
        unit = self._read("systemd", "pear-passwords-anisette.service")
        for n, line in enumerate(unit.split("\n"), 1):
            if line.lstrip().startswith("#"):
                continue
            self.assertNotIn("docker.io", line, f"line {n} runs a published image: {line.strip()}")

    def test_build_refuses_a_revision_that_is_not_a_full_sha(self):
        self.assertIn("[0-9a-f]{40}", self._read("anisette", "build.sh"),
                      "build.sh no longer validates the revision it is given")

    def test_the_provenance_document_states_where_the_dll_comes_from(self):
        doc = self._read("docs", "anisette-provenance.md")
        for needed in ("Microsoft Store", "CoreADI64.dll", "coreadi.sha256",
                       "AppleInc.iCloud_15.10.39.0_x64__nzyj5cx40ttqa",
                       "AppleInc.iCloud_15.11.50.0_x64__nzyj5cx40ttqa", "MPL"):
            self.assertIn(needed, doc, f"the provenance doc no longer mentions {needed}")
        # and must not oversell: the download URL is not pinned, only what it serves
        self.assertRegex(doc, r"(?i)url .{0,40}(expires|not pinned)",
                         "the doc does not say the download URL itself is not pinned")

    def test_the_image_does_not_claim_a_licence_apple_crates_has_not_declared(self):
        """apple-crates has no licence file at the pinned revision; its author has said MPL but
        not which version. The image must not state MPL-2.0 as fact."""
        cf = self._read("anisette", "Containerfile")
        self.assertNotIn("MPL-2.0", cf)
        self.assertIn('org.opencontainers.image.licenses="MIT AND LicenseRef-apple-crates-undeclared"', cf)
        doc = self._read("docs", "anisette-provenance.md")
        self.assertNotIn("MPL-2.0", doc)
        self.assertRegex(doc, r"(?i)no licen[cs]e file")

    # --- every distribution package is pinned by hash ----------------------------

    def test_no_package_is_installed_from_a_moving_repository(self):
        cf = self._read("anisette", "Containerfile")
        self.assertNotRegex(cf, r"\b(micro)?dnf\b[^\n]*install", "the runtime installs from Fedora's repositories")
        for m in re.finditer(r"apt-get install[^\n]*", cf):
            self.assertRegex(m.group(0), r"--download-only|--no-download",
                             f"apt installs without the lock check: {m.group(0)}")
        self.assertLess(cf.index("--download-only"), cf.index("sha256sum -c --strict --quiet /tmp/debs.sha256"))
        self.assertLess(cf.index("sha256sum -c --strict --quiet /tmp/debs.sha256"), cf.index("--no-download"))
        self.assertIn("cmp /tmp/debs.got /tmp/debs.want", cf, "extra or missing .debs would go unnoticed")
        self.assertIn("! grep -q deb.debian.org /etc/apt/sources.list.d/debian.sources", cf)

    def test_the_debian_snapshot_is_frozen(self):
        cf = self._read("anisette", "Containerfile")
        snap = re.search(r"^ARG DEBIAN_SNAPSHOT=(\d{8}T\d{6}Z)$", cf, re.M)
        self.assertIsNotNone(snap)
        self.assertIn("http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}", cf)
        self.assertIn("http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}", cf)
        lock = self._read("anisette", "builder-debs.lock")
        self.assertIn(snap.group(1), lock, "the lock was made from another snapshot")
        rows = [l for l in lock.splitlines() if l and not l.startswith("#")]
        self.assertTrue(rows)
        for row in rows:
            self.assertRegex(row, r"^[0-9a-f]{64}  [A-Za-z0-9.+~_%:-]+\.deb$")

    def test_every_rpm_is_hash_pinned_and_signature_checked(self):
        cf = self._read("anisette", "Containerfile")
        key = re.search(r"^ARG FEDORA_KEY_ID=([0-9a-f]{8})$", cf, re.M).group(1)
        rows = [l for l in self._read("anisette", "runtime-rpms.lock").splitlines()
                if l and not l.startswith("#")]
        self.assertGreater(len(rows), 100)
        for row in rows:
            self.assertRegex(row, r"^[0-9a-f]{64}  https://kojipkgs\.fedoraproject\.org/packages/"
                             r"[^/\s]+/[^/\s]+/[^/\s]+/data/signed/" + key + r"/[a-z0-9_]+/[^/\s]+\.rpm$")
        self.assertFalse(any("/openh264-" in r for r in rows), "Koji does not serve openh264")
        self.assertIn("sha256sum -c --strict --quiet /tmp/rpms.sha256", cf)
        self.assertIn("rpmkeys --checksig --define '_pkgverify_level all' *.rpm", cf)
        self.assertIn("! grep -v ': digests signatures OK$' /tmp/rpms.sig", cf)
        self.assertIn('|| { echo "cannot fetch $url"; exit 1; }', cf, "a failed download is not fatal")
        self.assertLess(cf.index("rpmkeys --checksig"), cf.index("rpm -Uvh"))

    def test_the_pin_tool_refuses_a_redirect(self):
        """Koji answers a build it may not serve with a redirect to a web page; pinning that
        page's hash would make the lock meaningless."""
        import http.server
        import importlib.util
        import threading

        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/page")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            spec = importlib.util.spec_from_file_location(
                "pin_tool", os.path.join(self.ROOT, "tools", "pin-anisette-packages.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            with self.assertRaises(SystemExit):
                mod.sha256_url(f"http://127.0.0.1:{srv.server_port}/x.rpm")
        finally:
            srv.shutdown()

    # --- the image tag names Pear's recipe ---------------------------------------

    RECIPE_FILES = ("Containerfile", "entrypoint.sh", "fetch-coreadi.py", "coreadi.sha256",
                    "microsoft-root-ca-2011.pem", "builder-debs.lock", "runtime-rpms.lock",
                    "loader/Cargo.toml", "loader/Cargo.lock", "loader/src/main.rs")

    def _recipe_id(self):
        """What anisette/recipe-id.sh prints: sha256 of the sha256sum lines, first 12 digits."""
        lines = ""
        for name in self.RECIPE_FILES:
            with open(os.path.join(self.ROOT, "anisette", name), "rb") as fh:
                lines += f"{hashlib.sha256(fh.read()).hexdigest()}  {name}\n"
        return hashlib.sha256(lines.encode()).hexdigest()[:12]

    def test_the_unit_runs_the_image_with_the_current_recipe(self):
        script = subprocess.run([os.path.join(self.ROOT, "anisette", "recipe-id.sh")],
                                capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(script, self._recipe_id())
        self.assertIn(f"localhost/pear-passwords-anisette:{self._rev()}-{script}\n",
                      self._read("systemd", "pear-passwords-anisette.service"),
                      "the unit runs an image built from another recipe")

    def test_every_file_the_image_copies_is_in_the_recipe(self):
        """A file COPY'd into the image but left out of recipe-id.sh could change unnoticed."""
        cf = self._read("anisette", "Containerfile")
        copied = set()
        for line in cf.splitlines():
            if line.startswith("COPY ") and "--from=" not in line:
                copied.update(line.split()[1:-1])
        for name in copied:
            name = name.rstrip("/")
            self.assertTrue(any(f == name or f.startswith(name + "/") for f in self.RECIPE_FILES),
                            f"{name} is copied into the image but not part of the recipe id")
        self.assertIn('sha256sum Containerfile entrypoint.sh fetch-coreadi.py coreadi.sha256',
                      self._read("anisette", "recipe-id.sh"))

    def test_the_installer_reuses_an_image_only_with_the_same_recipe(self):
        body = self._read("install.sh")
        self.assertIn('anisette_recipe="$("$here/anisette/recipe-id.sh")"', body)
        self.assertIn('anisette_image="localhost/pear-passwords-anisette:$anisette_rev-$anisette_recipe"',
                      body)
        self.assertIn('= "$anisette_rev $anisette_recipe" ]', body)
        self.assertIn("systemctl --user try-restart pear-passwords-anisette.service", body)

    def test_the_installer_builds_before_enabling_the_unit(self):
        body = self._read("install.sh")
        self.assertLess(body.index("anisette/build.sh"),
                        body.index("enable --now pear-passwords-anisette.service"),
                        "the unit is enabled before the image it runs exists")

    def test_the_identity_is_pinned_so_restarts_keep_it(self):
        """CoreADI derives the device id from the MAC address and host name, among others; a
        container gets fresh ones on every start unless the unit fixes them, and Apple would
        then see a new device (and ask for a code again) after every restart."""
        unit = self._read("systemd", "pear-passwords-anisette.service")
        self.assertIn("--hostname %m ", unit)
        self.assertRegex(unit, r"--network pasta:--ns-mac-addr,([0-9a-f]{2}:){5}[0-9a-f]{2} ")
        self.assertIn("-v pear-passwords-anisette:/home/pear/data", unit)
        self.assertIn("-p 127.0.0.1:6969:6969", unit)

    # --- the DLL is gated at startup, not merely recorded ------------------------

    def _entrypoint_harness(self, tmp, fetched, preexisting=None, args=()):
        """Run anisette/entrypoint.sh with the Store fetch and Wine stubbed out.

        DATA and DIGESTS are hardcoded in the real script, so that nothing outside it can point
        the gate at another directory; they have to be rewritten to exercise it. Each swap is
        asserted to apply: if the script changes shape this fails loudly rather than testing
        nothing."""
        data = os.path.join(tmp, "data")
        digests = os.path.join(tmp, "digests")
        script = os.path.join(tmp, "entrypoint.sh")
        with open(digests, "w") as fh:
            fh.write("# comment the checker must skip\n\n")
            fh.write("0" * 64 + "  AppleInc.iCloud_15.10.39.0_x64.msix\n")
            fh.write(hashlib.sha256(b"REAL-DLL").hexdigest() + "  CoreADI64.dll\n")
        body = self._read("anisette", "entrypoint.sh")
        swaps = [
            ("DATA=/home/pear/data", "DATA=%s" % data),
            ("DIGESTS=/opt/pear/coreadi.sha256", "DIGESTS=%s" % digests),
            ('python3 -I /opt/pear/fetch-coreadi.py "$DLLDIR"',
             'printf "%s" "$FAKE_DLL" > "$DLLDIR/CoreADI64.dll"'),
            ("    wine wineboot --init\n", "    :\n"),
            ("    wineserver --wait\n", "    :\n"),
            ("exec wine /opt/pear/pear-coreadi.exe", "echo STARTED; exit 0; :"),
        ]
        for old, repl in swaps:
            self.assertIn(old, body, "entrypoint.sh no longer contains %r" % old)
            body = body.replace(old, repl)
        with open(script, "w") as fh:
            fh.write(body)
        if preexisting is not None:
            os.makedirs(os.path.join(data, "coreadi"), exist_ok=True)
            with open(os.path.join(data, "coreadi", "CoreADI64.dll"), "wb") as fh:
                fh.write(preexisting)
        env = dict(os.environ, FAKE_DLL=fetched, HOME=tmp,
                   WINEPREFIX=os.path.join(data, "prefix"))
        run = subprocess.run(["/bin/sh", script, *args], env=env, capture_output=True, text=True)
        return run, os.path.join(data, "coreadi", "CoreADI64.dll")

    def test_the_matching_dll_starts_the_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, dll = self._entrypoint_harness(tmp, "REAL-DLL")
            self.assertEqual(0, run.returncode, run.stderr)
            self.assertIn("STARTED", run.stdout)
            self.assertTrue(os.path.exists(dll))

    def test_a_substituted_dll_stops_the_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._entrypoint_harness(tmp, "TAMPERED")
            self.assertNotEqual(0, run.returncode, "a substituted DLL still started the server")
            self.assertNotIn("STARTED", run.stdout)
            self.assertIn("REFUSING TO START", run.stderr)

    def test_a_dll_already_in_the_volume_is_checked_too(self):
        """The volume outlives the image and is writable, so an earlier start is not evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._entrypoint_harness(tmp, "REAL-DLL", preexisting=b"SWAPPED-LATER")
            self.assertNotEqual(0, run.returncode, "a swapped DLL in the volume still started")
            self.assertIn("REFUSING TO START", run.stderr)

    def test_the_gate_takes_no_arguments(self):
        """Arguments could point the loader at another DLL than the one the gate checked."""
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._entrypoint_harness(tmp, "REAL-DLL", args=("--dll", "/tmp/x.dll"))
            self.assertNotEqual(0, run.returncode)
            self.assertNotIn("STARTED", run.stdout)

    def test_the_container_runs_the_gate_and_not_the_loader_directly(self):
        cf = self._read("anisette", "Containerfile")
        self.assertRegex(cf, r'ENTRYPOINT \[ "/opt/pear/entrypoint\.sh" \]',
                         "the image starts the loader directly, bypassing the digest gate")
        self.assertIn("COPY entrypoint.sh fetch-coreadi.py coreadi.sha256 microsoft-root-ca-2011.pem /opt/pear/", cf)
        self.assertIn("chown -R root:root /opt/pear", cf)
        self.assertIn("chmod 0444 /opt/pear/coreadi.sha256 /opt/pear/microsoft-root-ca-2011.pem", cf)
        self.assertIn("USER pear", cf)

    # --- the Store fetch refuses anything but the reviewed bytes ------------------

    def _fetcher(self):
        import importlib.util
        path = os.path.join(self.ROOT, "anisette", "fetch-coreadi.py")
        spec = importlib.util.spec_from_file_location("fetch_coreadi_under_test", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _run_fetch(self, member_bytes, package_digest_ok=True):
        import base64
        import io
        import zipfile
        fetch = self._fetcher()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(fetch.MEMBER, member_bytes)
        package = buf.getvalue()
        sha1 = base64.b64encode(hashlib.sha1(package).digest()).decode()
        moniker = "AppleInc.iCloud_1.0.0.0_x64__publisher"
        fetch.PACKAGES = {moniker: sha1}
        pinned = {fetch.package_name(moniker): hashlib.sha256(package).hexdigest()
                  if package_digest_ok else "0" * 64,
                  fetch.DLL_NAME: hashlib.sha256(b"REAL-DLL").hexdigest()}
        fetch.digests = lambda: pinned
        fetch.category_id = lambda: "category"
        fetch.cookie = lambda: "cookie"
        fetch.update_identity = lambda cookie, category: (moniker, "update", "1")
        fetch.package_url = lambda update, revision, sha1: "http://tlu.dl.delivery.mp.microsoft.com/x"

        def download(url, path):
            with open(path, "wb") as fh:
                fh.write(package)
            return sha1, hashlib.sha256(package).hexdigest()
        fetch.download = download
        with tempfile.TemporaryDirectory() as out:
            argv = sys.argv
            sys.argv = ["fetch-coreadi.py", out]
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    fetch.main()
                code = 0
            except SystemExit as e:
                code = e.code
            finally:
                sys.argv = argv
            return code, os.listdir(out)

    def test_the_fetch_installs_only_the_pinned_dll(self):
        code, files = self._run_fetch(b"REAL-DLL")
        self.assertEqual(0, code)
        self.assertEqual(["CoreADI64.dll"], files, "anything but the one DLL was left behind")

    def test_the_fetch_refuses_a_package_with_another_digest(self):
        code, files = self._run_fetch(b"REAL-DLL", package_digest_ok=False)
        self.assertNotEqual(0, code)
        self.assertEqual([], files, "a package that does not match still installed something")

    def test_the_fetch_refuses_a_dll_with_another_digest(self):
        code, files = self._run_fetch(b"TAMPERED")
        self.assertNotEqual(0, code)
        self.assertEqual([], files, "a DLL that does not match was installed")

    def test_the_fetch_takes_the_newest_pinned_package_the_store_lists(self):
        fetch = self._fetcher()
        fetch.pause = lambda s: None
        old, new = list(fetch.PACKAGES)[::-1]
        both = {old: ("u-old", "1"), new: ("u-new", "2"), "AppleInc.iCloud_99.0.0.0_x64__x": ("u", "9")}
        fetch.sync = lambda c, k: both
        self.assertEqual((new, "u-new", "2"), fetch.update_identity("c", "k"))
        fetch.sync = lambda c, k: {old: ("u-old", "1")}
        self.assertEqual((old, "u-old", "1"), fetch.update_identity("c", "k"))

    def test_a_sync_without_a_pinned_package_is_retried_then_refused(self):
        """During a rollout the Store's servers disagree; an unpinned version is never taken."""
        fetch = self._fetcher()
        fetch.pause = lambda s: None
        old = list(fetch.PACKAGES)[-1]
        answers = [{}, {"AppleInc.iCloud_99.0.0.0_x64__x": ("u", "9")}, {old: ("u-old", "1")}]
        fetch.sync = lambda c, k: answers.pop(0)
        self.assertEqual((old, "u-old", "1"), fetch.update_identity("c", "k"))
        calls = []
        fetch.sync = lambda c, k: calls.append(1) or {"AppleInc.iCloud_99.0.0.0_x64__x": ("u", "9")}
        err = self._expect_die(fetch.update_identity, "c", "k")
        self.assertEqual(fetch.SYNC_TRIES, len(calls))
        self.assertIn("offers none of", err)
        self.assertIn("99.0.0.0", err)

    def test_every_pinned_package_has_its_digest_recorded(self):
        fetch = self._fetcher()
        recorded = fetch.digests()
        for moniker, sha1 in fetch.PACKAGES.items():
            self.assertRegex(recorded.get(fetch.package_name(moniker), ""), r"^[0-9a-f]{64}$", moniker)
            self.assertEqual(28, len(sha1), moniker)
        self.assertEqual(len(fetch.PACKAGES) + 1, len(recorded),
                         "coreadi.sha256 lists a package fetch-coreadi.py does not pin")

    def _serve(self, body: bytes, length=None, chunked_delay=0.0):
        import http.server
        import threading
        import time as _time

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                if length is not False:
                    self.send_header("Content-Length", str(len(body) if length is None else length))
                self.end_headers()
                for i in range(0, len(body), 1 << 16):
                    try:
                        self.wfile.write(body[i:i + (1 << 16)])
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    if chunked_delay:
                        _time.sleep(chunked_delay)

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}/"

    def _expect_die(self, fn, *args):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                fn(*args)
        return err.getvalue()

    def test_an_oversized_store_reply_is_refused(self):
        fetch = self._fetcher()
        fetch.MAX_REPLY = 1000
        url = self._serve(b"x" * 5000)
        self.assertIn("larger than", self._expect_die(fetch.request, url))
        self.assertEqual(b"x" * 900, fetch.request(self._serve(b"x" * 900)))

    def test_an_oversized_package_is_refused_while_downloading(self):
        """Content-Length can lie or be absent, so the running total is what counts."""
        fetch = self._fetcher()
        fetch.MAX_PACKAGE = 200_000
        url = self._serve(b"p" * 600_000, length=100_000 + 500_000)
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "pkg")
            self.assertIn("more than", self._expect_die(fetch.download, url, out))
            fetch.MAX_PACKAGE = 300_000
            url2 = self._serve(b"p" * 600_000, length=False)  # no header: read until close
            self.assertIn("passed", self._expect_die(fetch.download, url2, out))
            self.assertLessEqual(os.path.getsize(out), 300_000 + (1 << 20))

    def test_the_whole_fetch_has_a_deadline(self):
        import time as _time
        fetch = self._fetcher()
        fetch.DEADLINE = _time.monotonic() - 1
        self.assertIn("longer than", self._expect_die(fetch.request, self._serve(b"ok")))
        fetch.DEADLINE = _time.monotonic() + 0.5
        url = self._serve(b"p" * (1 << 21), chunked_delay=0.1)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("longer than", self._expect_die(fetch.download, url, os.path.join(tmp, "p")))

    # --- attacks on the fetch's bounds: drip, stall, redirect chains, oversize bodies ----

    def _raw_server(self, respond):
        """A TCP server whose handler gets the connection and writes whatever it likes; it
        returns how many body bytes it managed to send, so a test can tell what the client took."""
        import socket
        import threading
        sent = []
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(8)

        def serve():
            while True:
                try:
                    conn, _ = lsock.accept()
                except OSError:
                    return
                def one(conn=conn):
                    conn.settimeout(30)
                    try:
                        conn.recv(65536)
                        sent.append(respond(conn))
                    except OSError:
                        pass
                    finally:
                        conn.close()
                threading.Thread(target=one, daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(lsock.close)
        return f"http://127.0.0.1:{lsock.getsockname()[1]}/", sent

    def _timed_die(self, fn, *args):
        import time as _time
        t = _time.monotonic()
        err = self._expect_die(fn, *args)
        return err, _time.monotonic() - t

    def _arm(self, fetch, seconds):
        import signal as _signal
        import time as _time
        fetch.DEADLINE = _time.monotonic() + seconds
        old = _signal.getsignal(_signal.SIGALRM)
        fetch.arm_deadline()
        self.addCleanup(_signal.signal, _signal.SIGALRM, old)
        self.addCleanup(_signal.setitimer, _signal.ITIMER_REAL, 0)

    @staticmethod
    def _drip(conn, head=b"HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n"):
        import time as _time
        conn.sendall(head)
        for _ in range(200):  # 10 s, then close: an unbounded fetch fails instead of hanging
            conn.sendall(b"x")
            _time.sleep(0.05)

    def test_a_dripped_reply_cannot_outlast_the_deadline(self):
        """One byte every 50 ms never trips a 60 s socket timeout; the deadline has to."""
        fetch = self._fetcher()
        url, _ = self._raw_server(self._drip)
        fetch.DEADLINE = __import__("time").monotonic() + 1
        err, took = self._timed_die(fetch.request, url)
        self.assertIn("longer than", err)
        self.assertLess(took, 3)
        fetch.DEADLINE = __import__("time").monotonic() + 1
        with tempfile.TemporaryDirectory() as tmp:
            err, took = self._timed_die(fetch.download, url, os.path.join(tmp, "p"))
        self.assertIn("longer than", err)
        self.assertLess(took, 3)

    def test_dripped_headers_and_a_silent_server_hit_the_timer(self):
        """Headers dripped a byte at a time, or a server that sends nothing at all: the reads
        never return to the loop, so only the end-to-end timer can stop them."""
        import time as _time

        def drip_headers(conn):
            for b in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"y" * 200:
                conn.sendall(bytes([b]))
                _time.sleep(0.05)

        def silent(conn):
            _time.sleep(10)

        for respond in (drip_headers, silent):
            fetch = self._fetcher()
            url, _ = self._raw_server(respond)
            self._arm(fetch, 1)
            err, took = self._timed_die(fetch.request, url)
            self.assertIn("longer than", err, respond.__name__)
            self.assertLess(took, 3, respond.__name__)

    def test_a_redirect_is_refused_with_its_body_unread(self):
        """urllib's default handler reads each intermediate body whole. The fetch refuses the
        first redirect and never reads its body, however large."""
        def redirect(conn):
            conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /next\r\n"
                         b"Content-Length: 1000000000\r\n\r\n")
            n = 0
            try:
                while n < 64 << 20:
                    conn.sendall(b"z" * 65536)
                    n += 65536
            except OSError:
                pass
            return n

        fetch = self._fetcher()
        fetch.MAX_REPLY = 1000
        url, sent = self._raw_server(redirect)
        err, took = self._timed_die(fetch.request, url)
        self.assertIn("redirected", err)
        with tempfile.TemporaryDirectory() as tmp:
            err2, _ = self._timed_die(fetch.download, url, os.path.join(tmp, "p"))
        self.assertIn("redirected", err2)
        __import__("time").sleep(0.5)
        self.assertEqual(2, len(sent))
        # What left the server is only what the kernel's socket buffers held, never the body.
        self.assertTrue(all(n < (8 << 20) for n in sent), sent)

    def test_an_oversized_reply_without_a_length_is_refused(self):
        def flood(conn):
            conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            n = 0
            try:
                while True:
                    conn.sendall(b"o" * 65536)
                    n += 65536
            except OSError:
                return n

        fetch = self._fetcher()
        fetch.MAX_REPLY = 100_000
        url, sent = self._raw_server(flood)
        self.assertIn("larger than", self._expect_die(fetch.request, url))

    def test_the_fetch_arms_the_timer_and_runs_under_timeout(self):
        body = self._read("anisette", "fetch-coreadi.py")
        main = body[body.index("def main("):]
        self.assertLess(main.index("arm_deadline()"), main.index("cookie()"))
        self.assertIn("signal.setitimer(signal.ITIMER_REAL, 0)", main)
        self.assertIn('timeout -k 10 1860 python3 -I /opt/pear/fetch-coreadi.py "$DLLDIR"',
                      self._read("anisette", "entrypoint.sh"))
        self.assertNotIn("urlopen", body)

    def test_a_killed_fetch_leaves_no_staging_behind(self):
        fetch = self._fetcher()
        with tempfile.TemporaryDirectory() as out:
            os.mkdir(os.path.join(out, fetch.STAGING + "abc"))
            with open(os.path.join(out, fetch.STAGING + "abc", "pkg"), "wb") as fh:
                fh.write(b"partial")
            fetch.digests = lambda: (_ for _ in ()).throw(SystemExit(7))
            argv = sys.argv
            try:
                sys.argv = ["fetch-coreadi.py", out]
                with self.assertRaises(SystemExit):
                    fetch.main()
            finally:
                sys.argv = argv
                import signal as _signal
                _signal.setitimer(_signal.ITIMER_REAL, 0)
            self.assertEqual([], os.listdir(out))

    def test_the_store_host_trusts_only_microsofts_root(self):
        body = self._read("anisette", "fetch-coreadi.py")
        self.assertIn('FE3_TLS = ssl.create_default_context(cafile=os.path.join(HERE, '
                      '"microsoft-root-ca-2011.pem"))', body)
        self.assertIn("tls=FE3_TLS", body)
        pem = self._read("anisette", "microsoft-root-ca-2011.pem")
        der = base64_der(pem)
        self.assertEqual("847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",
                         hashlib.sha256(der).hexdigest(),
                         "microsoft-root-ca-2011.pem is not Microsoft Root Certificate Authority 2011")

    def test_build_output_is_not_shown_as_an_error(self):
        """podman writes build progress to stderr. 2.0's window never runs the build, so none
        of it can be painted as an error there."""
        qml = self._read("app", "shell.qml")
        self.assertNotIn("setupError", qml, "the window shows installer output again")
        self.assertNotRegex(qml, r"onRead: function \(line\) \{ if \(line\.trim\(\)\) root\.setupError",
                            "a single stderr line still becomes an error")


def base64_der(pem: str) -> bytes:
    import base64
    body = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
    return base64.b64decode(body)


if __name__ == "__main__":
    unittest.main()
