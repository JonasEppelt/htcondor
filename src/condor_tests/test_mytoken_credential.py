#!/usr/bin/env pytest

import htcondor2

import logging
import json
import os
import tempfile
import threading
import time
import importlib.util
from http.server import BaseHTTPRequestHandler, HTTPServer
from getpass import getuser
from pathlib import Path

import urllib3

from ornithology import *


logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)


# ---------------------------------------------------------------------------
# Unit-style test for MytokenCredmon.refresh_access_token() against a stubbed
# mytoken server. This does not require a running condor; it exercises the
# credmon logic (request building, .use writing, token_update persistence,
# invalid-token deletion) directly.
# ---------------------------------------------------------------------------

class StubMytokenHandler(BaseHTTPRequestHandler):
    """Minimal stub of a mytoken server's /api/v0/token/access endpoint."""

    def log_message(self, format, *args):  # silence default stderr noise
        pass

    def do_POST(self):
        if self.path != "/api/v0/token/access":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'{"error": "not found"}')
            return
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        # The stub decides what to return based on the mytoken it receives.
        mt = body.get("mytoken", "")
        if mt == "rotate-me":
            resp = {
                "access_token": "rotated-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "token_update": {"mytoken": "rotated-mt-jwt"},
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode())
        elif mt == "dead-token":
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "invalid_grant", "error_description": "revoked"}')
        elif mt == "server-error":
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "internal"}')
        else:
            resp = {
                "access_token": "stub-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
            # Echo back scope/audience if provided (handle weakening).
            if "scope" in body:
                resp["scope"] = body["scope"]
            if "audience" in body:
                resp["audience"] = body["audience"]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode())


def start_stub_server():
    server = HTTPServer(("127.0.0.1", 0), StubMytokenHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def load_credmon_module(cred_dir):
    """Load MytokenCredmon.py (and its TopFileCredmon base class) directly
    from source so the test does not depend on the modules being installed
    in libexec."""
    monitors_dir = Path(__file__).resolve().parents[2] / "src" / "condor_credd" / \
                   "condor_credmon_oauth" / "credmon" / "CredentialMonitors"

    import sys, types
    if "credmon" not in sys.modules:
        pkg = types.ModuleType("credmon")
        pkg.__path__ = []
        sys.modules["credmon"] = pkg
    if "credmon.utils" not in sys.modules:
        utils = types.ModuleType("credmon.utils")

        def atomic_rename(tmp_file, target_file, mode=0o600):
            os.chmod(tmp_file, mode)
            os.rename(tmp_file, target_file)

        def is_claimed_by_other_credmon(provider_name, own_credmon_name):
            return False

        utils.atomic_rename = atomic_rename
        utils.is_claimed_by_other_credmon = is_claimed_by_other_credmon
        sys.modules["credmon.utils"] = utils
    if "credmon.CredentialMonitors" not in sys.modules:
        sub = types.ModuleType("credmon.CredentialMonitors")
        sub.__path__ = []
        sys.modules["credmon.CredentialMonitors"] = sub
    # AbstractCredentialMonitor stand-in
    abm = types.ModuleType("credmon.CredentialMonitors.AbstractCredentialMonitor")

    class AbstractCredentialMonitor:
        def __init__(self, cred_dir, args=None, **kw):
            self.cred_dir = cred_dir
            self.log = logging.getLogger("MytokenCredmon")
    abm.AbstractCredentialMonitor = AbstractCredentialMonitor
    sys.modules["credmon.CredentialMonitors.AbstractCredentialMonitor"] = abm

    def load(name):
        spec = importlib.util.spec_from_file_location(
            "credmon.CredentialMonitors." + name, monitors_dir / (name + ".py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["credmon.CredentialMonitors." + name] = mod
        spec.loader.exec_module(mod)
        return mod

    # Load the shared base class first so MytokenCredmon's import of it
    # resolves from sys.modules.
    load("TopFileCredmon")
    return load("MytokenCredmon")


class TestMytokenCredmonUnit:

    def setup_method(self):
        self.server, self.port = start_stub_server()
        self.server_url = f"https://127.0.0.1:{self.port}"
        # We point the credmon at an https URL, but our stub speaks plain http.
        # Patch request_url to bypass TLS and the https-only guard by talking
        # directly to the stub via urllib over http. Non-200 replies are
        # converted into urllib3.exceptions.HTTPError, mimicking the real
        # mytokenhost pool class.
        self.tmpdir = tempfile.mkdtemp()
        self.user = getuser()
        self.user_dir = os.path.join(self.tmpdir, self.user)
        os.makedirs(self.user_dir, exist_ok=True)
        self.mod = load_credmon_module(self.tmpdir)

        # Build a credmon instance without going through __init__ (which calls
        # setup_logging / get_cred_dir and needs htcondor config). We bypass
        # by constructing via __new__ and setting attributes manually.
        self.credmon = self.mod.MytokenCredmon.__new__(self.mod.MytokenCredmon)
        self.credmon.cred_dir = self.tmpdir
        self.credmon.log = logging.getLogger("MytokenCredmon")
        self.credmon.providers = {"*"}
        self.credmon.allow_special_chars = False
        self.credmon.tokenhosts = {}

        # Monkey-patch request_url to hit the plain-http stub.
        def fake_request_url(url, method, body, headers, fields):
            import urllib.request
            import urllib.error
            # The credmon builds an https URL; our stub speaks plain http on
            # the same host:port, so just swap the scheme.
            http_url = "http://" + url[len("https://"):]
            req = urllib.request.Request(http_url, data=body, headers=headers, method=method)

            class Resp:
                def __init__(self, status, data):
                    self.status = status
                    self.data = data

            def send_once():
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return Resp(r.status, r.read())
                except urllib.error.HTTPError as e:
                    errdata = e.read().decode()
                    errmsg = "HTTP %d" % e.code
                    try:
                        parsed = json.loads(errdata)
                        if "error" in parsed:
                            errmsg = parsed["error"]
                            if "error_description" in parsed:
                                errmsg += ": " + parsed["error_description"]
                    except Exception:
                        pass
                    raise urllib3.exceptions.HTTPError(errmsg)

            return send_once()
        self.credmon.request_url = fake_request_url

    def teardown_method(self):
        self.server.shutdown()
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_top(self, token_name, mytoken, scope=None, audience=None):
        top = {
            "mytoken": mytoken,
            "oidc_issuer": "https://op.example.org",
            "mytoken_server": self.server_url,
        }
        if scope:
            top["scopes"] = scope
        if audience:
            top["audience"] = audience
        path = os.path.join(self.user_dir, token_name + ".top")
        with open(path, "w") as f:
            json.dump(top, f)
        return path

    def test_refresh_writes_use_file(self):
        self._write_top("myservice", "alive-token")
        ok = self.credmon.refresh_access_token(self.user, "myservice")
        assert ok
        use_path = os.path.join(self.user_dir, "myservice.use")
        assert os.path.exists(use_path)
        assert "stub-access-token" in open(use_path).read()

    def test_refresh_with_scope_audience_passes_them(self):
        # Handle weakening: scope/audience in .top are forwarded to the AT endpoint.
        self._write_top("myservice_read", "alive-token",
                        scope="read:/public", audience="https://datastore.example.edu")
        ok = self.credmon.refresh_access_token(self.user, "myservice_read")
        assert ok
        assert os.path.exists(os.path.join(self.user_dir, "myservice_read.use"))

    def test_rotation_persists_new_mytoken(self):
        top_path = self._write_top("rot", "rotate-me")
        ok = self.credmon.refresh_access_token(self.user, "rot")
        assert ok
        # The .use file should have the rotated access token.
        assert "rotated-access-token" in open(os.path.join(self.user_dir, "rot.use")).read()
        # The .top file should now contain the rotated mytoken.
        new_top = json.load(open(top_path))
        assert new_top["mytoken"] == "rotated-mt-jwt"
        # Other metadata preserved.
        assert new_top["oidc_issuer"] == "https://op.example.org"

    def test_invalid_token_deletes_files(self):
        self._write_top("dead", "dead-token")
        # Pre-create a stale .use so we can confirm it is removed too.
        open(os.path.join(self.user_dir, "dead.use"), "w").write("stale\n")
        ok = self.credmon.refresh_access_token(self.user, "dead")
        assert not ok
        assert not os.path.exists(os.path.join(self.user_dir, "dead.top"))
        assert not os.path.exists(os.path.join(self.user_dir, "dead.use"))

    def test_server_error_does_not_delete(self):
        top_path = self._write_top("boom", "server-error")
        ok = self.credmon.refresh_access_token(self.user, "boom")
        assert not ok
        # A 500 is transient; the .top must survive so we retry next cycle.
        assert os.path.exists(top_path)

    def test_should_renew_missing_use(self):
        self._write_top("fresh", "alive-token")
        assert self.credmon.should_renew(self.user, "fresh") is True

    def test_should_renew_fresh_use(self):
        self._write_top("fresh", "alive-token")
        open(os.path.join(self.user_dir, "fresh.use"), "w").write("tok\n")
        assert self.credmon.should_renew(self.user, "fresh") is False

    def test_should_renew_top_newer_than_use(self):
        # Create the .use file first, then the .top file afterwards so that
        # getctime(.top) > getctime(.use), which should trigger a renewal.
        use_path = os.path.join(self.user_dir, "fresh.use")
        open(use_path, "w").write("tok\n")
        # Ensure the .top file's ctime is strictly newer than the .use file's.
        time.sleep(1.1)
        self._write_top("fresh", "alive-token")
        assert self.credmon.should_renew(self.user, "fresh") is True


# ---------------------------------------------------------------------------
# Integration test mirroring test_vault_credential.py: verifies that
# condor_store_cred add-oauth stores a mytoken credential as a .top file and
# that TRUSTED_MYTOKEN_HOSTS rejects untrusted servers.
# ---------------------------------------------------------------------------

@action
def local_dir(test_dir):
    return test_dir / "condor"


@action
def the_condor(local_dir):
    with Condor(
        local_dir=local_dir,
        raw_config="""
            SEC_CREDENTIAL_DIRECTORY_OAUTH      = $(LOCAL_DIR)/oauth.d
            DAEMON_LIST                         = $(DAEMON_LIST),CREDD
            TRUSTED_MYTOKEN_HOSTS               = trusted.example.edu
        """,
    ) as the_condor:
        yield the_condor


@action
def trusted_mytoken_file(test_dir):
    token_file = test_dir / "the_trusted_mytoken"
    token_file.write_text(json.dumps({
        "mytoken": "fake-jwt",
        "oidc_issuer": "https://op.example.org",
        "mytoken_server": "https://trusted.example.edu",
    }))
    return token_file


@action
def untrusted_mytoken_file(test_dir):
    token_file = test_dir / "the_untrusted_mytoken"
    token_file.write_text(json.dumps({
        "mytoken": "fake-jwt",
        "oidc_issuer": "https://op.example.org",
        "mytoken_server": "https://untrusted.example.edu",
    }))
    return token_file


class TestMytokenCredential:

    def test_trusted_credential(self, local_dir, the_condor, trusted_mytoken_file):
        rv = the_condor.run_command(
            ['condor_store_cred', 'add-oauth', '-s', 'mytoken1',
             '-i', str(trusted_mytoken_file)],
        )
        logger.info(rv.stdout)
        logger.info(rv.stderr)
        assert rv.returncode == 0

        top_file = local_dir / "oauth.d" / getuser() / "mytoken1.top"
        assert trusted_mytoken_file.read_text() == top_file.read_text()

    def test_untrusted_credential(self, local_dir, the_condor, untrusted_mytoken_file):
        rv = the_condor.run_command(
            ['condor_store_cred', 'add-oauth', '-s', 'mytoken2',
             '-i', str(untrusted_mytoken_file)],
        )
        logger.info(rv.stdout)
        logger.info(rv.stderr)
        assert rv.returncode != 0
