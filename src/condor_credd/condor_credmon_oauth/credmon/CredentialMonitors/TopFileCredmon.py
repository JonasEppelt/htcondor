from credmon.CredentialMonitors.AbstractCredentialMonitor import (
    AbstractCredentialMonitor,
)
from credmon.utils import atomic_rename, is_claimed_by_other_credmon
import os
import time
import json
import glob
import tempfile
import ssl
import socket
import http.client
import re
import urllib3

try:
    import htcondor2 as htcondor
except ImportError:
    htcondor = None


# Shared HTTPS connection pool for a token-server host, possibly
# round-robin. The pool keeps using the same IP address of the host for
# up to 5 minutes. If a connection timeout occurs, the IP address that
# caused it is removed from consideration until 5 minutes have passed.
# Subclasses implement send() with the protocol-specific request.
class tokenhost:
    updatetime = 0
    ips = []
    pool = None
    host = ""
    port = 443
    log = None
    capath = ""
    cafile = ""

    def __init__(self, parsedurl, log, capath, cafile):
        self.host = parsedurl.host
        self.port = parsedurl.port if parsedurl.port else 443
        self.log = log
        self.capath = capath
        self.cafile = cafile

    def getips(self):
        info = socket.getaddrinfo(self.host, 0, 0, 0, socket.IPPROTO_TCP)

        self.ips = []
        # Use only IPv4 addresses if there are any
        for tuple in info:
            if tuple[0] == socket.AF_INET:
                self.ips.append(tuple[4][0])
        if len(self.ips) == 0:
            # Otherwise use the IPv6 addresses
            for tuple in info:
                if tuple[0] == socket.AF_INET6:
                    self.ips.append(tuple[4][0])
        if len(self.ips) == 0:
            raise RuntimeError("no ip address found for %s" % self.host)

    def newpool(self):
        if self.pool != None:
            self.pool.close()
        self.pool = urllib3.HTTPSConnectionPool(
            self.ips[0],
            timeout=urllib3.util.Timeout(connect=2, read=10),
            assert_hostname=self.host,
            port=self.port,
            ca_cert_dir=self.capath,
            ca_certs=self.cafile,
        )

    def send(self, method, path, body, headers, fields):
        raise NotImplementedError

    def request(self, method, path, body, headers, fields=None):
        now = time.time()
        if (now - self.updatetime) > (5 * 60):
            self.updatetime = now
            self.getips()
            self.newpool()
        while len(self.ips) > 0:
            try:
                resp = self.send(method, path, body, headers, fields)
            except urllib3.exceptions.MaxRetryError as e:
                if type(e.reason) != urllib3.exceptions.ConnectTimeoutError:
                    raise e
                if len(self.ips) == 1:
                    raise e
                self.log.info(
                    "Connection timeout on %s ip %s, trying %s",
                    self.host,
                    self.ips[0],
                    self.ips[1],
                )
                del self.ips[0]
                self.newpool()
            else:
                return resp


# Vault/OpenBao uses GET requests with query fields and converts any
# non-200 reply into an exception carrying the server's error messages.
class vaulthost(tokenhost):
    def send(self, method, path, body, headers, fields):
        resp = self.pool.request("GET", path, headers=headers, fields=fields, retries=0)
        if resp.status != 200:
            jsondata = json.loads(resp.data.decode())
            errormsg = http.client.responses[resp.status] + ":"
            if "errors" in jsondata:
                for error in jsondata["errors"]:
                    errormsg += " " + error.encode("ascii", "ignore").decode("ascii")
            raise urllib3.exceptions.HTTPError(errormsg)
        return resp


# Mytoken servers use POST requests with a JSON body; any non-200 reply
# is converted into an exception carrying the server's error description.
class mytokenhost(tokenhost):
    def send(self, method, path, body, headers, fields):
        resp = self.pool.request(method, path, body=body, headers=headers, retries=0)
        if resp.status != 200:
            errormsg = 'HTTP %d' % resp.status
            try:
                errdata = json.loads(resp.data.decode())
                if 'error' in errdata:
                    errormsg = errdata['error']
                    if 'error_description' in errdata:
                        errormsg += ': ' + errdata['error_description']
            except Exception:
                pass
            raise urllib3.exceptions.HTTPError(errormsg)
        return resp


class TopFileCredmon(AbstractCredentialMonitor):
    """
    Base class for credential monitors that read a long-lived secret plus
    metadata from a '<token_name>.top' file and mint short-lived access
    tokens against a token server, storing them as '<token_name>.use'.

    Subclasses implement the protocol-specific hooks:
      request_url()          URL guards and connection pooling
      build_access_request() turn the .top contents into a token request
      extract_access_token() pull the access token from the response
      is_dead_error()        recognize errors meaning the secret is gone
      on_token_update()      persist token rotation, if the server does it
    """

    cafile = ssl.get_default_verify_paths().cafile
    capath = "/etc/grid-security/certificates"
    tokenhosts = {}

    def __init__(self, *args, **kw):
        if htcondor is not None:
            if (
                "AUTH_SSL_CLIENT_CAFILE" in htcondor.param
                and len(htcondor.param.get("AUTH_SSL_CLIENT_CAFILE", "").strip()) > 0
            ):
                self.cafile = htcondor.param["AUTH_SSL_CLIENT_CAFILE"]
            if (
                "AUTH_SSL_CLIENT_CADIR" in htcondor.param
                and len(htcondor.param.get("AUTH_SSL_CLIENT_CADIR", "").strip()) > 0
            ):
                self.capath = htcondor.param["AUTH_SSL_CLIENT_CADIR"]
        self.configure_extra()
        super(TopFileCredmon, self).__init__(*args, **kw)
        self.providers = kw.get("providers", set())
        self.allow_special_chars = False
        if htcondor is not None:
            self.allow_special_chars = (
                htcondor.param.get("CREDMON_ALLOW_SPECIAL_CHAR_NAMES", False) is True
            )

    def configure_extra(self):
        """Hook for subclass-specific configuration."""
        pass

    # --- protocol hooks ----------------------------------------------------

    def request_url(self, url, method, body, headers, fields):
        raise NotImplementedError

    def build_access_request(self, top_data, top_path, username, token_name):
        """Return (method, url, body, headers, fields) for minting an access
        token from the .top contents, or None after logging an error."""
        raise NotImplementedError

    def extract_access_token(self, resp_data, url):
        """Return the access token from the parsed JSON response, or None
        after logging an error."""
        raise NotImplementedError

    def is_dead_error(self, msg):
        """Return True if an error message means the long-lived secret in
        the .top file is no longer valid and should be deleted."""
        return False

    def on_token_update(self, resp_data, top_data, top_path, username, token_name):
        """Hook for persisting server-side token rotation."""
        pass

    # --- shared implementation ---------------------------------------------

    def get_minimum_seconds(self):
        if htcondor is not None and "CREDMON_OAUTH_TOKEN_MINIMUM" in htcondor.param:
            return int(htcondor.param["CREDMON_OAUTH_TOKEN_MINIMUM"])
        return 40 * 60

    def should_renew(self, username, token_name):
        access_token_path = os.path.join(self.cred_dir, username, token_name + ".use")
        top_path = os.path.join(self.cred_dir, username, token_name + ".top")

        # check if access token exists
        if not os.path.exists(access_token_path):
            return True

        # compute token refresh time
        if htcondor is not None and "CREDMON_OAUTH_TOKEN_REFRESH" in htcondor.param:
            refresh_seconds = int(htcondor.param["CREDMON_OAUTH_TOKEN_REFRESH"])
        else:
            refresh_seconds = self.get_minimum_seconds() * 0.5
        create_time = os.path.getctime(access_token_path)
        refresh_time = create_time + refresh_seconds

        # check if token is past its refresh time
        if time.time() > refresh_time:
            return True

        # check if top file is newer than access token
        if os.path.exists(top_path):
            top_time = os.path.getctime(top_path)
            if top_time > create_time:
                return True

        return False

    def load_top(self, top_path):
        try:
            with open(top_path, "r") as f:
                return json.load(f)
        except IOError as ie:
            self.log.warning("Could not open %s: %s", top_path, str(ie))
        except ValueError as ve:
            self.log.warning(
                "The file at %s is invalid; could not parse as JSON: %s",
                top_path,
                str(ve),
            )
        return None

    def write_use_file(self, username, token_name, access_token):
        # write data to tmp file
        (tmp_fd, tmp_access_token_path) = tempfile.mkstemp(dir=self.cred_dir)
        with os.fdopen(tmp_fd, "w") as f:
            f.write(access_token + "\n")

        # atomically move new file into place
        access_token_path = os.path.join(self.cred_dir, username, token_name + ".use")
        try:
            atomic_rename(tmp_access_token_path, access_token_path)
        except OSError as e:
            self.log.error(e)
            return False
        return True

    def refresh_access_token(self, username, token_name):
        # load the long-lived secret plus metadata from the .top file
        top_path = os.path.join(self.cred_dir, username, token_name + ".top")
        top_data = self.load_top(top_path)
        if top_data is None:
            return False

        request = self.build_access_request(top_data, top_path, username, token_name)
        if request is None:
            return False
        (method, url, body, headers, fields) = request

        # The access-token URL must be https, whichever token server it
        # points at; the per-credmon request_url guards check it again.
        if not url.startswith("https://"):
            self.log.error("access token url does not begin with https://")
            return False

        try:
            response = self.request_url(url, method, body, headers, fields)
        except Exception as e:
            msg = str(e)
            if self.is_dead_error(msg):
                # The long-lived secret is expired or revoked; delete it so
                # the next condor_submit re-bootstraps via the storer.
                self.log.error("Read of access token from %s failed: %s", url, msg)
                self.log.info(
                    "Deleting %s token for user %s because it is no longer valid",
                    token_name,
                    username,
                )
                self.delete_tokens(username, token_name)
            else:
                self.log.exception("Read of access token from %s failed: %s", url, msg)
            return False
        try:
            resp_data = json.loads(response.data.decode())
        except Exception as e:
            self.log.error("Could not parse json response from %s: %s", url, str(e))
            return False

        access_token = self.extract_access_token(resp_data, url)
        if not access_token:
            return False

        if not self.write_use_file(username, token_name, access_token):
            return False

        self.on_token_update(resp_data, top_data, top_path, username, token_name)
        return True

    def delete_tokens(self, username, token_name):
        exts = [".top", ".use"]
        base_path = os.path.join(self.cred_dir, username, token_name)

        success = True
        for ext in exts:
            if os.path.exists(base_path + ext):
                try:
                    os.unlink(base_path + ext)
                except OSError as e:
                    self.log.debug(
                        "Could not remove %s: %s", base_path + ext, e.strerror
                    )
                    success = False
            else:
                self.log.debug("Could not find %s", base_path + ext)
        return success

    def check_access_token(self, access_token_path):
        (basename, token_filename) = os.path.split(access_token_path)
        (cred_dir, username) = os.path.split(basename)
        token_name = os.path.splitext(token_filename)[0]  # strip extension

        # When handles are enabled, extract provider prefix for matching
        if not self.allow_special_chars:
            if token_name.endswith("_"):
                self.log.warning(
                    f"Skipping credential file with trailing underscore: {access_token_path}"
                )
                return
            provider_name = token_name.split("_", 1)[0]
        else:
            provider_name = token_name

        if provider_name in self.providers:  # any explicitly defined token can proceed
            pass
        elif self.providers and "*" not in self.providers:
            return
        elif htcondor:  # at this point, providers is [], ["*"], or ["*", ...]
            if provider_name == "scitokens":
                self.log.warning(
                    f'Ignoring "{token_name}" tokens (default local issuer token), {provider_name} must be set explicitly in `{self.credmon_name}_CREDMON_PROVIDER_NAMES`'
                )
                return
            elif (provider_name + "_CLIENT_ID") in htcondor.param:
                self.log.warning(
                    f'Ignoring "{token_name}" tokens (`{provider_name}_CLIENT_ID` exists), {provider_name} must be set explicitly in `{self.credmon_name}_CREDMON_PROVIDER_NAMES`'
                )
                return
            elif is_claimed_by_other_credmon(provider_name, self.credmon_name.lower()):
                self.log.warning(
                    f'Ignoring "{token_name}" tokens (matches another provider name)'
                )
                return
        elif provider_name == "scitokens":
            self.log.warning(
                f'Ignoring "{token_name}" tokens (default local issuer token)'
            )
            return

        if self.should_renew(username, token_name):
            self.log.info("Refreshing %s token for user %s", token_name, username)
            success = self.refresh_access_token(username, token_name)
            if success:
                self.log.info(
                    "Successfully refreshed %s token for user %s", token_name, username
                )
            else:
                self.log.error(
                    "Failed to refresh %s token for user %s", token_name, username
                )

    def scan_tokens(self):
        # loop over all .top files in the cred_dir
        top_files = glob.glob(os.path.join(self.cred_dir, "*", "*.top"))
        self.log.debug(f"Found {len(top_files)} possible tokens to check")

        for top_file in top_files:
            self.log.debug(f"Checking {top_file}")
            self.check_access_token(top_file)
