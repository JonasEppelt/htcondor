from credmon.CredentialMonitors.TopFileCredmon import TopFileCredmon, mytokenhost
from credmon.utils import atomic_rename
import os
import json
import tempfile
import urllib3

try:
    import htcondor2 as htcondor
except ImportError:
    htcondor = None


class MytokenCredmon(TopFileCredmon):

    @property
    def credmon_name(self):
        return "MYTOKEN"

    def configure_extra(self):
        if htcondor is not None:
            if 'MYTOKEN_SERVER_CAFILE' in htcondor.param and len(htcondor.param.get('MYTOKEN_SERVER_CAFILE', '').strip()) > 0:
                self.cafile = htcondor.param['MYTOKEN_SERVER_CAFILE']
            if 'MYTOKEN_SERVER_CADIR' in htcondor.param and len(htcondor.param.get('MYTOKEN_SERVER_CADIR', '').strip()) > 0:
                self.capath = htcondor.param['MYTOKEN_SERVER_CADIR']

    def request_url(self, url, method, body, headers, fields):
        parsedurl = urllib3.util.parse_url(url)

        # These checks are to avoid someone abusing the free-form of the URL
        # stored with condor_store_cred
        if parsedurl.scheme != 'https':
            raise RuntimeError('bad url: %s; only https is allowed' % url)
        if not parsedurl.path or not parsedurl.path.startswith('/api/v0/'):
            raise RuntimeError('bad url: %s; only paths starting /api/v0/ are allowed' % url)

        if parsedurl.host in self.tokenhosts:
            host = self.tokenhosts[parsedurl.host]
        else:
            host = mytokenhost(parsedurl, self.log, self.capath, self.cafile)
            self.tokenhosts[parsedurl.host] = host

        # Reconstruct the path (and query, if any) for the pool request.
        path = parsedurl.path
        if parsedurl.query:
            path += '?' + parsedurl.query
        return host.request(method, path, body, headers)

    def build_access_request(self, top_data, top_path, username, token_name):
        mytoken = top_data.get('mytoken', '')
        if not mytoken:
            self.log.error("mytoken missing from %s", top_path)
            return None

        mytoken_server = top_data.get('mytoken_server', '')
        if not mytoken_server:
            self.log.error("mytoken_server missing from %s", top_path)
            return None

        # Build the /api/v0/token/access request body. oidc_issuer is optional
        # but recommended; scope/audience are passed only when present (used
        # for handle weakening without creating sub-mytokens).
        request_body = {
            'grant_type': 'mytoken',
            'mytoken': mytoken,
        }
        if 'oidc_issuer' in top_data and top_data['oidc_issuer']:
            request_body['oidc_issuer'] = top_data['oidc_issuer']
        if 'scopes' in top_data and top_data['scopes']:
            request_body['scope'] = top_data['scopes']
        if 'audience' in top_data and top_data['audience']:
            request_body['audience'] = top_data['audience']

        url = mytoken_server.rstrip('/') + '/api/v0/token/access'
        body = json.dumps(request_body).encode('utf-8')
        headers = {'Content-Type': 'application/json'}
        return ('POST', url, body, headers, None)

    def extract_access_token(self, resp_data, url):
        if 'access_token' not in resp_data:
            self.log.error("access_token missing in read from %s", url)
            return None
        return resp_data['access_token']

    def is_dead_error(self, msg):
        return any(s in msg for s in ('invalid', 'revoked', 'expired', 'permission denied'))

    def on_token_update(self, resp_data, top_data, top_path, username, token_name):
        # If the server returned a token_update (rotation was enabled for this
        # mytoken), persist the rotated mytoken back into the .top file so the
        # next refresh uses it. Preserve all other metadata.
        if 'token_update' in resp_data and resp_data['token_update']:
            update = resp_data['token_update']
            new_mytoken = update.get('mytoken', '')
            if new_mytoken:
                new_top = dict(top_data)
                new_top['mytoken'] = new_mytoken
                (tmp_fd, tmp_top_path) = tempfile.mkstemp(dir=self.cred_dir)
                try:
                    with os.fdopen(tmp_fd, 'w') as f:
                        json.dump(new_top, f)
                    atomic_rename(tmp_top_path, top_path)
                    self.log.info("Updated rotated mytoken in %s", top_path)
                except OSError as e2:
                    self.log.error("Failed to persist rotated mytoken: %s", e2)
                    try:
                        os.unlink(tmp_top_path)
                    except OSError:
                        pass
