from credmon.CredentialMonitors.TopFileCredmon import TopFileCredmon, vaulthost
import os
import json
import urllib3


class VaultCredmon(TopFileCredmon):

    @property
    def credmon_name(self):
        return "VAULT"

    def request_url(self, url, method, body, headers, fields):
        parsedurl = urllib3.util.parse_url(url)

        # These checks are to avoid someone abusing the free-form of the URL
        # stored with condor_store_cred
        if parsedurl.scheme != 'https':
            raise RuntimeError('bad url: %s; only https is allowed' % url)
        if parsedurl.port != 8200:
            raise RuntimeError('bad url: %s; only port 8200 is allowed' % url)
        if parsedurl.path[0:3] != '/v1':
            raise RuntimeError('bad url: %s; only paths starting /v1 are allowed' % url)

        if parsedurl.host in self.tokenhosts:
            vault = self.tokenhosts[parsedurl.host]
        else:
            vault = vaulthost(parsedurl, self.log, self.capath, self.cafile)
            self.tokenhosts[parsedurl.host] = vault

        return vault.request(method, parsedurl.path, body, headers, fields)

    def build_access_request(self, top_data, top_path, username, token_name):
        if 'vault_token' not in top_data:
            # The vault_token may instead be in a '.top' file without the
            # last portion of the name following an underscore, the handle.
            # The handle is added for reduced scopes and/or audience but it
            # doesn't get its own vault token.
            underscore = token_name.rfind('_')
            if underscore > 0:
                parenttop_name = token_name[0:underscore]
                parenttop_path = os.path.join(self.cred_dir, username, parenttop_name + '.top')
                try:
                    with open(parenttop_path, 'r') as f:
                        parenttop_data = json.load(f)
                except IOError as ie:
                    self.log.warning("Could not open %s: %s", parenttop_path, str(ie))
                    # This can happen when the parent was deleted because of
                    # permission denied
                    self.log.info("Deleting %s token for user %s because parent .top not available", token_name, username)
                    self.delete_tokens(username, token_name)
                    return None
                except ValueError as ve:
                    self.log.warning("The file at %s is invalid; could not parse as JSON: %s", parenttop_path, str(ve))
                    return None

                if 'vault_token' not in parenttop_data:
                    self.log.error("vault_token missing from %s and %s", top_path, parenttop_path)
                    return None
                vault_token = parenttop_data['vault_token']
            else:
                self.log.error("vault_token missing from %s", top_path)
                return None
        else:
            vault_token = top_data['vault_token']

        if 'vault_url' not in top_data:
            self.log.error("vault_url missing from %s", top_path)
            return None

        url = top_data['vault_url']

        headers = {'X-Vault-Token' : vault_token}
        fields = {'minimum_seconds' : self.get_minimum_seconds()}
        if 'scopes' in top_data:
            fields['scopes'] = top_data['scopes']
        if 'audience' in top_data:
            if '/creds/' in url:
                fields['audience'] = top_data['audience']
            else:
                fields['audiences'] = top_data['audience']
        return ('GET', url, None, headers, fields)

    def extract_access_token(self, resp_data, url):
        if 'data' not in resp_data or 'access_token' not in resp_data['data']:
            self.log.error("access_token missing in read from %s", url)
            return None
        return resp_data['data']['access_token']

    def is_dead_error(self, msg):
        return 'permission denied' in msg
