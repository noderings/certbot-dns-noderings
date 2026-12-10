"""A small client for the zones and TXT record sets of the NodeRings DNS API."""
import logging
import time
from typing import Any, Dict, List, Optional

import requests

from certbot import errors

logger = logging.getLogger(__name__)

DEFAULT_ENDPOINT = 'https://api.noderings.com'
PAGE_SIZE = 100
RETRY_STATUSES = (429, 502, 503, 504)


def _no_dot(name: str) -> str:
    return name.strip().rstrip('.').lower()


class NodeRingsClient:
    """Adds and removes TXT values through the NodeRings DNS API.

    The API stores record sets: one name and type with all of its values. A
    write replaces the whole set, so values left by other challenges for the
    same name (a wildcard and its apex, for example) are kept.
    """

    def __init__(self, token: str, organization_id: Optional[str] = None,
                 endpoint: Optional[str] = None, timeout: int = 30,
                 retries: int = 3, backoff: float = 1.0) -> None:
        self.base = f'{(endpoint or DEFAULT_ENDPOINT).rstrip("/")}/v1'
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {token}',
            'Accept': 'application/json',
            'User-Agent': 'certbot-dns-noderings',
        })
        if organization_id:
            self.session.headers['X-Organization-ID'] = organization_id

    def _request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
                 data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        attempt = 0
        while True:
            try:
                resp = self.session.request(method, self.base + path, params=params,
                                            json=data, timeout=self.timeout)
            except requests.RequestException as e:
                raise errors.PluginError(f'Error talking to the NodeRings API: {e}')
            if resp.status_code in RETRY_STATUSES and attempt < self.retries:
                attempt += 1
                time.sleep(self.backoff * 2 ** (attempt - 1))
                continue
            break
        if resp.status_code // 100 == 2:
            return resp.json() if resp.content else {}
        try:
            message = resp.json().get('message') or resp.reason
        except ValueError:
            message = resp.text[:300] or resp.reason
        hint = ''
        if resp.status_code in (401, 403):
            hint = ' Check the token in your credentials file.'
        raise errors.PluginError(
            f'NodeRings API error: {message} (HTTP {resp.status_code}).{hint}')

    def _paged(self, path: str, key: str,
               params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        params = dict(params or {})
        out: List[Dict[str, Any]] = []
        page = 0
        while True:
            params.update({'page': page, 'pageSize': PAGE_SIZE})
            data = self._request('GET', path, params=params)
            items = data.get(key) or []
            out += items
            if not items or len(out) >= int(data.get('totalCount') or 0):
                return out
            page += 1

    def find_zone(self, domain: str) -> Dict[str, Any]:
        """Return the zone with the longest name that contains domain."""
        domain = _no_dot(domain)
        best: Optional[Dict[str, Any]] = None
        for zone in self._paged('/dns/zones', 'zones'):
            name = _no_dot(zone['name'])
            if domain == name or domain.endswith('.' + name):
                if best is None or len(name) > len(_no_dot(best['name'])):
                    best = zone
        if best is None:
            raise errors.PluginError(
                f'No NodeRings DNS zone found for {domain}. Add the zone in NodeRings '
                'or check that the token can see it.')
        return best

    @staticmethod
    def relative_name(record_name: str, zone_name: str) -> str:
        """Turn a full record name into the API's relative form ("@" for the apex)."""
        record_name, zone_name = _no_dot(record_name), _no_dot(zone_name)
        if record_name == zone_name:
            return '@'
        return record_name[:-len(zone_name) - 1]

    def _txt_rrset(self, zone_id: str, name: str) -> Optional[Dict[str, Any]]:
        # The name filter matches substrings, so look for the exact name.
        records = self._paged(f'/dns/zones/{zone_id}/records', 'records',
                              {'name': name, 'type': 'TXT'})
        for rec in records:
            if rec['type'].upper() == 'TXT' and _no_dot(rec['name']) == name.lower():
                return rec
        return None

    def _put(self, zone_id: str, name: str, ttl: int, rdata: List[str]) -> None:
        self._request('PUT', f'/dns/zones/{zone_id}/records',
                      data={'record': {'name': name, 'type': 'TXT', 'ttl': ttl,
                                       'rdata': rdata}})

    def add_txt_record(self, domain: str, record_name: str, record_content: str,
                       ttl: int) -> None:
        """Add record_content to the TXT record set at record_name."""
        zone = self.find_zone(domain)
        name = self.relative_name(record_name, zone['name'])
        value = f'"{record_content}"'
        existing = self._txt_rrset(zone['id'], name)
        rdata = list(existing['rdata']) if existing else []
        if value in rdata:
            logger.debug('TXT value already present at %s', record_name)
            return
        logger.debug('Adding TXT value at %s in zone %s', record_name, zone['name'])
        self._put(zone['id'], name, ttl, rdata + [value])

    def del_txt_record(self, domain: str, record_name: str, record_content: str) -> None:
        """Remove record_content from the TXT record set at record_name.

        Failures are logged and not raised, so that cleaning up never hides
        the result of the challenge itself.
        """
        try:
            zone = self.find_zone(domain)
            name = self.relative_name(record_name, zone['name'])
            existing = self._txt_rrset(zone['id'], name)
            value = f'"{record_content}"'
            if not existing or value not in existing['rdata']:
                return
            rest = [v for v in existing['rdata'] if v != value]
            if rest:
                self._put(zone['id'], name, int(existing['ttl']), rest)
            else:
                self._request('DELETE', f'/dns/zones/{zone["id"]}/records',
                              params={'name': name, 'type': 'TXT'})
        except errors.PluginError as e:
            logger.warning('Could not remove the TXT record at %s: %s', record_name, e)
