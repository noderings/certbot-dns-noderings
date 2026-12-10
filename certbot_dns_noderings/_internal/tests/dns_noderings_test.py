"""Tests for certbot_dns_noderings._internal.dns_noderings."""
import json
import sys
import unittest
from typing import Any, Dict, List, Tuple
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest
import requests
import requests_mock

from certbot import errors
from certbot.compat import os
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

from certbot_dns_noderings._internal.client import NodeRingsClient

TOKEN = 'a-test-token'
BASE = 'https://api.noderings.com/v1'


class FakeAPI:
    """In-memory stand-in for the NodeRings DNS API, wired to requests_mock."""

    def __init__(self, mock_: requests_mock.Mocker) -> None:
        self.zones = [{'id': 'z1', 'name': 'example.com.'},
                      {'id': 'z2', 'name': 'sub.example.com'},
                      {'id': 'z3', 'name': 'other.org'}]
        self.records: Dict[str, Dict[Tuple[str, str], Dict[str, Any]]] = {
            zone['id']: {} for zone in self.zones}
        self.writes: List[Tuple[str, str, Dict[str, str], Any]] = []
        mock_.register_uri(requests_mock.ANY, requests_mock.ANY, json=self)

    def __call__(self, request, context):
        url = urlparse(request.url)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        parts = url.path.split('/')[3:]

        def page(items, key):
            size = int(query.get('pageSize', 25))
            start = int(query.get('page', 0)) * size
            return {key: items[start:start + size], 'totalCount': str(len(items))}

        if parts == ['zones']:
            return page(self.zones, 'zones')
        recs = self.records[parts[1]]
        if request.method == 'GET':
            out = [r for r in recs.values()
                   if query.get('name', '') in r['name'] and r['type'] == query.get('type', r['type'])]
            return page(out, 'records')
        self.writes.append((request.method, parts[1], query, json.loads(request.body or 'null')))
        if request.method == 'PUT':
            rec = json.loads(request.body)['record']
            recs[(rec['name'], rec['type'])] = rec
            return rec
        recs.pop((query['name'], query['type']), None)
        return {'success': True}


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):

    def setUp(self) -> None:
        super().setUp()
        from certbot_dns_noderings._internal.dns_noderings import Authenticator

        path = os.path.join(self.tempdir, 'file.ini')
        dns_test_common.write({'noderings_token': TOKEN,
                               'noderings_organization_id': 'org-1'}, path)

        self.config = mock.MagicMock(noderings_credentials=path,
                                     noderings_propagation_seconds=0)  # don't wait during tests

        self.auth = Authenticator(self.config, 'noderings')

    @test_util.patch_display_util()
    def test_perform_and_cleanup(self, unused_mock_get_utility) -> None:
        with requests_mock.Mocker() as m:
            api = FakeAPI(m)
            self.auth.perform([self.achall])
            self.assertEqual(1, len(api.writes))
            method, zone, _, body = api.writes[0]
            self.assertEqual(('PUT', 'z1'), (method, zone))
            self.assertEqual('_acme-challenge', body['record']['name'])
            self.assertEqual('TXT', body['record']['type'])
            self.assertEqual(60, body['record']['ttl'])
            self.assertEqual(1, len(body['record']['rdata']))
            self.assertTrue(body['record']['rdata'][0].startswith('"'))
            self.assertEqual('Bearer ' + TOKEN, m.request_history[0].headers['Authorization'])
            self.assertEqual('org-1', m.request_history[0].headers['X-Organization-ID'])

            self.auth.cleanup([self.achall])
            self.assertEqual('DELETE', api.writes[-1][0])
            self.assertEqual({}, api.records['z1'])

    @test_util.patch_display_util()
    def test_no_token(self, unused_mock_get_utility) -> None:
        dns_test_common.write({'noderings_organization_id': 'org-1'},
                              self.config.noderings_credentials)
        with pytest.raises(errors.PluginError, match='dns_noderings_token is required'):
            self.auth.perform([self.achall])


class NodeRingsClientTest(unittest.TestCase):
    record_name = '_acme-challenge.' + DOMAIN
    record_content = 'bar'

    def setUp(self) -> None:
        self.client = NodeRingsClient(TOKEN, backoff=0)

    def test_find_zone_longest_match(self) -> None:
        with requests_mock.Mocker() as m:
            FakeAPI(m)
            self.assertEqual('z2', self.client.find_zone('a.sub.example.com')['id'])
            self.assertEqual('z1', self.client.find_zone('www.example.com.')['id'])
            self.assertEqual('z1', self.client.find_zone('example.com')['id'])
            with pytest.raises(errors.PluginError, match='No NodeRings DNS zone'):
                self.client.find_zone('example.net')

    def test_relative_name(self) -> None:
        rel = NodeRingsClient.relative_name
        self.assertEqual('@', rel('example.com', 'example.com.'))
        self.assertEqual('_acme-challenge', rel('_acme-challenge.example.com', 'example.com'))
        self.assertEqual('_acme-challenge.www', rel('_ACME-challenge.www.example.com.', 'example.com'))

    def test_add_keeps_other_values(self) -> None:
        with requests_mock.Mocker() as m:
            api = FakeAPI(m)
            api.records['z1'][('_acme-challenge', 'TXT')] = {
                'name': '_acme-challenge', 'type': 'TXT', 'ttl': '60', 'rdata': ['"other"']}
            # a longer name that also matches the substring filter is ignored
            api.records['z1'][('_acme-challenge.www', 'TXT')] = {
                'name': '_acme-challenge.www', 'type': 'TXT', 'ttl': '60', 'rdata': ['"x"']}
            self.client.add_txt_record(DOMAIN, self.record_name, self.record_content, 60)
            self.assertEqual(['"other"', '"bar"'],
                             api.records['z1'][('_acme-challenge', 'TXT')]['rdata'])

            # adding the same value again is a no-op
            self.client.add_txt_record(DOMAIN, self.record_name, self.record_content, 60)
            self.assertEqual(1, len(api.writes))

            # removing it keeps the other value and its TTL
            self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)
            self.assertEqual('PUT', api.writes[-1][0])
            self.assertEqual({'name': '_acme-challenge', 'type': 'TXT', 'ttl': 60,
                              'rdata': ['"other"']}, api.writes[-1][3]['record'])

            # removing a value that is not there does nothing
            self.client.del_txt_record(DOMAIN, self.record_name, 'missing')
            self.client.del_txt_record(DOMAIN, '_acme-challenge.nothing.' + DOMAIN, 'missing')
            self.assertEqual(2, len(api.writes))

    def test_apex_record(self) -> None:
        with requests_mock.Mocker() as m:
            api = FakeAPI(m)
            self.client.add_txt_record('other.org', 'other.org', 'v', 60)
            self.assertEqual('@', api.writes[0][3]['record']['name'])

    def test_pagination(self) -> None:
        with requests_mock.Mocker() as m:
            api = FakeAPI(m)
            api.zones = [{'id': f'p{i}', 'name': f'zone{i}.test'} for i in range(150)]
            api.zones.append({'id': 'z1', 'name': 'example.com'})
            self.assertEqual('z1', self.client.find_zone('example.com')['id'])
            pages = [r.qs.get('page') for r in m.request_history]
            self.assertEqual([['0'], ['1']], pages)

    def test_errors(self) -> None:
        with requests_mock.Mocker() as m:
            m.get(f'{BASE}/dns/zones', status_code=401,
                  json={'code': 16, 'message': 'Authentication required.'})
            with pytest.raises(errors.PluginError, match='Check the token'):
                self.client.add_txt_record(DOMAIN, self.record_name, 'x', 60)
            # cleanup only logs
            self.client.del_txt_record(DOMAIN, self.record_name, 'x')

        with requests_mock.Mocker() as m:
            m.get(f'{BASE}/dns/zones', status_code=500, text='<html>oops</html>')
            with pytest.raises(errors.PluginError, match='oops'):
                self.client.find_zone(DOMAIN)

        with requests_mock.Mocker() as m:
            m.get(f'{BASE}/dns/zones', exc=requests.ConnectionError('refused'))
            with pytest.raises(errors.PluginError, match='refused'):
                self.client.find_zone(DOMAIN)

    @mock.patch('certbot_dns_noderings._internal.client.time.sleep')
    def test_retries(self, sleep) -> None:
        client = NodeRingsClient(TOKEN, retries=2, endpoint='https://api.example.test/')
        url = 'https://api.example.test/v1/dns/zones'
        with requests_mock.Mocker() as m:
            m.get(url, [{'status_code': 429, 'json': {}}, {'status_code': 503, 'text': ''},
                        {'json': {'zones': [{'id': 'z1', 'name': DOMAIN}], 'totalCount': 1}}])
            self.assertEqual('z1', client.find_zone(DOMAIN)['id'])
        self.assertEqual(2, sleep.call_count)

    def test_empty_response_body(self) -> None:
        with requests_mock.Mocker() as m:
            m.delete(f'{BASE}/dns/zones/z1/records', text='')
            self.assertEqual({}, self.client._request('DELETE', '/dns/zones/z1/records'))


if __name__ == '__main__':
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
