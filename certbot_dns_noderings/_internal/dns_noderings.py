"""DNS Authenticator for NodeRings."""
import logging
from typing import Any, Callable, Optional

from certbot import errors
from certbot.plugins import dns_common
from certbot.plugins.dns_common import CredentialsConfiguration

from certbot_dns_noderings._internal.client import NodeRingsClient

logger = logging.getLogger(__name__)

ACCOUNT_URL = 'https://noderings.com'


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for NodeRings

    This Authenticator uses the NodeRings DNS API to fulfill a dns-01 challenge.
    """

    description = ('Obtain certificates using a DNS TXT record (if you are using '
                   'NodeRings for DNS).')
    ttl = 60

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[CredentialsConfiguration] = None

    @classmethod
    def add_parser_arguments(cls, add: Callable[..., None],
                             default_propagation_seconds: int = 30) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add('credentials', help='NodeRings credentials INI file.')

    def more_info(self) -> str:
        return ('This plugin configures a DNS TXT record to respond to a dns-01 '
                'challenge using the NodeRings DNS API.')

    def _validate_credentials(self, credentials: CredentialsConfiguration) -> None:
        if not credentials.conf('token'):
            raise errors.PluginError(
                f'{credentials.confobj.filename}: dns_noderings_token is required. '
                f'Create a service account token at {ACCOUNT_URL}.')

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            'credentials',
            'NodeRings credentials INI file',
            None,
            self._validate_credentials,
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_noderings_client().add_txt_record(domain, validation_name, validation,
                                                    self.ttl)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_noderings_client().del_txt_record(domain, validation_name, validation)

    def _get_noderings_client(self) -> NodeRingsClient:
        if not self.credentials:  # pragma: no cover
            raise errors.Error('Plugin has not been prepared.')
        return NodeRingsClient(
            self.credentials.conf('token') or '',
            organization_id=self.credentials.conf('organization-id') or None,
            endpoint=self.credentials.conf('endpoint') or None,
        )
