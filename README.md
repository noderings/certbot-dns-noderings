# certbot-dns-noderings

[![CI](https://github.com/noderings/certbot-dns-noderings/actions/workflows/ci.yml/badge.svg)](https://github.com/noderings/certbot-dns-noderings/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/certbot-dns-noderings.svg)](https://pypi.org/project/certbot-dns-noderings/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/noderings/certbot-dns-noderings/blob/main/LICENSE)

A [Certbot](https://certbot.eff.org/) DNS plugin for
[NodeRings DNS](https://noderings.com/geodns). It answers `dns-01` challenges by
adding a TXT record through the NodeRings API and removes it again afterwards,
so you can get wildcard certificates and certificates for hosts that aren't
reachable from the internet.

## Install

Install it into the same Python environment as Certbot:

```console
pip install certbot-dns-noderings
```

With the Certbot snap, use pip in a virtualenv instead, or install Certbot
itself with pip ([instructions](https://certbot.eff.org/instructions?ws=other&os=pip)).
Check that Certbot sees the plugin:

```console
certbot plugins
```

`dns-noderings` should be in the list.

## Credentials

Create a NodeRings service account token that can manage DNS records in your
zone, then put it in an INI file:

```ini
# /etc/letsencrypt/noderings.ini
dns_noderings_token = your-token
# Only needed when the token can reach more than one organization:
# dns_noderings_organization_id = your-organization-id
```

Lock it down, since anyone with the token can change your DNS:

```console
chmod 600 /etc/letsencrypt/noderings.ini
```

## Usage

```console
certbot certonly \
  --authenticator dns-noderings \
  --dns-noderings-credentials /etc/letsencrypt/noderings.ini \
  -d example.com -d '*.example.com'
```

| Option | Description |
| --- | --- |
| `--dns-noderings-credentials` | Path to the credentials INI file. Required. |
| `--dns-noderings-propagation-seconds` | Seconds to wait after adding the record before the CA checks it. Default 30. |

Certbot saves both options in the renewal config, so `certbot renew` keeps
working without extra flags.

## How it works

The plugin looks up the zone with the longest name that contains the domain,
then writes the `_acme-challenge` TXT record set. If the record set already has
values (for example when `example.com` and `*.example.com` are validated in the
same run), the new value is added next to them instead of replacing them. On
cleanup only the plugin's own value is removed, and the record set is deleted
once it is empty. Records are written with a 60 second TTL.

## Development

```console
python -m venv venv && . venv/bin/activate
pip install -e '.[dev]'
pytest --cov=certbot_dns_noderings certbot_dns_noderings
mypy certbot_dns_noderings
```

## Links

- Website: [noderings.com](https://noderings.com)
- Docs: [docs.noderings.com](https://docs.noderings.com)
- NodeRings DNS: [noderings.com/geodns](https://noderings.com/geodns)

## License

Apache License 2.0, the same as Certbot.
