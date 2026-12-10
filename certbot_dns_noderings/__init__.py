"""
The `~certbot_dns_noderings.dns_noderings` plugin automates the process of
completing a ``dns-01`` challenge (`~acme.challenges.DNS01`) by creating, and
subsequently removing, TXT records using the NodeRings DNS API.

Named Arguments
---------------

==========================================  ===================================
``--dns-noderings-credentials``             NodeRings credentials INI file.
                                            (Required)
``--dns-noderings-propagation-seconds``     The number of seconds to wait for
                                            DNS to propagate before asking the
                                            ACME server to verify the DNS
                                            record. (Default: 30)
==========================================  ===================================

Credentials
-----------

Use of this plugin requires a NodeRings service account token that can manage
DNS records in the zones you want certificates for.

.. code-block:: ini
   :name: credentials.ini
   :caption: Example credentials file:

   # NodeRings API credentials used by Certbot
   dns_noderings_token = 0123456789abcdef0123456789abcdef
   # Only needed when the token can reach more than one organization
   # dns_noderings_organization_id = org-id

The path to this file can be provided interactively or using the
``--dns-noderings-credentials`` command-line argument. Certbot records the path
to this file for use during renewal, but does not store the file's contents.

Keep this file readable by its owner only (``chmod 600``); Certbot warns when
it is not.
"""

__version__ = '0.1.0'
