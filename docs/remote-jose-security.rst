Remote JOSE security
====================

``RemoteJwks`` retrieves OpenID discovery metadata and JWKS only from trusted
application configuration. It never follows ``jku`` or ``x5u`` supplied by an
untrusted token.

Destination policy
------------------

``RemoteJwksConfiguration`` is HTTPS-only by default. URLs containing
credentials or fragments are rejected. Literal private, loopback, link-local,
shared, benchmark, documentation, reserved and multicast IPv4/IPv6
destinations are rejected. A JWKS host must equal the
configured issuer host unless the application explicitly lists the DNS hostname
in ``allowedJwksHosts``.

Immediately before every outbound discovery or JWKS request, Epicrypt resolves
the destination hostname and rejects the request unless every returned address
is a syntactically valid public IP address. Empty answers, malformed answers,
non-public addresses (including multicast), IPv4-mapped non-public IPv6
addresses, and mixed public/non-public answer sets all fail closed.
A later refresh resolves the host again; a previous public answer is never treated as authority for a future
request.

The default resolver uses native A and AAAA DNS lookup. Applications may
inject ``RemoteJoseHostResolverInterface`` to use their trusted DNS resolver.
It must return all candidate addresses, not a filtered public subset.

Approved-peer transport boundary
--------------------------------

A generic PSR-18 client cannot prove which numeric peer receives a request.
Epicrypt requires an implementation of ``RemoteJoseTransportInterface`` (host-supplied or the optional ``CurlRemoteJoseTransport``), and rejects
a plain PSR-18 client during construction. The adapter receives the unchanged
PSR-7 request, the exact non-empty validated numeric peer set and any borrowed
cancellation context.

The adapter must:

- select and connect only to a member of that exact set, without independent
  DNS resolution or a fallback connection to a different address;
- verify the kernel-reported connected peer before transmitting request data;
- preserve the original request authority, TLS SNI and certificate hostname
  validation; do not replace the HTTPS hostname with an IP literal;
- refuse automatic redirects and proxy paths that cannot enforce this policy;
- use bounded connect, read and overall timeouts, and propagate cancellation;
- throw ``RemoteJosePolicyException`` for a destination or identity policy
  denial, rather than disguising it as an ordinary transport failure.

Implement the adapter against a transport that can actually guarantee these
conditions. A wrapper that simply forwards to PSR-18 is not a compliant
adapter. Epicrypt does not own the caller's runtime or HTTP connection.
A transport may also implement PSR-18 for unrelated application calls.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Token\Jwt\RemoteJwks;
   use Infocyph\Epicrypt\Token\Jwt\RemoteJwksConfiguration;

   // The host supplies a compliant RemoteJoseTransportInterface implementation.
   $remote = new RemoteJwks(
       $approvedPeerTransport,
       $psr17RequestFactory,
       new RemoteJwksConfiguration('https://issuer.example'),
       $psr16Cache,
   );

Response and parser bounds
--------------------------

Remote responses are streamed through a configured byte ceiling before JSON is
accepted. JOSE JSON also has a bounded nesting depth and member count. JWKS has
a configured maximum key count plus a per-JWK structural member ceiling. These
bounds are applied before key import or signature work. A body that returns
empty reads without reaching EOF is rejected rather than looping forever.

Discovery must return the exact configured issuer. JWKS accepts only
``application/jwk-set+json`` or ``application/json``; discovery accepts only
``application/json``.

Caching and failure behavior
----------------------------

``Cache-Control: no-store`` prevents persistence. ``no-cache`` forces network
revalidation. ``max-age`` is clamped to the configured minimum/maximum TTL.
Cached JWKS values are structurally revalidated before use; malformed or
oversized cached values are ignored and refreshed.

A bounded stale value may be used only after an ordinary refresh failure while
its configured stale window is still active after the failed fetch completes.
Cancellation from the HTTP client, cache or caller-supplied clock and
explicit destination-policy rejection propagate instead of returning stale keys. An explicit/forced refresh never
falls back to stale data. Unknown ``kid`` resolution performs at most one forced
refresh.

The versioned JWKS cache key is a PSR-16-compatible 64-character SHA-256 hex
digest of the issuer, explicit URI/discovery mode, normalized allowed hosts,
HTTP policy, TTL/stale policy and response/key limits. Upgrading invalidates
the previous key namespace; expect a cold fetch on the first load.

Share a cache namespace only between deployments with equivalent resolver and
transport trust guarantees; otherwise isolate the caller-provided cache. Cache
lookup, write and invalidation failures propagate as key-resolution errors,
not successful stale JWKS decisions. Stale fallback is limited to fetch failures
within the configured stale window.

Optional concrete transport
---------------------------

For synchronous hosts, install the PHP curl extension with libcurl 7.85 or
later and pass a ``CurlRemoteJoseTransport`` to ``RemoteJwks``. It accepts a
PSR-17 response factory and stream factory (the same factory may implement
both). The original authority and TLS name are retained, and the exact
numeric peer is checked before the HTTP request is sent. Redirects, proxies
and connection reuse are disabled. Response and header sizes and total
transfer time are bounded. Curl is not a required core extension. This
adapter is synchronous; borrowed execution is checked before, during and
after transfer, but it does not provide a nonblocking Runwire HTTP client.
Set the transport's maximum response size to match the remote configuration
if using a non-default bound. Hosts requiring asynchronous execution should
provide their own verified transport implementing the same interface.
