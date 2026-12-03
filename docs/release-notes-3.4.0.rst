Epicrypt 3.4.0 release notes
============================

Epicrypt 3.4.0 strengthens security boundaries and correctness across
cryptography, remote JOSE, PKI, authentication and file operations. It also
reduces hot-path allocations and redundant work without changing the
supported valid persisted encryption and token formats.

Compatibility notice
--------------------

This security-hardening minor release intentionally includes incompatible
security and integration changes, as an exception to strict Semantic
Versioning. Existing generic PSR-18 clients are rejected by remote JWKS and
OpenID discovery; migrate to an approved-peer transport. Optional borrowed
Runwire integration targets ^4.0.1. Previously accepted malformed or
ambiguous inputs may now fail closed. Read
:doc:`production-remediation-upgrade` before deployment.

Security and correctness
------------------------

* Remote JOSE requires approved numeric peer admission before HTTP dispatch,
  with unchanged URI/authority and TLS identity, bounded response and timeout
  policy, and no unverified redirect or proxy path. The optional synchronous
  cURL adapter implements the contract. Borrowed DNS requires a context-aware
  resolver. Remote private/symmetric JWKs are rejected, contaminated cached
  entries are invalidated, and policy denial never permits stale fallback.
* PKI distinguishes native verification denial from operational failure;
  certificate input, DER and staging checks are bounded and stricter.
  PKCS#12 import requires native password integrity verification before
  extracting entries, rejecting missing MACs, tampered MAC values and
  parameters, and modified authenticated attributes.
* JOSE rejects ambiguous JSON, unsupported headers, noncanonical key material,
  invalid claim types and duplicate verification identities. JWK and
  certificate binding have explicit size and member limits.
* OAuth/OIDC and personal access token operations strengthen lifetime,
  identity, scope, signing-key and persistence boundaries. Application
  stores remain authoritative; no new framework or database ownership.
* Password, KDF, MAC, secret wrapping, integrity and application-security
  operations enforce their documented algorithm, encoding and input bounds.
* File operations preserve authenticated frames, bounded stream processing,
  borrowed cancellation, staging cleanup and atomic publication. Existing
  destination and caller-owned stream semantics remain documented.

Runtime and dependencies
------------------------

* PHP ^8.4; tested with PHP 8.4, 8.5 and 8.6. Required extensions are Filter,
  Hash, JSON, OpenSSL and Sodium.
* phpseclib ^4.0.4, PSR-18 ^1.0.3, PSR-17 ^1.1, PSR Clock ^1.0 and PSR
  Simple Cache ^3.0.
* Optional Runwire ^4.0.1 and curl/libcurl 7.85 or later for the concrete
  synchronous approved-peer transport. Pathwise ^4.3 is development-only.
* Development HTTP fixtures use Nyholm PSR-7 ^1.8.3 and HTTP mock-client
  ^1.6.1. Independent interoperability uses Node 26.14.0, npm 12.2.3 and
  jose 6.2.19; these tools are excluded from production archives.

Performance
-----------

Stream admission, bounded header reads, frame processing, JOSE parsing,
fixed DER encoding, decoded JWKS reuse, metadata validation, canonical
Base64URL decoding and local-file operations avoid repeated work without
relaxing security or cancellation requirements.

The tested implementation revision
``f84fa7a5aab3d865ca8eccacc9d1bb9bf71d9856`` passed all eight matched
Alpine FPM jobs against published 3.3, including both identical-code
controls. Results are paired successful-RPM changes in the recorded native
ARM hosted deployment, not universal application throughput claims.

.. list-table::
   :header-rows: 1

   * - Concurrency
     - Unbound
     - Borrowed Runwire
   * - 1
     - +1.249%
     - +2.479%
   * - 4
     - +2.786%
     - -0.103%
   * - 8
     - +1.347%
     - +0.960%

Both controls passed (+0.510% unbound and +0.255% borrowed). The 2% paired
RPM regression limit, 5% trial-spread limit and 256 MiB process-tree RSS
limit remain unchanged. The run retained failed initial variance
measurements and successful retries on the same revision. See
:doc:`benchmarking` for the measurement and interpretation contract.

Verification and deployment
---------------------------

The implementation revision above passed
`Security & Standards <https://github.com/infocyph/Epicrypt/actions/runs/47079048698>`_
(50 successful jobs, zero failures, two conditional skips) and
`Documentation <https://github.com/infocyph/Epicrypt/actions/runs/47079047776>`_.
Evidence covers PHPStan/Psalm, lowest/stable QA, 15 security mutation profiles,
independent JOSE/OAuth/OIDC and approved-peer HTTPS, production-only
installation, archive acceptance, AEGIS, Windows atomic publication and
long-lived borrowed Runwire tests.

The conditional Security Report and tag-only release job were not executed.
This is source-candidate evidence, not a claim of publication or validation
of a later documentation/packaging commit. Before publication, verify the
final PR head and tag routing. After publication, retest the actual installed
package and Composer reference using the
`Infbyte consumer acceptance workflow <https://github.com/infocyph/infbyte-app-experiment/actions/workflows/epicrypt-feedback-acceptance.yml>`_.
Unrelated Foundation-owned storage/authorization integration findings remain
tracked separately.
