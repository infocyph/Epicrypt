Upgrading to Epicrypt 3.4.0
=============================

Epicrypt 3.4.0 is a security-hardening minor release with explicitly documented
backward-incompatible security and integration requirements. It is an exception
to strict Semantic Versioning, not a promise of drop-in compatibility with
every 3.3 integration. Review the changes below and :doc:`release-notes-3.4.0`
before upgrading. Supported valid persisted cryptographic formats remain
compatible; there is no general ciphertext or token migration requirement.

Runtime requirements
--------------------

* PHP 8.4 or later within the Composer constraint. CI exercises PHP 8.4,
  8.5 and 8.6.
* The production phpseclib minimum is 4.0.4. PSR-18 requires 1.0.3 or later
  and PSR-17 requires 1.1 or later.
* Runwire 4.0.1 or later within the 4.x constraint is optional. Pathwise
  4.3 is a development interoperability dependency, not a core requirement.
* The concrete remote JOSE transport requires ext-curl and libcurl 7.85
  or later. Neither curl nor Runwire is required for core cryptography.

Remote key retrieval
--------------------

Replace generic PSR-18 clients used for remote discovery and JWKS with
an approved-peer transport. This is a backward-incompatible construction
contract: a plain PSR-18 client that worked in 3.x is rejected even though
the constructor accepts a union type. See :doc:`remote-jose-security` for the
complete interface contract, URI preservation, network peer admission,
TLS verification, cancellation, and stale-cache behavior. Existing host
adapters must accept the exact policy-approved URI alongside the numeric
peer set; wrapping an unrestricted HTTP client is not sufficient.
The cache namespace changes to v3; old remote key sets are not migrated.
When supplying a borrowed Runwire context, DNS-name resolution requires a
``ContextAwareRemoteJoseHostResolverInterface`` adapter that observes the
context during DNS waits. Existing synchronous resolver implementations remain
compatible with calls without a context.

Security boundary changes
-------------------------

* JWTs with a present null subject or JWT ID are rejected. OpenID ID
  tokens must contain a valid subject. A present null authorized-party
  claim is rejected.
* General JWS thresholds count distinct verification-key identities.
  Duplicate verifier objects and alternate key IDs or algorithms using
  the same key cannot satisfy a multi-key threshold.
* Flattened and general JSON JWS reject ambiguous embedded-plus-detached
  payloads. Supply either the serialized payload or the detached payload.
* JWE JSON rejects unsupported external AAD and mixed serialization
  fields. Flattened JWE uses protected headers; unsupported compression
  and critical extensions are rejected in general JWE headers.
* OAuth and OpenID metadata require bounded, unambiguous HTTPS endpoint URIs.
  Raw whitespace, control characters, backslashes, and zero ports are rejected;
  percent-encoded URI components remain supported. DPoP likewise rejects raw
  ambiguous URI characters, zero ports, and private JWK members; query
  exclusion from the DPoP request binding is unchanged.
* OAuth authorization codes cannot outlive their associated authorization.
  Storage delay or retries cannot extend explicitly bounded credential
  expiry. Client and authorization store results must match the requested
  identity.
* Bcrypt password and client-secret verification rejects inputs over 72 bytes
  or containing NUL bytes. Bcrypt hashing rejects unsupported inputs with a
  typed password-hash exception.
* Personal access token listing enforces the existing bounded store
  contract before dispatch.
* Dedicated action, password-reset, email-verification, remember and CSRF
  tokens require authenticated issuance and expiration claims. Generic
  signed payloads may still omit expiry but cannot be used before issuance.
  PurposeToken requires issuance and expiry, and rejects a present null
  subject; omit the subject when it is not needed.
  Multi-key verification preserves authenticated expiration regardless of
  candidate order.
* Present null JOSE key identifiers, prohibited JWT headers and OAuth
  authorization identifiers are rejected. Omitted optional identifiers
  remain supported where the profile allows them.
* Long-lived signing sets recheck active key eligibility before releasing
  private signing material. Expired keys require replacement; PAT state is
  persisted only after signing succeeds.
* Present null JWK metadata or certificate thumbprints are invalid. X.509
  JWK binding requires canonical Base64 and exactly one DER certificate per
  entry. Binding accepts at most 16 certificates and at most 1 MiB per
  encoded certificate input; reconstructed PEM must also fit that bound.
  Binding is not a replacement for certificate-chain validation.
  Remote JWKS rejects symmetric key types and any private key member,
  including present null values, before cache publication or stale fallback.
  Contaminated cached sets are invalidated before a fresh retrieval.
  RSA and EC private JWK export reads PEM through native OpenSSL; expanded
  Ed25519 secret keys must match the public key derived from their seed.
  RSA JWK import and export support 2048 to 8192-bit moduli; encoded RSA
  key components are bounded before decoding or key loading. EC public
  and private JWK coordinates and scalars must use the canonical curve
  widths. Private imports pass only the validated key parameters to the
  native key loader. Symmetric JWK signing requires HS256, HS384 or HS512
  with at least 32, 48 or 64 bytes respectively (maximum 1024 bytes).
  Symmetric encryption supports dir, A256GCM, A256KW and A256GCMKW with
  exactly 32 bytes. Unsupported algorithms and incompatible key use are
  rejected on both export and import.
* KeyRing-backed signing requires the eligible active key. Fallback keys
  remain available for verification only. Raw-array signing remains
  unchanged.
* Wrapped-secret nonce and ciphertext lengths are checked before native
  SecretBox decryption. The existing eps2 key identifier is a routing hint,
  not independently authenticated metadata; use authenticated data protection
  when that property is required.
* Certificate fingerprinting, expiration, key matching, inspection, OpenSSL
  parsing, chain entries, CA certificate signing and PKCS#12 export inputs require one
  bounded PEM certificate with canonical Base64 and no trailing DER data. Raw public keys, bare Base64 and concatenated certificates are
  not certificate inputs.
* PKI chain verification distinguishes native denial from operational
  failure. Provide exactly one certificate per trust or intermediate
  list entry. Staging writes must be complete; extension configuration
  preserves literal name and email values.
* PKCS#12 import now requires a valid password-integrity MAC and algorithms
  supported by the linked native OpenSSL providers. Containers with absent
  or invalid MACs are rejected. Re-export unsigned containers with integrity
  protection from a trusted source; empty passwords with valid MACs remain
  supported.

Stream and file operation changes
---------------------------------

* Caller-owned stream operations require distinct input and output resources.
  Invalid encryption keys and chunk sizes are rejected before writing the
  protected-file prefix. Separate handles referring to overlapping storage
  remain the caller's responsibility.
* Local output staging must remain in the canonical destination directory;
  the application remains responsible for directory trust and path policy.
* Borrowed execution observes cancellation between bounded native stream
  operations, including partial writes. Blocking native system calls cannot
  be interrupted by cooperative checkpoints. See :doc:`runwire-integration`.
* Dedicated token issuance and named rotation verification use coherent
  operation timestamps. Signed URL parsing rejects ambiguous query components
  without materializing a delimiter-sized array.

No persisted encryption or token format migration is required for the
supported valid formats. Previously accepted malformed or ambiguous inputs
may now fail closed. Reissue such credentials using the documented profiles.

Additional compatibility notes
------------------------------

* Fixed-width SHA digest verification rejects an explicit output length with
  ``HashingException`` even when the supplied digest is malformed.
* Encoded fixed-width KDF root keys and password salts are length-checked
  before canonical decoding. Existing valid derivation outputs are unchanged.
* Sodium key exchange rejects low-order peer public keys with
  ``InvalidKeyException``.
* Ristretto255 multiplication and scalar inversion map native rejection to
  ``InvalidKeyException``; secret scalars are redacted in exception traces.

Release verification
--------------------

See :doc:`release-notes-3.4.0` for the source-candidate verification results,
matched-host performance evidence, and remaining publication checks.
The recorded evidence identifies the tested revision and does not certify
untested later changes or an installed published dependency graph.

Deployment verification
-----------------------

Run the full quality and compatibility matrix, independent network and
protocol acceptance, production-only install and archive checks, and
matched-host performance certification before approving release. After
publication, retest the actual installed 3.4.0 package in the Infbyte
experiment environment on PHP 8.5, including approved-peer DNS and Redis
JWKS, PKI, detached crypto and consent scope. Check the installed Composer
reference. The host's Foundation-owned storage and authorization failures
remain separate integration findings. Consult the
`consumer feedback <https://github.com/infocyph/infbyte-app-experiment/blob/main/feedbacks/epicrypt.md>`_
for the outstanding acceptance cases.
