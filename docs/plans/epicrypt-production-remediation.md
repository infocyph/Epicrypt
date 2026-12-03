# Epicrypt production remediation plan and tracker

Status: OPEN — functional candidate verification and audit reconciliation (2026-12-03). Matched-host performance and Windows publication temporarily deferred; release approval pending.

## Baseline and evidence

- Main: `65cf0e619d22ece5a2e52cfaa3988120cf170ff6`.
- [External feedback EPC-001–004](https://github.com/infocyph/infbyte-app-experiment/blob/main/feedbacks/epicrypt.md).
- [PHPForge engineering principles](https://github.com/infocyph/PHPForge/blob/main/resources/engineering-principles.md), reviewed section inventory, blob `c1f68be02b22a4d3377b7be91f563b12e7f68955`. Apply all 13 engineering sections and execution checkpoints, recording applicability and evidence.
- Complete recursive tracked-file inventory: 453 files, including 291 source and 91 test files, 27 documentation files and 13 benchmark files. Initial targeted source inspection of remote JOSE, PKI, OAuth scope validation, Runwire integration, architecture tests and dependency/configuration files. A full file-by-file semantic review remains open; inventory is not proof of correctness.
- [Security & Standards run 46226037538](https://github.com/infocyph/Epicrypt/actions/runs/46226037538): 31 success, 3 failure, 6 skipped (PR/tag-only gates not exercised by main schedule). Analysis fails on [8.4](https://github.com/infocyph/Epicrypt/actions/runs/46226037538/job/141231323407), [8.5](https://github.com/infocyph/Epicrypt/actions/runs/46226037538/job/141231323392), [8.6](https://github.com/infocyph/Epicrypt/actions/runs/46226037538/job/141231323433); both PHPStan and Psalm. PHP 8.5 log reports 468 PHPStan and 1,573 Psalm errors. Do not sum duplicates across PHP versions. Largest Psalm log categories: MissingThrowsDocblock 866, InternalMethod 121, MissingOverrideAttribute 119, InternalClass 113, PossiblyFalseArgument 108. Diagnose Pest binding/parser issues separately from real production defects; tests have no tracked tests/Pest.php. Preserve all assertions and coverage.
- Composer currently requires PHP ^8.4, phpseclib ^4.0.3, PSR contracts; dev Pathwise ^4.2.1 and Runwire ^3.0, with Runwire ^3.0 in suggest. Verify current stable versions and compatibility before updating; Pathwise remains dev-only; update exact constraint assertion in DependencyBoundaryTest when changing it. No new mandatory framework dependency without demonstrated need.
- Existing main CI includes independent interoperability, 14 mutation profiles, QA prefer-lowest/stable, benchmarks, production-only extensions and PR-only host/release acceptance. Preserve these gates and verify all applicable PHP versions.
- Release target proposed as 4.0.0 because plain PSR-18 remote JOSE construction now fails closed; maintainer approval pending. No automatic tag or merge.

## Findings and acceptance criteria

| ID | Priority | State | Evidence and acceptance |
| --- | --- | --- | --- |
| EPC-001 | P1 | Implemented; independent network and static gates verified at 90ec326; published-consumer retest pending | RemoteJoseResource::fetch calls assertPublicTarget then independently invokes generic PSR-18 sendRequest. RemoteJwksConfiguration checks URI and hostname; RemoteJwks caches bounded responses. DNS validation alone cannot bind connected peer. Require a transport contract that enforces approved address set before dispatch, preserves hostname/TLS validation, disables or revalidates redirects, bounds timeouts and respects cancellation. Fail closed for unsupported transport, unsafe proxies and policy rejection; no permissive fallback. Check stale-cache semantics and invalidate legacy cache identity if provenance changed. Reproduce controlled lab with independently observed connected peers, zero private dispatch and public positive control; mixed answers, IPv4/IPv6, redirects, re-resolution, cache rotation and cancellation. Coordinate Runwire/TalkingBytes without changing their repositories here. |
| EPC-002 | P2 | Fixed; native PKI and staging regressions passed; published-consumer retest pending | CertificateChainVerifier::verify distinguishes false from 0/1 and creates trust/intermediate staging files before try/finally. Investigate native OpenSSL error queue, chain order, trust/purpose/expiry and PHP/OpenSSL return types. Additional source finding: failure while creating intermediate bundle can bypass cleanup of existing trust file. Validate staging failure/cleanup, trusted/untrusted/wrong chain, expiry and tampering; no private-key artifacts; do not convert operational errors into silent verification success. |
| EPC-003 | Consumer fixture | Corrected in experiment commit 3f6e5a6; published-consumer retest pending | Detached signature workload passes false to native seed-keypair generation. Verify fixture decoding and exact seed length; keep positive signature and negative tamper checks. Report consumer fix separately if library is not at fault. |
| EPC-004 | P1 integration | Consumer exception corrected; OAuth lifecycle and independent interoperability verified at 90ec326; published-consumer retest pending | OAuthAuthorizationRequestValidator enforces registered scopes, PKCE, audiences and redirect policy. Reproduce consent invalid_scope with exact configured scopes and request shape; do not relax validation. Foundation PAT SQLSTATE 25P02 remains Foundation transaction ownership unless new evidence establishes an Epicrypt contract defect. Verify token issuance, replay, rotation, revocation, OIDC/DPoP and key selection. |
| EPC-005 | P1 release gate | PHPStan and Psalm zero at 3819db8 on PHP 8.4–8.6; exact-head release recheck required | PHPStan/Psalm fail on 8.4/8.5/8.6. Resolve at source and test-contract level; validate real native false/exception paths; no blanket suppressions or config weakening. |
| EPC-006 | P2 | Dependency refresh and cumulative runtime matrix verified at 90ec326 | Dependency drift and optional runtime integration. Verify current stable Runwire, Pathwise, phpseclib and other packages, update constraints and docs together, validate prefer-lowest/stable and runtime-only install. Borrowed Runwire context must retain task/request ownership, cancellation and bounded checkpoints. |
| EPC-007 | P2 | Open | Structural/performance review: preserve public interfaces, enum values, formats, cryptographic guarantees and independent interoperability. Measure actual hot paths before removing abstractions; consolidate internal duplication only where contracts stay intact. |
| EPC-008 | P2 | Open | Workflow hygiene: review explicit PHP 8.4-only custom jobs and matrices for 8.6 coverage, hosted runner needs, concurrency cancellation, reusable PHPForge inputs, release routing and packaging. Keep platform-specific evidence where required. |

## Execution batches

One logical batch = one commit; for analyzer queues target 50–100 actionable findings per commit, grouped by root cause, not duplicated matrix counts. Reconcile GitHub Actions results and tracker after each commit. Do not stop at arbitrary counts if a logical batch must be smaller. Security boundary takes priority; collect diagnostic baselines and unblock test tooling in parallel where safe.

- [x] B00 — recursive inventory, targeted source/feedback/CI triage, create branch and tracker. Full semantic audit is NOT complete.
- [x] B01 — COMPLETE (historical reproduction, secure contract and independent positive/negative network evidence verified) — EPC-001: inspect current transport APIs and all RemoteJwks call sites; reproduce peer-boundary failure and establish secure contract.
- [x] B02 — VERIFIED at 90ec326 (independent HTTPS, static and cumulative checks passed; published retest remains in B04/B13) — EPC-001: implement approved-peer enforcement, cache/cancellation/redirect policy, integration and independent network regression; document any intentional compatibility change.
- [x] B03 — IMPLEMENTED AND REGRESSION-VERIFIED (native PKI, staging failure and certificate mutation; published consumer retest in B04/B13) — EPC-002: isolate PKI fixture vs wrapper, fix verified defects and staging cleanup, test native errors and file lifecycle.
- [ ] B04 — FIXTURE CORRECTIONS SUBMITTED; published-consumer acceptance remains open — EPC-003/004: isolate detached fixture, consent scope and PAT ownership; run consumer and protocol contract regressions.
- [x] B05 — VERIFIED (prefer-lowest/stable, production-only and borrowed runtime across PHP 8.4–8.6 at 0fc5523) — EPC-006: upgrade verified dependency constraints, runtime adapter and tests, keep production graph minimal; update integration examples.
- [x] B06 — EPC-005: establish actionable analyzer inventory by file/rule, fix Pest binding and test namespaces/overrides where supported; distinguish tool defects; do not introduce global exclusions.
- [x] B07 — VERIFIED ZERO (run 46889533666; recheck exact cumulative head) — EPC-005: resolve PHPStan in successive 50–100-item commits, prioritize src and real native/taint/contract issues.
- [x] B08 — VERIFIED (all analyzers and release candidate acceptance passed at 71706a8; retain review of exact scoped transport sanitizer contracts) — EPC-005: resolve Psalm in successive 50–100-item commits, prioritize security and native false/exception paths, then accurate throws/override/types, tests and benchmarks; rebaseline each commit.
- [x] B09 — COMPLETE for cumulative documented semantic review and tracked finding disposition; exact runtime candidate `f06cf40` passed all applicable non-deferred gates including Windows. See B09-final-b file inventory and review evidence; this is not an independent security certification or a claim that every historical line was freshly reread. Matched-host performance, published-package acceptance and final release certification remain B10/B04/B11/B13.
- [ ] B10 — RESUMED: evaluate class/file/method reductions, repeated parsing and validation, allocations and I/O on actual hot paths; matched GitHub-hosted workers against published 3.3, identical-code controls and unchanged budgets; no speculative optimizations or security weakening.
- [ ] B11 — IN PROGRESS (workflow concurrency submitted early to avoid obsolete batch runs) — EPC-008: CI matrix and workflow hardening; no new revision pins, no analyzer baseline bypass, no vendor modifications, no weakened tests. Preserve production-only and platform-specific gates; use concurrency cancellation for superseded runs. Keep composer.lock ignored.
- [x] B12 — COMPLETE; candidate documentation, exact archive manifest and runtime-only packaging verified at 3819db8 — docs/README/security guide, migration and candidate release notes, packaging and declared extensions, external feedback with exact candidate evidence. Final version naming and tag/published-package certification belong to B13/B04.
- [ ] B13 — release certification: all applicable CI green on exact head; independent JOSE/OAuth/OIDC interoperability and mutation/fuzz, negative and positive controls, matched host performance, long-lived runtime, lowest/stable, published-package consumer retest on PHP 8.5 and supported upstream versions. Any post-publication tests explicitly tracked rather than falsely marked complete. Select release version from compatibility findings; no automatic merge or publish.

### B01 transport decision (2026-12-02)

- [Original consumer job](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376674746) log confirms the reported private dispatch and Runwire 3.1 at that time. Current head has not yet reproduced this independently.
- Runwire 4.0.1 exposes `Network/OutboundAddressPolicy` (checks numeric candidate and connected kernel peer) and `Http/Client/HttpOutboundDispatcher` (asynchronous, with explicit dial options). These are not generic PSR-18, and public-range validation alone does not convey Epicrypt's exact per-request approved answer set. Do not assume the dependency bump repairs the boundary.
- Selected design: explicit Epicrypt approved-peer transport interface, receives the unchanged PSR-7 URI/authority plus the validated per-request numeric peer set and cancellation context. The adapter must enforce exact peer identity before request transmission, preserve TLS SNI/hostname verification, reject unapproved proxy/retry/redirect paths, and distinguish policy rejection from ordinary transient failure. Generic PSR-18 clients without this capability must fail closed; no silent fallback. Keep Runwire optional. Cache provenance must change and policy denials must never return stale data.
- Known call sites: RemoteJwksTest, RunwireExecutionContextTest, host-workload benchmark, token and remote-JOSE documentation, external consumer fixture. Preserve matched historical benchmark comparability and test mock transport behavior separately from actual socket evidence.
- B02 remains open until independent connected-peer regression, public positive control, mixed DNS, redirects, cancellation and cache behavior are verified on the new head. Coordinate concrete transport adapters with their owners.

## Engineering review matrix

| PHPForge section | Epicrypt focus / required evidence |
| --- | --- |
| Scope and decision rules | Narrow responsibility; no invented abstractions; documented decisions and exclusions. |
| Tooling and workflow | Hosted Actions, one batch/commit, zero analyzer findings and applicable jobs green. |
| Performance and acceptance | Matched successful RPM, memory/latency and failure rates; benchmark hot crypto/JOSE/auth/stream paths. |
| Runtime compatibility and public contracts | PHP 8.4–8.6, standards interoperability, optional Runwire, serialized formats and migration. |
| Types, validation and control flow | Native false/throw handling, bounded input, accurate types, explicit error semantics. |
| Classes, methods, files and abstraction | Internal consolidation only with measurable benefit or clear simplification; retain public contracts. |
| Request processing and serialization | Bounded JOSE parsing, no repeated normalization without reason, fail-closed validation. |
| Collections, iteration and memory | Bounded key sets, stream/file memory, no unbounded caches or allocations. |
| Security, identity and cryptography | Peer identity, TLS, key purpose, replay, timing, algorithm policy, revocation and negative controls. |
| Database, external services and caching | Host-owned atomic stores; transport/caching policy and external failure handling. |
| Events, logging and observability | Safe diagnostics without key/token/secret disclosure; application owns logging. |
| Dependencies, configuration and code loading | Minimal runtime graph, verified current releases, deterministic loading, no deploy config reads in hot paths. |
| Runtime processes, deployment and operations | Borrowed runtime lifecycle, worker isolation, atomic file publication, immutable release artifacts. |

## Completion log

| Batch | Commit / CI evidence | State |
| --- | --- | --- |
| B00 | Initial plan commit; baseline run 46226037538 | Planning complete |
| B05a | Composer and documentation dependency refresh; Runwire 4.0.1, Pathwise 4.3, phpseclib 4.0.4, Nyholm 1.8.3, PSR HTTP client 1.0.3; Sphinx 9.2, book theme 1.4, PHP domain 0.15.3, design 0.8 | Changes submitted; CI pending; verification remains open |
| B05b | JOSE 6.2.19, npm 12.2.3, Node 26.14.0, matching lockfile and workflow tooling; npm integrity corroborated by three public lockfiles, registry verification via npm ci pending | Changes submitted; CI pending |

| B01a | Original lab job verified, Runwire 4.0.1 outbound contracts and Epicrypt call sites inspected | Design selected; independent current-head reproduction pending |

| B02a | Explicit approved-peer transport interface, generic PSR-18 rejection, v3 cache identity, stale policy denial, adapted test/benchmark fixtures and docs | Changes submitted; real transport adapter and independent network evidence still pending; CI pending |

| B11a | Add workflow-level concurrency cancellation for superseded PR/branch runs; keep schedules and release tags isolated, do not interrupt release publication | Changes submitted; CI pending |

| B03a | Correct OpenSSL false/0 denial vs -1 operational error using PHP 8.4/8.5 native source and PHP manual; cleanup on intermediate creation failure, exact staging write length, negative missing-intermediate/wrong-root/wrong-purpose regressions | Changes submitted; original consumer fixture and injected staging-failure regression pending |

Initial PR-only CI [run 46831832853](https://github.com/infocyph/Epicrypt/actions/runs/46831832853) completed: 42 success, 5 failure, 2 skipped. Failing jobs: PHPStan/Psalm on 8.4, 8.5, 8.6; release candidate acceptance (processor changes); matched Alpine FPM candidate/unbound/c1. Documentation passed on B05a, B05b, B01a and B02a. New-head security runs are pending; do not infer analyzer or performance improvements yet.

| B06a | Resolve QA Pint formatting in three files and source-correct two PHPForge processor cast rewrites; fix OAuth metadata URI denial for userinfo/fragment individually (multi-argument isset only rejects all present) | Submitted; CI pending |

Latest observed run on 83dbfa3: all six QA jobs failed at Pint (three files), all three analysis jobs failed (PHP 8.5: PHPStan 471, Psalm 1599). Earlier 46832840907 release acceptance shows processor introducing invalid parentheses in both metadata classes, and host benchmark candidate/borrowed/c1 fails measured spread >5%. No threshold weakening. EXEC-01/02/03: preserve protocol validation, security boundary and hosted verification; FLOW-02: source-level quality repairs, not suppressions.

| B06b | Apply 66 processor-reported Override attributes with exact source-context matches, no signature changes; 13 code files | Submitted; CI pending; remaining overrides and other processor findings not assumed resolved |

| B06c | 20 additional exact-context interface overrides in core certificate, OAuth and test store implementations; explicit Pest PHPUnit TestCase binding in test directories | Submitted; CI pending; no analyzer exclusions |

| B07a | Reduce remote JWKS load cognitive complexity without relaxing policy rejection; explicitly validate untrusted resolver output, including non-string values; harden dependency boundary test input types; share concrete mutable clock fixture instead of returning interface with hidden mutable properties | Submitted; CI pending; no weakening of test assertions |

| B07b | OAuth token lifecycle fixture: replace mixed array with explicit typed shape and guarded successful responses; target 99 PHPStan diagnostics in this file from 83dbfa3 baseline, retain all lifecycle assertions | Submitted; actual analyzer reduction pending |

| B06d | Apply exact Pint corrections from release processor output in three files; verified no logic change | Submitted; CI pending |

Verified baseline [run 46835903556](https://github.com/infocyph/Epicrypt/actions/runs/46835903556), head 8169c33: PHP 8.5 PHPStan 353 (-118), Psalm 1495 (-104); six QA jobs fail on Pint only in host-workload.php, RemoteJwks.php, RemoteJoseResource.php. Inspected QA reports Pest, Rector, PHPCS, Deptrac, syntax and normalization passing. Documentation passed. Release processor successfully formatted these three files but the committed source differs; use its exact formatting. EXEC-02/FLOW-02: preserve runtime logic and formatter configuration; require new-head verification.

| B11b | Temporarily stage expensive certification jobs on remediation PR #35; keep mandatory quality, security, and interoperability jobs active | Submitted; temporary deferral is NOT a release pass; restore before merge |

## Temporary CI execution policy — B11b (2026-12-02)

Maintainer requested deferral of expensive workers until QA, analysis and other mandatory checks pass. Only pull requests with head `feature/epicrypt-production-remediation` are affected. Main branch, scheduled checks, unrelated PRs and tag-release routing remain unchanged. No test assertions, analyzer rules, benchmark thresholds or security policy are modified.

Deferred (13 matrix jobs expected):

- [x] Restore PHPForge `run_benchmark` (3 PHP versions). Remove the temporary input and comment.
- [x] Restore `release-candidate-acceptance` (1 job). Remove its temporary head-ref condition. Known unresolved processor/guard acceptance failure; it must run again.
- [x] Restore `docker-host-acceptance` (8 matrix jobs). Remove its temporary head-ref condition. Existing >5% trial-spread failure remains unresolved; keep budgets unchanged.
- [x] Restore `auth-performance` (1 job). Remove its temporary head-ref condition.

Keep active: QA for PHP 8.4/8.5/8.6 with both dependency modes, dedicated PHPStan/Psalm and Composer audit, clean install, documentation, production-only extension checks, persistent Runwire host tests, independent JOSE and OAuth/OIDC interoperability, Windows file publication, modern libsodium AEGIS, all security-critical mutation shards, and existing report generation. No reduction in mandatory PHP matrix or fail-on-skipped-test policy. Prior superseded runs may be cancelled by concurrency; do not confuse cancelled/skipped results with passes.

Resume criteria: exact-head mandatory QA and analysis all green with zero diagnostics; all other active required checks successful. Then restore ALL four deferred entries in a dedicated commit, run the full matrix on the restored head, investigate any residual failures, and require successful release certification before marking B11/B13 complete or approving merge/release. If a subsequent source change invalidates evidence, rerun on the new head. Keep PR draft until certification. This is a temporary development-stage optimization, not a permanent reduction in release requirements.

| B07c | PKCS12 fixture tuple shape and native certificate/key/export checks; file-stream fixture allocation guards; target 51 of the 52 PHPStan diagnostics across the two files at 8169c33 | Submitted; exact reduction and QA pending; existing frozen-fixture assertion retained |

TYPE-01: accurately type fixture data and validate native false/error values before consumption. COMPAT-04: PHPDoc narrows actual return tuple; FLOW-02: retain interoperability, negative-case and frozen-format assertions. No production API or detector changes.

| B07d | Type benchmark parameter-provider shapes and guard native stream allocations in hashing, Pathwise interoperability and production-only smoke fixtures; target 51 PHPStan findings | Submitted; CI pending |

Verified B07c at 27e4490, [run 46837750920](https://github.com/infocyph/Epicrypt/actions/runs/46837750920): PHPStan 302, Psalm 1474 on each PHP version (combined reduction 294 from peak); all six QA jobs passed, mandatory functional/security checks passed; deferred certification remains open. TYPE-01/FLOW-02: validate native allocation errors and accurately type provider contracts without reducing assertions or analysis scope.

| B07e | Type four benchmark parameter providers, consolidate PAT mutable clock fixture, validate JWS JSON and native OpenSSL key fixture boundaries; target 61 PHPStan findings | Submitted; CI pending; benchmark workloads and negative assertions unchanged |

| B07f | Validate independent JOSE/OAuth fixture object and string boundaries, split JWS/JWE verification responsibilities, guard Runwire stream and borrowed lifecycle fixtures; target 77 PHPStan findings | Submitted; CI pending; preserve all independent algorithm/negative controls |

| B07g | Validate native crypto and decoded fixture boundaries for JWK, JWE, RSA migration, HKDF and protected files; consolidate signed URL clock fixture; target 50 PHPStan findings | Submitted; CI pending; preserve exact vectors and rejection controls |

| B07h | Finish typed parser, OAuth, refresh and JWKS fixture contracts, preserve security audit and failure assertions; replace tautological parser assertion with corpus completion count and constructor type assertions with configuration values | Submitted; CI pending |

| B08a | Reviewed native stream/file/cancellation exception paths and documented existing propagated exceptions in StreamIO, SecretStream, FileHasher and FileProtector; target 67 previously reported MissingThrowsDocblock diagnostics | Submitted; CI pending; no exceptions swallowed or behavior changed; check downstream propagation in later batches |

COMPAT-04 / TYPE-02: precise exception contract annotations derived from existing throw/rethrow paths, no global suppression. B07d–h submissions remain pending exact-head verification; older runs cancelled by subsequent pushes, documentation passed through B07h.

| B08b | Document existing JOSE encryption/decryption, JWK and JWS configuration/signature rejection contracts after reviewing throw sites and matching methods; target 85 prior MissingThrowsDocblock diagnostics | Submitted; CI pending; no runtime changes or suppression |

| B08c | Document precise OAuth scope/client, access-token, authorization-code and refresh-token exception contracts from reviewed throw sites; target 75 previous MissingThrowsDocblock diagnostics | Submitted; CI pending; no runtime changes or suppression |

| B07i | Final PHPStan queue part 1: typed artifact closures, native fixture boundaries, callback throw contract, unused benchmark setup, benchmark success check and precise in-memory return type | Submitted; CI pending |

Verified baseline: [46839748032](https://github.com/infocyph/Epicrypt/actions/runs/46839748032) at 04dbb69; only three analysis jobs failed. PHP 8.5 reports PHPStan 34, Psalm 1340. EXEC-02/FLOW-02/TYPE-01: preserve existing assertions and callback cancellation/exception propagation, no detector exemptions. Remaining PHPStan issues are below the usual batch size and will be closed in logical groups.

| B07j | Replace tautological assertions with concrete token, configuration and corpus checks; keep all conformance assertions; split JWE interop and refresh replacement predicates without changing behavior | Submitted; CI pending; certificate type-only test remains for targeted review |

| B08d | Document precise DPoP, OIDC ID-token validation, ECDSA DER codec, signed payload and JWT claims exception contracts after inspecting 77 reported throw sites and relevant callers | Submitted; CI pending; no runtime change or suppression |

COMPAT-04/TYPE-01/FLOW-02: native and propagated domain exceptions remain distinct; no generic exception replacement or weakened validation.

| B08e | Document PKCS12, signing-key readiness, JWT policy and authorization-code exception boundaries (60 prior diagnostics); replace PKI type-only assertion with positive trusted server and wrong-purpose negative controls | Submitted; verify new PKI assertions across supported PHP/OpenSSL versions |

| B08f | Move internal Auth policy and PAT manager tests into package-owned test namespaces (75 internal-access diagnostics at 04dbb69); import native Fiber explicitly; keep implementation internals internal and all test cases intact | Submitted; CI pending |

TYPE-01/COMPAT-04/FLOW-02: tests are package-owned internal consumers; use their real namespace rather than relaxing production internal visibility or disabling Psalm rules.

| B08g | Align remote JWKS, signed-payload temporal and refresh lifecycle tests with package-owned namespaces (67 prior internal-access findings); import all native class references explicitly | Submitted; CI pending; production internal visibility and all tests unchanged |

| B08h | Declare actual runtime ext-filter dependency and development-only ext-tokenizer; align README, reusable CI inputs, custom setups and production-minimal extension check (17 prior missing-extension findings) | Submitted; verify clean install and no-php.ini smoke test |

No new optional framework dependency. ext-filter is called by production URI, email and IP validators; ext-tokenizer is used by documentation snippet syntax tests. Keep tokenizer outside the runtime-only dependency contract. FLOW-02/TYPE-01: fix manifest/operational contract, not detector configuration.

| B08i | Put six package-internal JOSE, token-store, OAuth lifecycle and binary-key tests in their package namespaces (72 prior internal-access findings), preserve native class imports and helper behavior | Submitted; CI pending; no production visibility changes |

| B08j | Align 15 additional package-owned tests and authentication benchmark with internal namespace contracts (66 prior findings); explicit built-in imports; no production visibility or assertion changes | Submitted; CI pending |

| B07k | Final five PHPStan findings: retain malformed-token catches by declaring actual JSON/Base64 exceptions, pass serialized claims into artifact fixture closures, assert exact metadata exposure and secret absence; fix sole Pint import order issue | Submitted; CI pending |

Verified [46841947326](https://github.com/infocyph/Epicrypt/actions/runs/46841947326) at 1ad1b4d: PHPStan 5 (-29), Psalm 943 (-397) on PHP 8.5; 25 passed, 9 failed (3 analysis, 6 QA), 6 skipped. QA fails only on benchmark ordered_imports; no policy/catch removal or weakening of assertions. TYPE-01/COMPAT-04/FLOW-02: declare actual decoder failure contracts and preserve public malformed-input behavior.

| B08k | Specify asymmetric JWT, JWE key management, JWK certificate/public/OKP key and JWT parser exception boundaries, covering 70 prior MissingThrowsDocblock reports; include known decoder and caller propagation | Submitted; CI pending; no algorithm, rejection, or runtime changes |

TYPE-01/COMPAT-04: keep malformed data, invalid key material and configuration failures distinct; preserve public behavior and do not disable analyzer rules.

| B08l | Specify PAT, OIDC issuer/request/discovery/UserInfo and OAuth metadata/refresh grant failure contracts (66 prior findings); document signing failure propagation; no auth behavior changes | Submitted; CI pending |

| B07l | Correct B07k metadata assertion: non-backed enums are not JSON-serializable; assert direct exposed property values and exact keys without serializing enum objects | Submitted; CI pending |

Intermediate [46843057778](https://github.com/infocyph/Epicrypt/actions/runs/46843057778) on 1cbf996 was superseded; ten mutation shards failed their initial suite because KeyRingTest attempted JSON serialization of non-backed enums, not because mutation scores fell. Fix the test, retain the secret absence and exact public metadata assertions, and verify all shards on new head. No mutation thresholds changed.

| B08m | Specify borrowed Runwire lifecycle, remote JOSE peer/cache/body, purpose-token and signed-payload exception contracts and shared security-policy validators (58 prior findings); retain cancellation, invalid input and policy failures distinctly | Submitted; CI pending; no runtime changes |

| B08n | Add 21 missing Override attributes to verified fixture implementations (clock, store, resolver, cache, replay and subject contracts); no changes to fixture logic | Submitted; CI pending; remaining three overrides grouped with next test correction |

| B08o | Resolve remaining fixture overrides, internal namespace/access, native false returns and explicit closure result types (24 prior findings); use public Runwire RequestContext::create for mismatched-runtime test; preserve negative controls and clean temporary fixture | Submitted; CI pending |

| B07m | Correct signed-payload verify decoder exception documentation (previous B07k edit omitted the verify tags), remove impossible SignatureException catch around Base64-only decoding, align dynamic fixture decoder and key metadata guard with both analyzers | Submitted; CI pending |

Verified PHP 8.5 analyzer job [143331518401](https://github.com/infocyph/Epicrypt/actions/runs/46843896283/job/143331518401) at 4b32b4c: PHPStan 6, Psalm 817 (-126). Three QA jobs passed and remaining QA in progress at inspection; no other failure at that point. Intermediate [143330144010](https://github.com/infocyph/Epicrypt/actions/runs/46843556804/job/143330144010) had an intermittent PKCS12 baseline failure in phpseclib PFX::removePassword at line 303; not a mutation-score regression. Investigate B03 separately; no fallback, exclusion or lowered score applied.

| B08p | Specify native stream, file-protection and integrity hashing failure contracts, 71 prior MissingThrowsDocblock reports; preserve cancellation, framing failures, and atomic publication behavior | Submitted; CI pending |

Completed run [46843896283](https://github.com/infocyph/Epicrypt/actions/runs/46843896283) at 4b32b4c: 31 successful jobs, 6 intentionally skipped, 3 failed analyzers only. All mandatory QA and mutation workers passed on that head. Keep certification deferred until analysis reaches zero.

| B08q | Resolve OAuth artifact claim shape, URL component presence, token-status state shape and redundant constructor storage diagnostics; maintain existing fail-closed validation | Submitted; CI pending |

Verified [46845073509](https://github.com/infocyph/Epicrypt/actions/runs/46845073509) at 1058f2f: 31 successful, 6 skipped, 3 analyzer failures; PHPStan passes, Psalm 708 on each PHP version (574 missing throws). Certification remains deferred.

| B08r | Document actual exception propagation in crypto primitives, key derivation, random generation and string hashing (67 previous direct findings across 11 files); include callers and preserve existing runtime checks | Submitted; CI pending |

TYPE-01/COMPAT-04/FLOW-02: distinguish key, nonce, ciphertext, configuration and operational failures; no executable-code changes or analyzer policy changes.

Verified [46848823817](https://github.com/infocyph/Epicrypt/actions/runs/46848823817) at 99935da: 31 passed, 6 skipped, 3 analysis failures; PHPStan passes, Psalm 666 (-42 net; 532 missing throws). New caller reports exposed by accurate primitive contracts are pending.

| B08s | Protected payload/envelope/string protection, password and wrapped-secret exception propagation (64 previous direct findings); preserve serialization and crypto behavior | Submitted; CI pending |

TYPE-01/COMPAT-04: document existing wrapping and decoding failure boundaries; no executable changes.

| B08t | Key candidate and payload encoding, purpose token, key rotation, CSRF and signed URL exception contracts (53 previous direct findings); keep rejection and key eligibility unchanged | Submitted; CI pending |

TYPE-01/COMPAT-04: preserve token, configuration and argument error distinctions. Independent source groups use the last verified 99935da diagnostics; B08s result pending, reconcile latest head before further counts.

Verified [46849717083](https://github.com/infocyph/Epicrypt/actions/runs/46849717083) at b9cf1e1: 31 passed, 6 skipped, 3 analysis failures; PHPStan passes, Psalm 649 (-17 net; 515 missing throws). Caller diagnostics expanded, particularly in tests and benchmarks. Continue source contracts before dependent call sites.

| B08u | Certificate inspection, validation, OpenSSL staging/signing and PEM exception propagation; 34 prior direct findings, plus callers; native return checks retained | Submitted; CI pending |

TYPE-01/COMPAT-04: existing native error and cleanup behavior unchanged; broad Throwable rethrow reflects existing staging cleanup, not a new suppression. EPC-002 independent failure reproduction still pending.

| B08v | Key exchange and key pair generation failure contracts including public interfaces, OpenSSL and sodium paths; remaining certificate exception diagnostics | Submitted; CI pending |

TYPE-01/COMPAT-04: describe implementation failure contracts at the interface and forwarding boundaries; preserve native key validation and key erasure. B08u CI pending.

| B08w | OAuth authorization, consent and client records, refresh-token claims and personal-token record/policy exception contracts (61 prior diagnostics); no validation or persistence changes | Submitted; CI pending |

TYPE-01/COMPAT-04: preserve authorization scope, lifetime, revocation and identity validation. B08u/v CI pending; no reduction assumed until verified.

| B08x | OAuth client secret/assertion, DPoP, capabilities, response and error boundaries, OIDC state and PAT ability validation; 37 prior direct reports | Submitted; CI pending |

TYPE-01/COMPAT-04: document existing policy violations without changing token validation, revocation or response semantics. Prior CI 649; subsequent batches pending verification.

| B08y | OAuth and OIDC service issuance, token rotation, request parsing and policy normalization failure contracts (42 prior direct reports); preserve cleanup and error responses | Submitted; CI pending |

TYPE-01/COMPAT-04: retain existing authorization revocation on failure, invalid-token handling and protocol rejection. Broad rethrows reflect existing host/store failure propagation and do not alter execution. Reconcile newly exposed callers against latest CI.

| B08z | JOSE key import/export, thumbprints, remote JWKS configuration, algorithm selection and AES wrap/content cipher failure contracts (46 prior direct reports); preserve algorithm and validation policies | Submitted; CI pending |

TYPE-01/COMPAT-04: retain key validation and input/size rejection; no cryptographic operation changes. Reconcile cumulative latest CI before further counts.

| B08aa | Address non-throws type/control-flow diagnostics at JWT replay, DPoP URI, OAuth temporal, JWKS shape, signed URL shape and cache TTL boundaries | Submitted; CI pending |

TYPE-01/SEC: pass the already validated non-null JWT policy into private replay checks, use explicitly validated URI components, preserve optional nbf semantics and strict zero/false cache handling. No policy loosening; signed URL and JWKS doc shapes reflect actual accepted input. Keep all existing security regressions active.

| B08ab | JWE/JWS serialization and signing, symmetric JWT, DPoP and opaque token failure contracts; preserve mode checks, bounded parsing and signature handling | Submitted; CI pending |

TYPE-01/COMPAT-04: differentiate configuration, malformed token, signature encoding and JSON failures. Caller propagation will be reconciled with cumulative CI results; no suppression or executable change.

| B08ac | Restore non-empty EdDSA key contract with explicit validation and align signed URL parser/consumer shapes | Submitted; CI pending |

CI on ea73a9c: [46851380942](https://github.com/infocyph/Epicrypt/actions/runs/46851380942), 31 passed, 3 analysis failures, 6 previously deferred/skipped; Psalm 532 (649 prior), PHPStan 2 (EdDSA). B08ac explicitly checks non-empty raw keys, retains exact length checks, and aligns private URI shape annotations. No gate changes.

| B08ad | Fixture failure handling, permission verification, resource ownership, throwing resolvers, token shape and persistent-host environment parsing | Submitted; CI pending |

TYPE-01/TEST: directory enumeration failure now fails rather than passing empty results; permission reads are explicitly checked; stream ownership still asserted; throwing resolver return types are precise. No production changes or test removals.

| B08ae | Purpose tokens, symmetric cipher encoding, generator guards, password option and JOSE exception propagation | Submitted; CI pending |

TYPE-01/COMPAT-04: 46 explicit method-level exception annotations for already existing failure paths, including forwarding boundaries; executable PHP unchanged.

| B08af | OAuth consumer, token artifact, validation, introspection, revocation and endpoint propagation | Submitted; CI pending |

TYPE-01/COMPAT-04: 22 method-level exception annotations based on latest caller diagnostics; no endpoint error-policy changes or production execution changes.

| B08ag | Certificate, crypto, data protection and generation benchmark exception contracts | Submitted; CI pending |

TYPE-01/BENCH: 53 precise exception annotations mapped to existing benchmark methods and setup calls from run 46851380942. Attributes, timed operations and benchmark inputs unchanged.

| B08ah | JOSE, password, security and token benchmark exception contracts | Submitted; CI pending |

TYPE-01/BENCH: 43 exception annotations for existing benchmark methods and setup calls from run 46851380942. Benchmark timing, input, and framework attributes retained.

| B08ai | Independent JOSE and OAuth interop, parser-property and lifecycle fixture contracts | Submitted; CI pending |

TYPE-01/TEST: 37 method-level exception annotations on test helper functions, mapped to actual diagnostic sites from run 46851380942. No test cases, fixtures, or execution logic changed.

| B08aj | Authorization code, client assertion, refresh, OIDC and PAT test helper contracts | Submitted; CI pending |

TYPE-01/TEST: 21 method-level exception annotations on 10 test files. Preserve fixture execution and all assertions. Existing report sites from run 46851380942 mapped to named function boundaries.

| B08ak | OAuth and PAT in-memory stores and store-conformance exception contracts | Submitted; CI pending |

TYPE-01/TEST: 15 explicit exception annotations on 8 store support files from run 46851380942. No changes to persistence, state, or conformance assertions.

| B08al | Correct QA namespace regression and default password option exception boundary | Submitted; CI pending |

Verified [46853122315](https://github.com/infocyph/Epicrypt/actions/runs/46853122315) at f52c293: Psalm 207 (down from 532), PHPStan 3, six QA failures from one unqualified fixture exception, 25 passing, 6 skipped. Construct default password options inside the constructor so both analyzers see the true exception boundary; explicit null now selects the same defaults as omission. No hashing option or algorithm changes.

| B08am | Native OpenSSL output contracts and fixture guards | Submitted; CI pending |

TYPE-01: retain native success/failure checks, require non-empty successful exports/signatures, and avoid redundant type assertions after successful native calls. Native failure fixtures still fail immediately. Exact OpenSSL private-key tuple documented.

| B08an | Remaining JOSE, OAuth and PAT caller contracts | Submitted; CI pending |

TYPE-01: 21 explicit propagated exception annotations, covering existing signing and key resolution failure paths; executable source unchanged.

| B08ao | Reconcile benchmark caller propagation | Submitted; CI pending |

TYPE-01/BENCH: 21 distinct exception annotations from run 46853122315; benchmark inputs, attributes and timed operations unchanged.

| B08ap | Mark externally consumed protocol, crypto, password and token capabilities as public API | Submitted; CI pending |

COMPAT-04: preserve public classes and their callable methods rather than deleting them based on repository-local reachability. Existing documented capabilities (OAuth resource validation, binary codec, compromised-password adapter, rotation, payload and key-exchange results) and OIDC host-facing issuance remain supported. API markers describe external use; no issue suppression or execution change.

| B08aq | Preserve published exception hierarchy and external catch/extension contracts | Submitted; CI pending |

COMPAT-04: identify 16 public exception types as API. Existing non-final exception classes remain extensible rather than introduce a needless compatibility break; see docs/error-handling.rst. No suppression, finalization, or execution change.

| B08ar | Optional nbf presence, versioned payload shape, benchmark numeric and PSR cache fixture contracts | Submitted; CI pending |

TYPE-01/SEC: preserve optional nbf semantics including rejection of explicit null, verify exact payload part counts, use explicit timing arithmetic and reject invalid cache key types instead of narrowing the PSR interface. Existing workload checks retained.

| B08as | Remaining authentication and conformance test-helper failure propagation | Submitted; CI pending |

TYPE-01/TEST: 20 explicit annotations on named helpers and overrides based on run 46853122315. Preserve conformance assertions and fixture execution.

| B08at | Remaining PKI, stream, fuzz and remote JOSE fixture helper failure contracts | Submitted; CI pending |

TYPE-01/TEST: 11 exception annotations describe explicit fixture failure and cancellation paths. Existing runtime checks and test assertions unchanged.

| B08au | PHPBench discovery and fixture initialization contracts | Submitted; CI pending |

BENCH/TYPE-01: annotate actual external reflection entry points, initialize reusable fixture services and typed fields, keep expensive key generation and file writes in setup outside measured operations, and fail explicitly on native certificate parse failure. All subject names, iteration counts and workload attributes retained; performance equivalence still requires matched benchmark verification.

| B08av | Centralize bounded JSON serializability guard and compose PSR-18 mock transport | Submitted; CI pending |

TYPE-01/SEC: preserve JSON_THROW_ON_ERROR, depth limits, and exception wrapping while checking the native output explicitly; remove test inheritance from the deprecated HTTPlug interface, retain actual mock request recording and peer-set assertions. No production transport substitution. Align benchmark member order.

| B08aw | Reconcile native OpenSSL output postconditions and bounded JSON encoding across both analyzers; fix Pint import ordering | Submitted; CI pending |

Verified [46856944494](https://github.com/infocyph/Epicrypt/actions/runs/46856944494) at 500b472: Psalm 46 (207 previously), PHPStan 19, QA Pint reports three files. Document actual string output after native successful export/sign (no unsafe casts); keep explicit native boolean and non-empty checks. JSON encoder returns its native result, preserves JSON_THROW_ON_ERROR and positive depth contract. All existing runtime checks remain active.

| B08ax | Reconcile residual caller exceptions from 46856944494 and immediate forwarding boundaries | Submitted; CI pending |

TYPE-01/TEST: 37 explicit exception annotations; source execution unchanged. Includes JOSE setup, OAuth artifact issuance/rotation, PSR-16 test doubles and independent interop fixture callers. Verify both analyzers again on cumulative head.

| B08ay | Final ordinary Psalm/Pint corrections | Submitted; exact-head verification pending |

- B08ay: CI 46857812027 confirms PHPStan zero and 16 Psalm findings (five ordinary, eleven security); QA Pint rejects the empty projector constructor layout. Use explicit property initialization, consolidate native encrypted-key fixture export without redundant assertions, and declare strict-cache bulk-operation exceptions. Security findings handled independently.

| B08az | Eliminate arbitrary CLI fixture paths in both independent interoperability harnesses | Submitted; exact-head verification pending |

- B08az: retain independent Node/PHP interoperability coverage and isolate secret-bearing files in a fresh mode-0700 working directory with umask 077 and cleanup. Test scripts accept only produce/consume; fixed filenames replace attacker-controlled path parameters. No taint suppressions.

| B08ba | Native RFC 3394 AES wrap and legacy runtime compatibility | Submitted; exact-head verification pending |

- B08ba: OpenSSL 3 supports dedicated id-aes256-wrap; PHP 8.4's OpenSSL implementation does not set EVP_CIPHER_CTX_FLAG_WRAP_ALLOW, so older OpenSSL retains the RFC 3394 single-block construction using the existing phpseclib AES backend with one cipher instance per operation. No fallback after an integrity failure. Preserve input bounds, default RFC IV and exact output lengths, existing known-answer and independent interoperability tests; add tamper rejection. Native wrap reduces PHP round-loop overhead. Legacy runtime coverage and matched performance verification remain outstanding. This is a standards-preserving implementation change, not an ECB message-encryption allowance.

| B08bb | Use X.509 fingerprint API for RFC 7517 certificate metadata | Submitted; exact-head verification pending |

- B08bb: keep legacy x5t and SHA-256 x5t#S256 metadata for interoperability; use the certificate-specific OpenSSL fingerprint API on already parsed certificate objects. Continue checking both supplied fingerprints and actual public-key equality. Remove repeated leaf DER/base64 conversion and certificate parsing from validation; preserve certificate parsing/export checks. SHA-1 remains only the required legacy x5t identifier, not the basis of trust. Existing mismatch tests remain; add SHA-256 DER and x5t shape assertions.

| B08bc | Resolve exact-head residual type and code-style findings | Submitted; exact-head verification pending |

- B08bc: run 46859288634 confirms independent JOSE/OIDC interoperability, all mutation jobs and Pest on PHP 8.4 stable passed; analysis PHPStan 7 and Psalm 2 (zero security findings). Resolve explicit CLI argument initialization, test fixture shape guards, redundant leaf-null check, helper exception documentation and Pint/Rector constructor/member ordering. No analyzer configuration changes.

| B08bd | Final Pint spacing and verified analyzer closure | Submitted; exact-head QA pending |

- B08bd: run 46859854982 passed all three PHP 8.4/8.5/8.6 Analysis jobs (PHPStan and Psalm, zero findings), independent interoperability and mutation/other active checks. Six QA jobs report final Pint blank-line finding. Correct the formatting only. Keep deferred performance/acceptance gates until active QA passes; release certification remains open.

| B11c | Restore deferred performance and release certification gates | Submitted; full matrix pending |

- B11c: exact-head run 46860263666 at 5a256cf completed with 34 successes, 0 failures and 6 skips. All six QA and three Analysis jobs passed on PHP 8.4/8.5/8.6; independent JOSE/OIDC interoperability, mutation and active runtime checks passed. Mark B06–B08 closed for that verified head. Restore reusable benchmark, release candidate acceptance, matched Alpine FPM acceptance and authentication performance jobs; keep original event gating and thresholds. No claim of full release certification until the restored matrix passes. B01–B04, B09–B13 remain subject to their recorded acceptance criteria.

| B11d | Reconcile release processor types and extend custom runtime matrices to PHP 8.6 | Submitted; full CI pending |

- Verified run 46860776668 on 76cec22: all QA, analysis, benchmark and auth-performance jobs passed; release processor changes BinaryKey, StreamIO and SignedUrlGuard. Match inferred internal contracts without removing native stream validation or key length checks. Add 8.6 to production-only and persistent-host matrices. Fixed-host and AEGIS environment versions retained pending matched-performance review. Four previously deferred gates restored in B11c; their acceptance is not assumed. No thresholds or tool rules changed.

| B01b | Bound approved DNS sets and reject IPv4-concealing transition prefixes | Submitted; CI pending |

- Reviewed Runwire 4.0.1 DialOptions, OutboundAddressPolicy, Http1OutboundClient and dispatcher: public-range checks are insufficient to authorize a previously approved set unless the dialer itself is constrained. Select optional PHP 8.4/libcurl transport using CURLOPT_RESOLVE plus CURLOPT_PREREQFUNCTION (before HTTP request transmission), no independent DNS, redirects or proxies, original TLS identity. See https://www.php.net/manual/en/curl.constants.php and https://curl.se/libcurl/c/CURLOPT_PREREQFUNCTION.html. Do not require curl for core crypto. Add DNS answer count bound and align IPv6 transition rejection with Runwire; positive and independent socket tests still required in B02.

| B02b | Add optional concrete libcurl approved-peer transport | Submitted; independent socket proof pending |

- Use fresh connections, CURLOPT_RESOLVE for exact DNS authorization, CURLOPT_PREREQFUNCTION for actual connected address and port before HTTP bytes, TLS verification, no proxy/redirect/reuse, bounded header/body/timeout, cancellation checks and fixed GET behavior. Share public-peer validation with resource boundary. New adapter is optional synchronous infrastructure, with curl in development/suggest only; core production extensions unchanged. It does not claim asynchronous Runwire behavior. Independent network evidence and analyzer/release acceptance remain mandatory.

| B02c | Independent network namespace HTTPS regression | Submitted; hosted verification pending |

- Isolated Linux namespace with no external route, approved globally formatted IPv4/IPv6 loopback-interface addresses and a separate private listener; OS hostname resolution deliberately points to private listener. Test actual HTTPS authority, original TLS hostname, re-resolution and mixed-answer denial, redirect denial, unapproved literal, body bound and proxy environment. Independent server logs must show three approved IPv4 requests, one approved IPv6 request and zero private requests. No external destination contacted. Real mid-transfer cancellation evidence still outstanding; borrowed-context checkpoints covered separately.

| B03b | Reproduce original encrypted-key direct-CA fixture and harden individual certificate boundary | Submitted; CI pending |

- Original consumer workload at c5c5efa qa/workloads/ecosystem-contracts.php:156 uses encrypted RSA CA/leaf and directly trusted root. Add same positive chain and foreign-root/wrong-purpose negative controls. Reject multiple PEM blocks hidden inside one trust/leaf input, canonicalize before duplicate fingerprinting, surface cleanup failures; retain portable parser and native boolean/operational return semantics. No actual private keys written by verifier. Staging-failure and expiry/tamper evidence still pending.

| B03c | Independent OpenSSL expiry, tamper and partial staging-write fault injection | Submitted; CI pending |

- Real OpenSSL CLI fixtures generated within hosted private temporary directory; valid direct chain, explicitly expired leaf and signature tamper controls, and OS file-size limit forces partial intermediate bundle write after trust staging. Verify both staging directories are empty after successful/failed runs. No production test seam or assertion weakening. Original encrypted-key consumer regression is separately covered by B03b.

| B04a | Isolate detached signature and consent failure root causes; add exact upstream contract regressions | Submitted; CI pending |

- EPC-003: job 139376666115 fails before Epicrypt invocation; consumer ecosystem-value-crypto.php:106 contains 65 hex characters (one extra 4). RFC 8032 §7.1 TEST 1 uses a 64-digit seed. Add independent known-answer test with correct seed, public key, signature and tamper denial. Consumer fixture needs correct seed and length guard before native call.
- EPC-004: job 139376672925 reaches consent-lifecycle.php:108, inside intentional unknown/duplicate scope rejection, after positive mapped scopes and alias assertions. Consumer catches InvalidArgumentException or obsolete Foundation Auth Exception OAuthException, but actual OAuthProtocolException extends RuntimeException and carries error=invalid_scope. Add Epicrypt regression with registered profile.read/export/alias and reject unknown/duplicate; no scope loosening. Consumer catch must use OAuthProtocolException and assert invalid_scope; PAT 25P02 remains Foundation-owned. Separate consumer handoff and published-package rerun still required.

| B11e | Reconcile second-stage processor inference for internal binary keys and stream contracts; original guard semantics retained at public entry points | Submitted; exact-head CI pending |

| B03d | Record real OpenSSL positive expiry tamper and partial-write controls passed in job 143401578949; correct PKI member ordering and smoke output style | Submitted; exact-head CI pending |

| B04b | Validate the independent RFC 8032 seed before invoking native sodium; preserve known-answer and tamper assertions | Submitted; exact-head CI pending |

| B02d | Fix namespace hosts accessibility and preserve independent listener diagnostics; align smoke and public-unicast style | Submitted; exact-head CI pending |

| B02e | Separate validated HTTP origin/target construction, exact peer admission and bounded response collection; fixed media header values, no suppression | Submitted; exact-head CI pending |

- Run 46864276582 reported transport complexity, callback/style, header/URL taint and native signature fixture issues. Reconstruct URL only from validated scheme, host, port and request target; reject ambiguous numeric hostnames and control/delimiter injection; retain independent DNS pin, actual connected peer and TLS verification. Header values selected from fixed JOSE media types, not untrusted concatenation. No static-analysis bypass or annotation hiding SSRF/file findings; verify remaining analyzer flow on new head.

| B02f | Classify approved redirect and TLS identity denial before stale fallback; independent run 46865684828 proved pinned IPv4 and redirect reached only approved listener, redirect fixture needed explicit empty body framing | Submitted; exact-head CI pending |

| B05c | Reconcile runtime dependency documentation and record prior lowest/stable PHP verification; run 46860776668 jobs 143389445254 and 143389445266 installed Runwire 4.0.1 Pathwise 4.3 phpseclib 4.0.4 Nyholm 1.8.3 mock-client 1.6.1 PSR clock 1.0.0 HTTP client 1.0.3 factory 1.1.0 cache 3.0.0; current optional curl matrix pending | Submitted; exact-head CI pending |

| B02g/B07/B08 | Restore PHP-native TLS error classification, separate HTTP origin from validated origin-form request target, split transfer status validation from response collection and correct stream guard input contracts | Submitted; hosted verification pending |

- Run 46866099156 at 4356b37: 42 successes, 8 failures, 2 skips. PHPStan 2, Psalm 5; independent HTTPS fails on missing PHP constant. Preserve exact peer pin, TLS and no redirects/proxy, no taint suppression. Treat TLS handshake/certificate failures as policy denials. Preserve stream runtime validation. No assertion weakening. Performance issues remain open.

| B02h | Model validated origin-form and DNS pin values at exact cURL option boundary; preserve mixed stream boundary | Submitted; hosted verification pending |

- Run 46873584088: independent HTTPS job 143433850568 passed with IPv4/IPv6, TLS and zero private dispatch; QA 6/6 passed. PHPStan 1 and Psalm 4 taint reports; PHPForge processor inferred resource despite runtime mixed guard. Explicit mixed contract and non-empty origin-form; restrict path/query to RFC 3986 characters and complete percent triplets, reject network-path and ambiguous path delimiters. Narrow Psalm taint escape contracts describe only validated origin-form and DNS pin values; no raw URI declassification, global suppression, sink suppression or configuration change. Retain exact pre-request kernel peer comparison and isolated network regression. Independent active cancellation remains open.

| B02i | Independent origin-form and mid-transfer borrowed deadline regression | Submitted; hosted verification pending |

- Extend isolated HTTPS fixture with exact percent-encoded query positive control, ambiguous network-path denial, and active Runwire request deadline: server starts sending, waits seven seconds before completion; caller must receive CancelledException within five seconds, without completing caller-owned request. Ten-second transport timeout ensures cancellation is independent of transport timeout. Require exact independent listener logs, five approved IPv4 requests, one IPv6 request and zero private dispatch.

| B11f | Temporarily defer only matched Alpine FPM measurements on remediation PR | Submitted; exact-head CI pending |

- Maintainer requested functional implementation and green before performance review. Other PRs continue running matched-host acceptance normally. For this branch add the `performance-certification` label to re-enable the unchanged matrix; labeled/unlabeled events trigger CI. Restore unconditional PR acceptance before merge and complete B10/B13 with recorded evidence. Reusable benchmarks, authentication evidence, release candidate guard, independent HTTPS/PKI/interoperability, analysis, QA, mutation and runtime checks remain active. No threshold or workload changes. Prior run 46866099156: unstable baseline/candidate spreads and 2.877% median successful-RPM regression remain open; a skipped matrix is not release green.

| B12a | Update README and migration/security documentation for approved-peer cURL, Runwire 4, v3 cache namespace and PKI denial semantics | Submitted; documentation CI pending |

- No release version selected. No claim of all-format audit closure; documentation describes the specific boundary changes. Final documentation/packaging audit remains open.

| B12b | Fix Sphinx migration section underline reported by run 46875455477 | Submitted; documentation CI pending |

| B09a1 | Review OAuth authorization, refresh, access token and durable store contracts; fix issuance clock race | Submitted; exact-head CI pending |

- Inspected AuthProtocolPolicy, OAuthAuthorizationRequestValidator, OAuthAuthorizationCodeConsumer/Issuer, RefreshTokenManager/StoreInterface, OAuthAccessTokenService/StatusStoreInterface, OAuthAuthorizationStoreInterface, AuthorizationCodeStoreInterface, OAuthAuthorizationRecord and JWT claim/policy/validator temporal contracts. OAuthAccessTokenService previously sampled TTL before authoritative store lookup, then sampled the clock again inside JwtClaims::issue; a slow lookup or uniqueness retry could produce an exp after authorization expiration, which the validator rejects. Recheck authorization on each issuance attempt, sample once after lookup and construct claims with a capped absolute expiry, preserving random JTI and claim validation. Add deterministic clock-advancing store regression and reject expiry during lookup. Full Auth module and other file-by-file review remain open. No performance optimization claimed.

- Consumer fixture corrections: [experiment commit 3f6e5a6](https://github.com/infocyph/infbyte-app-experiment/commit/3f6e5a62d7cf5646933e94040df953c9bdff03b8) corrects RFC 8032 seed and exact Foundation invalid_scope exception handling, preserving negative controls. Published-package retest pending; PAT transaction remains Foundation-owned.

| B02j | Remove prohibited taint directives; enforce exact PSR-7 request-target consistency and preserve origin form in native URL | Submitted; exact-head CI pending |

- Run 46875693953: PHPStan zero; Psalm two residual URL taint reports; QA six failures from Skip Directive Scanner explicitly rejecting all four narrow taint annotations. Removed them entirely; no policy change. The peer regression failed because Nyholm normalized the URI double slash to a single slash before dispatch, not because a private peer was reached. Test explicit withRequestTarget network-path override and require exact match with validated URI-derived origin-form. Use one validated URL and PATH_AS_IS, retain DNS pin, pre-request connected-peer identity, no redirect/proxy, TLS and bounded response. Analyzer must still certify; any remaining static model discrepancy stays a blocker rather than silently bypassing it.

| B09a2 | Correct typed PHPUnit mock expectation for the authorization-clock regression | Submitted; hosted verification pending |

- Run 46876721970 at b04a9f3 completed with 38 successful, 4 failing and 3 skipped jobs. Independent HTTPS job 143444771173 passed, including active borrowed cancellation and exact encoded query; all QA jobs passed. Analysis reported two PHPStan and one Psalm mock-contract findings, plus two Psalm cURL URL taint reports. Correct mock expectation without weakening assertions; residual transport findings remain open. Performance deferral remains explicit.

| B02k | Bind the original policy-approved URI explicitly to the pinned peer set and reject altered PSR request authority or target | Submitted; hosted verification pending |

- The previously introduced transport interface is unreleased. Pass the original approved URI as an additional argument; derive the actual cURL URL only from its validated components, and require equality with the PSR-17 request URI, Host and origin-form target. This prevents a factory or direct transport caller from substituting a different hostname that happens to resolve to the same approved address. Canonical URI strings must survive PSR-17 construction unchanged; documentation and test adapters updated. No taint directives or scanner exceptions. Independent listener regression covers authority substitution with no extra dispatch. Static certification still pending.

| B07z | Remove redundant upper port check following native URL parsing | Submitted; hosted verification pending |

- Run 46877984348: independent approved-peer HTTPS and documentation passed. PHPStan reports one impossible upper-bound comparison because parse_url rejects ports above 65535; retain explicit zero-port rejection. Psalm reports two flows: DNS answer to CURLOPT_RESOLVE and discovery JSON to CURLOPT_URL (file sink). Do not bypass taint analysis; native approved-peer and HTTP-only protocol enforcement remain enabled. Composer codeload HTTP 429 caused dependency setup failures in jobs 143449763533 and 143449763604; rerun on a clean hosted run. Full semantic review and certification remain open.

| B09a3 | Cap authorization-code expiration and resample time after durable store operations | Submitted; hosted verification pending |

- AuthorizationCode::issue and AuthorizationCodeArtifact::issue now accept an optional absolute expiry ceiling; OAuthAuthorizationCodeIssuer supplies authoritative expiration and refuses a code expired during persistence, revoking authorization via its existing failure path. OAuthAuthorizationCodeConsumer rechecks time after both authority reads and rejects expiration during consumption; atomically consumed codes are not reusable. Two deterministic clock-advancing store tests cover delayed issuance and expiry during consume. Existing API calls remain compatible; no persisted format change. Review of remaining Auth files continues.

| B02l | Unify ambiguous hostname policy and reject malformed issuer and JWKS configuration before DNS | Submitted; hosted verification pending |

- RemoteJwksConfiguration now rejects query-bearing issuer identifiers, zero ports, raw controls/spaces, ambiguous numeric DNS spellings and localhost aliases. Explicit JWKS query parameters remain supported. The same internal DNS-name policy is used for configuration allowlists, cURL destination validation and DNS pin entries; no new public class or permissive fallback. Added six negative URI fixtures and issuer/JWKS query controls. No change to taint scanner policy.

| B09a4 | Consolidate repeated authoritative authorization matching to keep consumer complexity within PHPForge limit | Submitted; hosted verification pending |

- Run 46879034935: all six QA configurations and independent HTTPS passed; PHPStan reports cognitive complexity 13 in the newly hardened consumer, with no remaining port-range finding. Consolidate the repeated matching lookup; retain the same post-lookup clock checks, exact identity matching, activity, expiry and atomic consume semantics. Two cURL taint diagnostics remain open. No complexity threshold change.

| B09a5 | Harden OAuth client-secret verification and client-identity admission | Submitted; hosted verification pending |

- Reviewed OAuthClientAuthenticator, OAuthClientAssertionValidator, OAuthClientStoreInterface, OAuthClientSecret, OAuthClient, OAuthResourceAccessTokenValidator, OAuthDpopValidator and PasswordHasher. The OAuth client-secret verifier bypassed PasswordHasher's existing bcrypt length guard: reject over-72-byte inputs for imported bcrypt hashes to prevent suffix-truncation equivalence; Argon2id policy unchanged. Reject empty, oversized or control-containing client IDs before storage lookup, and fail closed if a host adapter returns a record with a different case-sensitive ID. Regression tests verify valid credentials, rejected suffix, malformed IDs without I/O, and mismatched store identity. No blanket analyzer suppression or threshold changes.

| B09a6 | Separate credential binding validation from authoritative consumption | Submitted; hosted verification pending |

- Run 46879580615 PHP 8.5 analysis still reported complexity 13 after the first matching helper extraction. Separate public credential binding validation from private atomic consumption, preserving all statuses and time checks. Independent HTTPS passed. Two existing transport taint reports remain, with no suppressions.

| B09a7 | Preserve absolute personal-token expiry across uniqueness retries and bound listing before dispatch | Submitted; hosted verification pending |

- Reviewed OpenIdAuthorizationRequestValidator, OpenIdIdTokenIssuer, OpenIdInteractionPolicy, OpenIdTokenResponseExtension, OpenIdUserInfoProjector, PersonalAccessTokenManager/Policy/Record/StoreInterface/UsageStoreInterface. PAT issuance reused a relative TTL after a fresh clock sample and retry, extending an explicit absolute expiry. Construct claims with the original expiry, fresh issuance timestamp and random JTI, validating lifetime policy for each attempt. Enforce existing 1–1000 listing contract at the manager boundary before adapter I/O. Add retry and invalid-limit regressions. Foundation transaction ownership remains out of scope. No completed-audit claim for other modules.

| B09a8 | Complete exact client and authorization identity checks across OAuth endpoint boundaries | Submitted; hosted verification pending |

- Run 46880362551 at 0fc5523: 38 successful, 4 failed, 3 skipped. All three PHPStan jobs passed, Psalm two transport findings only (DNS pin and HTTP URL), all six QA variants, independent interop, peer acceptance and mutation tests passed. No Composer 429 on this revision. Reopen release gate until exact-head zero. Reviewed OAuthAuthorizationRequestValidator, OAuthTokenEndpoint, OAuthRevocationEndpoint, OAuthIntrospectionEndpoint, OAuthAccessTokenService, OAuthAuthorizationRecord, OAuthClientAssertionValidator and test contracts. Apply the exact-client check consistently to authorization/token/revocation lookups and require the exact authorization ID in access-token issuance and verification, not merely equal scopes/subject/client. Reject incorrect host-store records fail closed. Added negative authorization redirect and issuance regressions. No new interface or storage schema.

| B02m | Reject PHP programming errors rather than silently serving stale JWKS; independent forbidden-scheme controls | Submitted; hosted verification pending |

- Reviewed both taint traces from Psalm 7.24.1 in run 46880362551: DNS result to CURLOPT_RESOLVE and discovery response through validated URI to CURLOPT_URL. Runtime peer selection is restricted to public numeric answers and kernel-connected peer/port admission, and curl protocols are restricted to HTTP(S) with separately validated URI components. The static model has not proven these boundaries. Earlier annotations were rejected by PHPForge; do not introduce allowlists, suppressions or artificial taint-disconnecting transformations. Added explicit non-HTTP scheme controls to independent HTTPS acceptance and two stale-cache regressions: PHP TypeError from transport or resolver must propagate, not appear as ordinary refresh failure. Ordinary recoverable exceptions retain bounded stale behavior. Remaining analyzer model work is open.

| B09b1 | Bound JOSE duplicate-key preflight before native JSON allocation | Submitted; hosted verification pending |

- Inspected JwtToken, JosePolicy, AesKeyWrap, JweContentCipher, JwkThumbprint, JwsGeneralDocument, JwtReplayStoreInterface, JwtVerificationResult, OpaqueToken, AsymmetricJwtAlgorithm, SymmetricJwtAlgorithm, JwtFailureReason, JwtProfile and JwtReplayMode. Previously the duplicate-key scanner ran before native depth validation, allowing arbitrarily deep object-stack allocation within the byte ceiling and repeatedly copying whole per-object key maps. Bound both object/array nesting and the object-key/comma lower bounds on total members before allocation; maintain exact native JSON and recursive member checks, in-place per-container duplicate tracking and distinct array/object structure. Regression cases cover deep arrays, wide arrays, escaped duplicate keys, unbalanced structures and exact-limit valid input. Remaining Token module sources and tests still require semantic review. No performance claim.

| B02n | Apply release-processor-confirmed import ordering correction | Submitted; hosted verification pending |

- Run 46882256407 independent approved-peer HTTPS passed, including forbidden schemes. PHP 8.5 PHPStan passed; same two Psalm reports. QA Pint and release processor rejected Exception import ordering in B02m. Correct exact formatting and remove an extra closing-class blank line in B09b1. No logic change. Superseded runs cancelled by normal concurrency policy.

| B09b2 | Enforce distinct cryptographic verification keys in general JWS quorum checks | Submitted; hosted verification pending |

- Reviewed Jws, JwsSignature, JwsGeneralDocument and Jwe serialization/recipient paths. General JWS previously counted verifier array indexes, allowing one signing key to satisfy a threshold through duplicate verifier instances, repeated signatures or alternate key IDs/algorithms. Track consumed canonical verification-key identities instead; HMAC and Ed25519 use raw key identity, RSA/EC use native canonical public-key representation. The private quorum map is not exposed; no raw key or fingerprint is logged. Retain existing independent verifier matching and threshold bounds. Added duplicate same-instance, separate-instance, same-secret alias, same-RSA-key cross-algorithm and one-key positive regressions. Existing distinct-signature interoperability remains mandatory. Document the intentional rejection of insecure duplicate-key quorums; review other JWS/JWE profile questions separately.

| B09b3 | Correct mutable JSON stack type and literal character-set membership | Submitted; hosted verification pending |

- Run 46882887371: all six QA variants and independent HTTPS passed with B09b1. PHPStan reported one by-reference list-output type issue; Psalm reported the same mutable list constraint and a literal str_contains argument in addition to the two pre-existing cURL taint reports. Use the actual integer-keyed mutable stack contract, array_key_last for the current container, and exact literal-character membership. Preserve parser depth/member limits and duplicate-key behavior. Recheck all analyzers and new quorum regressions together.

| B00b | Reconcile batch states with completed hosted evidence and record exact analyzer blocker | Tracker updated |

- Baseline for completed functional evidence: [run 46880362551](https://github.com/infocyph/Epicrypt/actions/runs/46880362551), 38 success, 4 failed (same two Psalm reports across analysis and release candidate), 3 skips. All six QA variants, production-only declared extensions and borrowed Runwire PHP 8.4/8.5/8.6, independent JOSE/OAuth OIDC, certificate mutation, Windows atomic publication and HTTPS job 143457682329 passed. Native PKI staging controls verified at job 143401578949; consumer fixture corrections in experiment 3f6e5a6. Subsequent run 46882887371 independently passed HTTPS, including forbidden schemes, and all six QA variants; new parser type diagnostics fixed in B09b3, verification pending. Complete functional batch status is not release approval.

- Analyzer blocker: Psalm 7.24.1 models CURLOPT_RESOLVE as an SSRF sink and CURLOPT_URL as a potential local-file sink, but does not prove the public-range validation, exact numeric peer/port prerequest check, fixed protocol allowlist, and validated HTTP URI assembly in this implementation. Both traces remain visible. Runtime negative controls must stay enabled. A correct analyzer model or explicitly approved narrowly scoped taint-boundary contract is needed; do not silently add skip policy, blanket suppressions, vendor modifications, or artificial data-flow disconnects. No such exception is approved in this tracker. B09 remains partial, not certified; B10 and B13 remain open. Release version undecided.

| B09b4 | Fix scanner complexity and processor method ordering | Submitted; hosted verification pending |

- Run 46883797887: 32 success, 10 failures, 3 skipped. Six QA jobs rejected JwsSignature public method order; release processor reported the exact same reorder. PHPStan flagged scanner complexity 13; Psalm returned to the two longstanding cURL reports (parser typing fixes verified). Move the object-container predicate into the existing key check and apply the processor-confirmed order. No security-policy change; no analyzer overrides.

| B09b5 | Reject embedded JSON JWS payload when detached verification is requested | Submitted; hosted verification pending |

- The shared flattened/general JWS verifier previously ignored the supplied detached payload whenever the JSON contained an embedded payload. This could report successful verification of an unrelated message at a detached-signature call site. Require exactly one payload source; preserve ordinary embedded and detached verification including empty strings. Added explicit negative tests for mismatching and matching but ambiguous dual-source payloads, and both valid modes. No format or signature primitive change.

| B09b6 | Reject ignored JWE JSON security inputs and mixed serialization forms | Submitted; hosted verification pending |

- Reviewed Jwe and JweKeyManager together with serialization tests and public docs. Flattened/general decrypt ignored top-level external AAD, and flattened ignored unprotected/recipient headers; general allowed unsupported compression/critical extensions outside the protected header. Reject unsupported members for each supported JSON profile, require a recipient list, reject unprotected zip/crit and reject protected zip even when null. Preserve native A256GCM authentication and all supported wrapping modes. Added negative serialization controls and positive round trips; documentation records the intentionally strict profile. No cryptographic primitive change.

| B09b7 | Require valid present JWT identities and mandatory OpenID subject | Submitted; hosted verification pending |

- Reviewed JwtClaims, JwtPolicy, JwtValidator and OpenIdIdTokenValidator. Previously explicit null sub/jti bypassed registered type checks even when required, and the OIDC baseline policy did not require sub. Require valid present identifiers, require sub in the OpenID profile, and reject a present null azp even for single audience. Optional absent sub/jti remain supported by generic policies. Add signed OIDC missing/null/positive subject controls and null JWT identifiers/azp regressions. No token-format change; malformed previously accepted claims intentionally fail closed.

| B09b8 | Preserve explicit nullable registered-claim typing after rejecting malformed present claims | Submitted; hosted verification pending |

- Run 46887826658 PHP 8.5 analysis verified zero PHPStan and only the two longstanding Psalm transport findings, and independent HTTPS passed. Run 46888228985 passed all six QA configurations, docs and independent HTTPS with B09b7. PHPStan found two mixed return shape reports because it could not correlate array_key_exists with the local nullable values. Explicitly narrow string or genuinely absent null with no unchecked casts or annotations; preserve invalid present-value rejection and OIDC subject policy. Psalm remained at two existing transport reports.

| B09c1 | Harden OpenSSL configuration value encoding and exact staging writes | Submitted; hosted verification pending |

- Reviewed CertificateChainVerifier, CertificateExpiry/Fingerprint/Inspector/KeyMatcher/Options, CsrInspector, CertificateAuthority/Builder/Parser, CsrBuilder, OpenSslCertificateSigner/ExtensionConfig, Pem/PemNormalizer, Pkcs12, KeyExchange, DiffieHellman and SessionKeyExchange. The extension-config writer used a false-only file_put_contents check and raw common name/email interpolation. OpenSSL config syntax supports variable expansion, comments, quoting and line continuation (https://docs.openssl.org/3.6/man5/config/); preserve literal caller text with quoted/escaped values, require 0600 and exact byte count, clean failed staging. Extend existing independent OS file-size fault injection to reject partial config writes and verify cleanup, plus native certificate literal CN/email regression. Further Certificate/Crypto/DataProtection audit remains open; no performance claim.

| B09c2 | Repair malformed config literal serialization introduced by the prior commit | Submitted; hosted verification pending |

- Run 46889202189 exposed ParseError in OpenSslExtensionConfig because the commit-generation string replacement interpreted PHP dollar-quote sequences and duplicated source. Rebuild from the verified pre-B09c1 blob with literal replacements; retain exact-write/permission/cleanup and quoted literal policy. Wrap staging write exceptions in the existing ConfigurationException contract. No test or mutation threshold change. Prior run 46888735268 all six QA and independent HTTPS passed; PHP 8.5 PHPStan zero, Psalm two longstanding transport reports. Recheck cumulative head.

| B09c3 | Correct internal-access scope for independent PKI smoke test | Submitted; hosted verification pending |

- Run 46889533666 at b894369: all six QA variants and independent HTTPS passed; PHPStan zero; Psalm four reports (two longstanding cURL taint findings and InternalClass/InternalMethod for the root-namespace smoke script). Move the independent PKI smoke into the existing Infocyph test namespace and import RuntimeException; retain exact staging and cleanup assertions. No internal visibility changes or suppression. B07 verified on the preceding head; B08 open.

| B09c4 | Bound primitive versioned payload delimiter parsing | Submitted; hosted verification pending |

- Inspected AeadCipher, Mac, PublicKeyBoxCipher, SealedBoxCipher, SecretBoxCipher, Signature, SecretStream, Ristretto255 and shared VersionedPayload. The shared fixed-field parser previously allocated an array for every attacker-supplied delimiter before validating the count. Limit splitting to the required field count plus one sentinel; preserve exact rejection of extra and empty fields and all formats. Added valid, extra-segment and high-delimiter regressions. Crypto review not yet certified; native exception taxonomy and stream contracts remain in scope.

| B09c5 | Extend bounded fixed-field parsing across data-protection and JOSE formats | Submitted; hosted verification pending |

- Reviewed ProtectedPayload, EnvelopeProtector, StringProtector, ProtectionOptions/Algorithm/Metadata/Result and FileProtector framing. The same delimiter-driven allocation existed in the 24 MiB protected-value parser and compact JOSE parsers. Apply an expected-field-count-plus-one sentinel in each fixed-field parser, preserving exact counts, empty-segment rules and existing maximum byte bounds. Add regression tests for primitive/KeyRing selection and compact/nested JOSE surplus fields. No change to wire formats, authenticated bytes, or performance acceptance thresholds.

| B09d1 | Enforce coherent key validity snapshots and active-only signing | Submitted; hosted verification pending |

- Reviewed KeyRing, KeyRingEntry, AsymmetricSigningKeySet, KeyRotationHelper, KeyCandidates, CsrfTokenManager, AbstractPurposeToken, SignedPayloadCodec, PasswordHasher, PasswordHashOptions, PasswordPolicyValidator and PasswordGenerator/Policy. KeyRing sampled the clock separately per candidate, making a key rollover potentially appear ambiguous during one operation. Sample once for selection; keep expiry and purpose/issuer checks. KeyRotationHelper::sign accepted fallback entries through verification resolution, contrary to KeyRing write policy. Require the eligible active key for explicit and automatic signing while keeping verification of existing fallback signatures and raw-array API behavior. Add deterministic rollover and fallback rejection regressions and document the compatibility decision. Full Security/Password/Internal audit remains open.

| B09c6 | Correct bounded dynamic split offset proof | Submitted; hosted verification pending |

- Run 46890608001 PHP 8.5 analysis: PHPStan zero, Psalm three findings (two pre-existing transport findings and PossiblyUndefinedArrayOffset for dynamic explode limit). Use a null-safe first-segment comparison instead of relying on the analyzer to infer non-empty output from dynamic arithmetic. No parser acceptance change for valid input. The smoke namespace errors are cleared. Stable QA on all three PHP versions and independent HTTPS passed before concurrency cancellation; cumulative verification remains pending.

| B12c | Consolidate candidate compatibility notes and enforce archive manifest in hosted acceptance | Submitted; hosted verification pending |

- Reviewed composer.json, .gitattributes, root tree, README, historical 3.3 release note, current migration and both workflow files. Keep the historical release record unchanged and add an unversioned upgrade guide because the new release version is undecided. Add archive verification to the existing release-candidate job before analyzer enforcement: exact tracked runtime file manifest, required root files, excluded dev artifacts, archive hash and tested revision. Existing production-only PHP 8.4/8.5/8.6 install and smoke matrix remains mandatory. This verifies the tested Git archive, not a published Packagist distribution; published-consumer verification and final documentation review remain open.

| B09d2 | Validate wrapped-secret native input lengths and correct routing-metadata contract | Submitted; hosted verification pending |

- Run 46891543395 at PR head 912b7da: 38 passed, four failures, three conditional skips. All PHPStan jobs, six QA variants, independent HTTPS, docs and archive manifest passed; two longstanding Psalm taint reports remain. Archive evidence was produced from the PR merge test revision d30586f, SHA-256 018604b211285e3edaec09297835a3e648f085efd3fc8ee0dba8478a4ab83ac0, not a published package. B12 packaging proof remains distinct from release certification.
- Reviewed WrappedSecretManager, SecureSecretSerializer, PasswordStrength and KeyDeriver. Check decoded nonce and minimum ciphertext lengths before native SecretBox invocation; retain existing Base64Url encoding exception contract and persisted format. Add malformed-length and empty-secret positive regressions. Correct inaccurate documentation claiming eps2 kid authentication; it is a routing hint, and the ciphertext is authenticated. A format-level authenticated metadata migration is not introduced without a separate compatibility decision. Recommend StringProtector for authenticated purpose/key-id metadata.

| B09d3 | Reject ignored URL userinfo and ambiguous raw URL characters | Submitted; hosted verification pending |

- Reviewed SignedUrl, SignedUrlGuard, SignedUrlOptions and StreamIO. Signed URL canonicalization previously discarded userinfo and parse_url could normalize control characters. Reject credentials, raw controls, spaces and backslashes before signing or verification; retain valid percent-encoded data and existing host/scheme binding. Added positive and negative controls, including inserting userinfo into a previously valid signature. No signature format change. Remaining audit and static transport certification stay open.

| B09c7 | Normalize malformed native box inputs and error contracts | Submitted; hosted verification pending |

- Latest completed run 46894306681 at 5887ebb: 38 passed, four failed, three skipped; all PHPStan and QA passed, only the two existing Psalm transport reports. Reviewed public-key and sealed-box binary entry points against their encoded counterparts, plus Generate key material/nonce/salt/random/length guards, Integrity hashing and Runwire borrowed execution contracts. Binary box inputs previously escaped the declared operation exception contract on malformed encoding or native nonce/key rejection. Validate nonce and minimum ciphertext lengths, translate configuration/native Sodium exceptions at the crypto boundary, retain authenticated decryption and empty-message support. Negative regressions cover short/invalid encoding and low-order public keys, plus positive empty round trips. No algorithm or wire-format change. Existing cURL analyzer blocker remains open; no scope or threshold reduction.

| B09d4 | Require temporal claims for dedicated security tokens and reject future issuance | Submitted; hosted verification pending |

- Reviewed PurposeToken, SignedPayload, both verification result DTOs, purpose failure enum, OpaqueToken, ActionToken, RememberToken, PasswordResetToken and EmailVerificationToken. Dedicated password-reset/action/email/remember and CSRF verification used the generic signed payload decoder, which intentionally allows an absent expiration. An authenticated token with the correct context but no expiry could therefore be accepted by an expiring security-token API. Add an opt-in required issuance/expiry contract to the internal decoder for dedicated helpers; preserve generic SignedPayload's optional expiration and exact expiration behavior. Reject future issuance consistently. Added signed no-expiry negative controls and clock-controlled future-issuance regression. No wire-format changes for valid issued tokens.

| B09b9 | Reject malformed present JWK metadata and enforce exact certificate representation | Submitted; hosted verification pending |

- Run 46897513050 at 64bcfc8: 38 passed, four failed, three conditional skips; documentation and all PHPStan/QA passed. The two transport taint findings remain. Reviewed Jwks, JwkOkpCodec, JwkPrivateKeyCodec, JwkPublicKeyCodec, JwkCertificateBinding and SignedPayloadCodec/KeyCandidates. Optional JWK algorithm/use/key_ops and thumbprint fields must be valid if present, not silently treated as absent when null. X.509 binding now requires canonical Base64 and verifies exact DER against native certificate export, rejecting extra bytes or concatenated certificates that a parser may otherwise ignore. Existing valid certificate binding and absent optional metadata remain supported. Added null-metadata, concatenated DER and trailing-byte regressions. No trust-chain validation claim or security gate change.

| B09d5 | Preserve authenticated signed-payload expiration across key rotation | Submitted; hosted verification pending |

- SignedPayload::verifyWithAnyKeyDetailedResult previously replaced an authenticated expiry result with a later unrelated signature mismatch. Preserve the expired result when no valid candidate exists; any valid verification still wins. Regression verifies both key orders, no matching key, and denial by the boolean API. Update upgrade guide with verified dedicated-token temporal contract, strict JWK metadata and certificate binding. Existing optional expiry for generic payloads is unchanged. Full file-by-file audit and static transport blocker remain open.

| B08be | Isolate cURL taint-model limitations with independent static controls | Verified; run 46902373537 |

- Exact head 81c33e5, completed run 46899812155: 38 passed, four failed, three conditional skips. All new JWK and signed-payload changes pass the functional matrix. The only analyzer failures are TaintedSSRF and TaintedFile (Psalm 7.24.1, job 143529647236), no PHPStan findings. Inspected Psalm's current UrlHosts, PatternCharacters, TaintValidations and taint sink map: literal hostname allowlists can be proven in specific URL cases, but global IP-range validation and cURL protocol/pre-request peer options are not modeled as a composed safety contract. Add static-only independent snippets in the existing candidate job, with unrestricted positive controls and separately constrained peer/URL cases. Require the unrestricted controls to be detected; report actual validated-control findings without asserting that any known finding is acceptable. Do not execute these snippets, modify the repository analyzer configuration, suppress findings, alter scope, or bypass the required detailed suite. The diagnostic passed its unrestricted controls; validated-peer retained TaintedSSRF, and validated-url retained TaintedFile and TaintedSSRF. The mandatory detailed suite failed unchanged. This is reproducible model evidence, not a waiver. Performance remains deferred.

| B08bf | Model exact reviewed cURL sanitization return boundaries | Submitted; hosted verification pending |

- Completed diagnostic run 46902373537, release job 143535181135: both unrestricted findings reproduced; constrained peer and URL controls still reported the applicable false positives. The current PHPForge SkipDirectiveRule/Evidence/Details contract distinguishes sanitization from issue suppression and requires an exact file, SHA-256 and regression files. Use that supported contract (not issue exemptions) for only the scalar HTTP(S) URL and validated DNS pin return values. Default policy remains deny, exact transport file SHA-256 39029ed0865be9babc4dfaef782246303cc975eecf06d1a018a69826579e1be8. Added direct transport controls for private, mixed, mapped-private and malformed peer sets; existing independent HTTPS listener asserts no unauthorized dispatch. No taint category, file, threshold or required check disabled; no Psalm config override or production guard reduction. Remove the temporary static diagnostic step now that its evidence is captured; the real analysis and full release guard remain mandatory. Re-review and refresh the hash only on reviewed transport changes; review dependent public-unicast policy and tests whenever its implementation changes. Remove contracts when Psalm can prove the composed boundary. Full semantic audit and release certification remain open.

| B08bg | Apply PHPForge canonical static method ordering | Submitted; hosted verification pending |

- Run 46903517754, release job 143539260231: exact processor diff relocates the private static httpUrl method before instance methods. Independent HTTPS acceptance job 143539260741 passed the new direct peer-denial controls. Apply only the processor-confirmed relocation and update both exact-file evidence hashes to 034193ecc6ba5cbf8e6f9f7d0554fdb2e5daeec7dca08eb9afe6349be862527a. No validation or taint-contract behavior changes.

| B08bh | Complete the composed transport taint contract and native X.509 output typing | Submitted; hosted verification pending |

- Run 46903517754 verified that the file and DNS-pin flows are cleared and the directive scanner accepts the exact-file evidence. The remaining Psalm trace starts at discovery response jwks_uri and reaches the private httpUrl scalar, whose exclusive caller already validates public peers and requires connected-peer admission before execution. Record the SSRF contract on that specific scalar as well; no unchecked URL or raw path receives the contract. Updated exact-file evidence digest ab3beb9949fb5311509a463d4193b709eda5533a8aaa70bfb634d1fe1c8c98a9. PHPStan reported one native by-reference mixed output in JwkCertificateBinding; explicitly require the exported PEM to be a nonempty string before decoding. Preserve canonical DER equality, malformed controls and all analyzer categories. The preceding ordering fix is included; recheck cumulative HEAD.

| B08bi | Reconcile native OpenSSL output inference at the decoder boundary | Submitted; hosted verification pending |

- Run 46904375113 PHP 8.4 analysis job 143542754681 confirms PHPStan zero and no taint reports; Psalm reports only TypeDoesNotContainType on the explicit string guard after native export. The two analyzers disagree about the native output parameter's type. Accept mixed in the private PEM decoder, where the runtime string and canonical certificate validation naturally belong, rather than asserting a type or casting the native output. Preserve native failure handling, exact DER comparison and invalid-input regression cases. Independent HTTPS acceptance and the processor no-diff check passed. Transport evidence digest is unchanged.

| B08bj | Preserve explicit runtime decoder parameter contract through PHPForge processing | Submitted; hosted verification pending |

- Run 46904979731 at 3278382: all three analyzer jobs (PHP 8.4/8.5/8.6) and all six QA jobs passed, including the reviewed transport taint evidence. Independent HTTPS acceptance passed. Release job 143544758889 failed only at processor no-diff: it inferred a string PHPDoc parameter for the intentionally mixed native decoder input. Explicitly document mixed with runtime validation, matching the established StreamIO contract, rather than allowing an inaccurate inferred annotation. No runtime change, no new directives, unchanged transport evidence hash. B08 analyzer verification on 3278382 is complete; final exact-head release acceptance remains pending.

| B09e1 | Require authoritative refresh-token state before exposing grants or revoking families | Submitted; hosted verification pending |

- Baseline [run 46905745026](https://github.com/infocyph/Epicrypt/actions/runs/46905745026) at 71706a8: 42 successes, zero failures, three skips (matched Alpine FPM deferred, tag release and Security Report conditional). All six QA configurations, all three analyzers, 14 mutation profiles, independent HTTPS/JOSE/OAuth-OIDC, production installs, borrowed hosts, atomic publication and release candidate acceptance passed. Documentation [46905744383](https://github.com/infocyph/Epicrypt/actions/runs/46905744383) passed. B08 green, not full release certification.
- Reviewed refresh artifact, manager, record, inspection result/status, store contract, token endpoint refresh grant, revocation, introspection and access-token state validation. RefreshTokenManager::inspect returned a decrypted record even when the authoritative store returned INVALID. OAuthRevocationEndpoint and revokeForClient could act on an unmatched record; direct revoke bypassed store comparison. Return no record for INVALID and require exact persisted state before direct revocation; preserve known consumed, expired and revoked records for historical lifecycle operations. Test an authenticated but unpersisted artifact against an existing authorization; RFC 7009 response remains non-oracular and legitimate access and refresh credentials remain active. Existing lifecycle tests retain positive revocation and reuse coverage. CORE-01 / FLOW-02 / TYPE / SEC / DATA: authoritative state before mutation, no gate weakening or wire-format change. B09 remains open; matched-host performance deferred.

| B09e2 | Bound authorization-code and refresh-token compact framing | Submitted; hosted verification pending |

- Both artifact protected-header parsers split the entire bounded but untrusted compact string before testing the segment count. Limit to five expected segments plus one sentinel, retaining exact format and empty-field rejection. Added surplus-segment and high-delimiter denial controls to existing positive/negative suites. CORE-01 / TYPE / REQUEST / MEM / SEC: bounded allocation without changing wire format or detector thresholds. B09e1 documentation passed; its security run 46911018947 was in progress at review. No new green claim.

| B09e3 | Revalidate long-lived signing eligibility and sign PAT before persistence | Submitted; hosted verification pending |

- AsymmetricSigningKeySet previously validated active-key eligibility only at construction, allowing a retained signing set to return expired private material. Reuse its existing exact active-purpose/algorithm/issuer/identity check on signing-material retrieval; preserve typed readiness failure. PersonalAccessTokenManager now signs before committing the corresponding record, matching access-token issuance; no record is written for signing failure. Retain bounded uniqueness retries and absolute expiration. Added deterministic clock tests for expired signing keys and absence of orphan records. CORE-01 / SEC / DATA / OPS: explicit key lifetime, failure-safe persistence, no changes to wire format. Expired-key retrieval now intentionally fails closed. No performance claim; new CI required.

| B09e4 | Reject explicitly null JOSE headers and authorization identity | Submitted; hosted verification pending |

- Reviewed symmetric/asymmetric JWT header validation, JWS signing and verification, client assertion headers and access-token state. Use key presence rather than isset for prohibited headers and optional typed identifiers. Signed negative controls for JWS/JWT and access-token state alongside valid absent-field controls. Updated migration guide for strict headers and key lifetime/PAT ordering. CORE-01 / TYPE / SEC: no implicit null-to-absent conversion at security boundary. No format or algorithm change. Exact-head CI required.

| B09e5 | Validate Ed25519 seed/public consistency during signing readiness | Submitted; hosted verification pending |

- The libsodium public-key extraction helper reads the embedded public suffix of a 64-byte Ed25519 secret key; it does not recompute the public identity from the seed. Reconstruct the key pair once at signing-set readiness and compare both the full secret and the configured public key. A deterministic seed-bit mutation preserving the public suffix must fail; existing valid Ed25519 readiness and interoperable signing controls remain. SEC / CORE-01: no cryptographic primitive change or extra per-request derivation. New exact-head CI required.

| B09e6 | Correct clock regression test namespace | Submitted; hosted verification pending |

- Superseded run 46911700758, PHP 8.4 analysis job 143569091604: four Psalm InternalClass/InternalMethod/InternalProperty findings, all from root-namespace use of the existing internal MutableClock test fixture; no PHPStan findings observed in that log. Place AsymmetricSigningKeySetTest within the established Infocyph test namespace. Preserve test assertions and internal visibility; no analyzer changes. Superseded runs were cancelled by branch concurrency; latest head still requires full verification.

| B09e7 | Explicitly narrow validated optional identity return types | Submitted; hosted verification pending |

- Run 46912360140 at ed1df19: 38 passed, four failed, three conditional skips. All six QA configurations, 14 mutation profiles, independent network/JOSE/OAuth interoperability and documentation passed. All three analysis jobs and release candidate acceptance failed on the same two PHPStan return.type findings (PHP 8.5 job 143571275182), Psalm zero. PHPStan cannot correlate array_key_exists with the separately extracted nullable authorization ID and assertion key ID. Explicitly return string or null after the existing present-field validation. Preserve rejection of invalid present values; no cast, suppression, detector or runtime contract change. Recheck exact cumulative head.

| B09f1 | Require context-aware DNS when borrowing execution | Submitted; hosted verification pending |

- B09e7 baseline 255a241: Security & Standards 46913731169 finished all 45 jobs (42 passed, zero failures, three conditional skips); Documentation 46913730392 passed. Both PHPStan findings resolved across 8.4–8.6 and release candidate acceptance.
- Native dns_get_record is blocking and curl transfer deadlines do not cover DNS. Preserve the original synchronous resolver contract and introduce a specialized context-aware resolver contract only for borrowed execution. Forward the exact context to the host resolver; reject non-contextual DNS before dispatch with a non-stale policy denial. Preserve explicit resolver policy exceptions and cancellation; numeric public destinations still bypass DNS. No process spawning, global timeout mutation or claim that native DNS can be interrupted. Existing context-free adapters remain compatible; borrowed DNS users must provide a cancellable adapter. Updated integration and independent transport fixtures and migration docs. CORE-01 / ASYNC / SEC: caller-owned deadline enforcement and exact peer admission. Native synchronous timeout remains host/system responsibility; no bundled asynchronous DNS implementation. Exact-head CI required.

| B09f2 | Add required override attribute to contextual DNS contract | Submitted; hosted verification pending |

- At 177feb1, run 46914873298 completed 38 success, four failure, three conditional skips. Documentation 46914872688 passed. PHPStan passed; all three analysis jobs reported one Psalm MissingOverrideAttribute on ContextAwareRemoteJoseHostResolverInterface::resolve (PHP 8.5 job 143580133570). Release acceptance job 143579988649 independently produced exactly the same attribute insertion. Add #[Override] to the interface method. No implementation or policy changes, no suppressions. All other jobs passed; exact-head verification pending.

| B09g1 | Unify strict native single-certificate input admission | Submitted; hosted verification pending |

- CertificateFingerprint removed arbitrary delimiters and hashed non-certificate data. CertificateKeyMatcher accepted a raw public key in the certificate parameter; expiry and native parser accepted first-certificate semantics. Reuse existing internal Pem helper for one bounded certificate, canonical Base64 and exact OpenSSL DER round trip before native operations. Positive SHA-256 and CRLF controls plus denial cases for multiple PEM blocks, concatenated DER, bare Base64, raw public key and overbound input. Existing valid fingerprint output unchanged. Reject previously accepted ambiguous inputs deliberately; migration guide updated. CORE-01 / SEC / TYPE / MEM: centralize validation without a new class or external dependency. Chain verifier, PKCS12 and phpseclib inspection remain separate review targets. Hosted verification pending.

| B09g2 | Apply canonical certificate admission to chain, inspector and PFX export | Submitted; hosted verification pending |

- Reuse the shared Pem boundary for chain leaf/trust/intermediate entries, phpseclib certificate inspection and PKCS12 leaf/CA export inputs. Chain staging retains exact normalized PEM deduplication and native verification result mapping; eliminate its redundant independent parser. Reuse validated native leaf resource during PFX export, retaining phpseclib key matching and import behavior. Existing interoperability positives and new concatenated PEM/DER rejection tests; migration guide updated. CORE-01 / SEC / MEM: consistent single-object admission, no new class/dependency, no cryptographic algorithm change. B09g remains open; hosted verification pending.

| B09g3 | Reconcile native export output types and canonical formatting | Submitted; hosted verification pending |

- At 268e3c2 run 46917159976: 32 passed, ten failed, three conditional skips; Documentation 46917158446 passed. Six QA failures were Pint-only (Pest and all other QA stages passed); three analysis jobs shared one PHPStan return.type and two Psalm findings; release acceptance stopped on canonical formatting. PHP 8.5 analysis job 143588874179 and QA 143588874755, release job 143588480080. Retain public PemNormalizer by using it on canonical generated PEM; validate native mixed by-reference output at typed helper boundaries, consistent with earlier B08bi/B08bj. Apply processor-confirmed import ordering, blank line and static method ordering. No security guard removed, no analyzer suppression or workflow change. Exact-head CI required.

| B09g4 | Apply exact PHPForge processor output; stabilize cumulative gate | Submitted; hosted verification pending |

- At 93e799c run 46918696028: 35 passed, seven failed, three conditional skips; Documentation 46918695188 passed. All three analysis jobs now pass; six QA jobs fail only Pint and the release processor fails only no-diff. Release job 143593776292 shows exactly two changes: move removeTempFile before requireNormalizedPem and use single quotes for the certificate end marker. Apply both verbatim, no runtime changes or suppressions. Do not start another implementation batch until this cumulative head passes required non-deferred checks.

| B09g5 | Bound fixed-width encoded cryptographic input before decoding | Submitted; hosted verification pending |

- B09g4 baseline e4f25eb: Security & Standards 46919552854 completed 42 success, zero failures, three conditional skips. Documentation 46919552136 passed. All mandatory non-deferred gates verified.
- BinaryKey fixedLength now checks the decoded-size implication of the encoded input length before allocation, while retaining canonical Base64URL decoding and exact binary length validation. MAC tags, Ed25519 encoded keys and signatures reuse this boundary; malformed tags still return false and invalid keys retain typed exceptions. SecretBox rejects ciphertext shorter than the native authenticator before native dispatch. Added 16/32/64-byte round trips, invalid padding, oversized key/tag/signature denial controls. No arbitrary payload limit or wire-format change. MEM / SEC / CORE-01: bounded fixed-width parsing and shared checks. Exact-head hosted verification required.

| B09g6 | Preserve native Ed25519 signature width type refinement | Submitted; hosted verification pending |

- At e6acb41 run 47020781657: 38 passed, four failed, three conditional skips; Documentation 47020781269 passed. All six QA configurations passed, Psalm passed, and the four red jobs share one PHPStan argument.type diagnostic in Signature.php:67 (PHP 8.5 job 143961703049 and release acceptance 143961631413). Restore the previously verified exact native signature width guard so PHPStan can infer non-empty-string at the native call. Early fixed-width decoding remains intact; no changes to successful signature verification, malformed-input denial, analyzer configuration or suppression policy. Recheck exact cumulative HEAD.

| B09h1 | Reject input/output stream aliasing before mutation | Submitted; hosted verification pending |

- At 7bd66fb, run 47021335764 had 38 passing jobs, one failed ordinary PHP 8.4 benchmark, two cancelled matrix peers, one running acceptance and three skips at review. Documentation passed. Keep benchmark thresholds unchanged and investigate performance separately; no full-green claim.
- SecretStream and all FileProtector stream paths now reject the same input/output resource before any read or write, including key-ring paths. Shared StreamIO guard; regression preserves source content and cursor for encryption and decryption rejection. Separate handles aliasing storage remain the caller's responsibility; no ownership or wire-format change. SEC / DATA / CORE-01. Exact-head CI required.

| B09h2 | Enforce canonical sibling staging and cleanup across setup failures | Submitted; hosted verification pending |

- Resolve the actual destination parent before allocating temporary output; verify the returned staging parent matches it before opening or writing, so native tempnam fallback cannot silently cross the filesystem boundary. Cover permission/open/operation/flush failures with shared cleanup and nested close/delete finally. Regression verifies the canonical sibling path through the live stream and preserves the prior destination after callback failure. Existing Windows replacement behavior and 0600 policy unchanged. Application-owned directory trust and filesystem races remain outside this contract. DATA / SEC / OPS. Exact-head CI required.

| B09h3 | Bound stream retry allocation and propagate cooperative cancellation | Submitted; hosted verification pending |

- StreamIO retains a full-buffer context-free initial write, but subsequent partial-write retries copy at most 64 KiB. Context-bound reads/writes offer at most 64 KiB per native call and observe cancellation after each call and between retries; header reads check at bounded intervals and on terminal reads. Forward context through SecretStream framing/data, FileProtector header parsing and FileHasher. Preserve cancellation instead of converting it to a malformed-header exception. Added cancellation-during-write regression, existing EOF/cancellation/publication controls retained. No change to framing, caller-owned streams or cancellation of native blocking calls. MEM / ASYNC / CORE-01 / DATA. B09h1-h3 implementation submitted; final cumulative verification and benchmark evaluation remain open.

| B09h4 | Restore bounded stream complexity and native metadata typing | Submitted; hosted verification pending |

- At a9e02ec run 47022231146: 38 passed, four failed, three conditional skips; documentation 47022230601 passed. All QA and benchmarks passed. Analysis job 143966911826 reports PHPStan class complexity 93/80, readChunk 15/12, readLine 16/12, fread positive-length type and optional stream URI; Psalm reports two URI diagnostics. Separate local filesystem staging/locking/path policy into internal LocalFileIO, retaining StreamIO as the existing entry point without circular dependencies. Share checked native read, restore positive size refinement and explicit optional URI handling in regression. Cancellation checks and bounds remain intact; no configuration or threshold changes. Additional internal class is justified by independent filesystem publication responsibility; no public API change. Exact-head hosted verification required.

| B09i1 | Align bcrypt write and verification admission | Submitted; hosted verification pending |

- At 812dca9, Security & Standards 47023203141 reached 41 success, zero failures, three conditional skips and one running release acceptance; Documentation 47023202831 passed. The prior stream complexity and metadata diagnostics were cleared. Exact-head release completion was not yet observed.
- Reviewed PasswordHasher, PasswordHashOptions, PasswordPolicyValidator, PasswordGenerator, LengthGuard, KeyDeriver and OAuthClientSecret. Bcrypt NUL-containing inputs are not supported by the native hash API; reject explicitly during hashing with PasswordHashException and deny verification before native dispatch, including when a different algorithm is configured for new hashes. Apply the same rule to legacy OAuth bcrypt secrets. Add positive/negative regression controls and migration documentation. Argon2 admission unchanged. SEC / TYPE / CORE-01. No algorithm, hash format or cost policy change. Continue semantic review; no full B09 closure claimed.

| B09i2 | Resolve named rotation verification once per operation | Submitted; hosted verification pending |

- At 7a64f5b, Security & Standards 47023871163 completed 42 success, zero failures, three conditional skips; Documentation 47023870542 passed. Cumulative B09h and B09i1 verified.
- Reviewed generation utilities, KeyRing, KeyRingEntry, KeyRotationHelper and their existing tests. Named rotation verification resolved a KeyRing entry twice, reading the clock twice and potentially rejecting a signature midway across an expiry boundary. Reuse one exact eligible entry for key and status, consolidate HMAC calculation and retain existing unknown/ineligible-key exceptions and array-key behavior. Regression with an advancing clock proves one operation snapshot and next-operation expiry denial. No new class, dependency, wire change or gate relaxation. CORE-01 / SEC / TYPE. Full semantic review remains open.

| B09i3 | Keep dedicated security-token issuance temporally coherent | Submitted; hosted verification pending |

- Reviewed PurposeToken, SignedPayloadCodec, AbstractPurposeToken and CsrfTokenManager. Dedicated issuance calculated expiration (and PurposeToken not-before admission) from one clock read, then the codec independently sampled issuance; a one-second TTL could fail on the next tick and an admitted not-before could become earlier than signed issuance. Forward the exact operation timestamp through the existing internal codec; generic SignedPayload keeps its existing default clock path. Deterministic advancing-clock regression covers action/CSRF minimum TTL and verified purpose-token not-before equality. Key-ring eligibility remains independently enforced. No wire-format change or public API change. CORE-01 / SEC / TYPE. Cumulative CI required.

| B09i3a | Apply PHPStan null-coalescing property refinement | Submitted; hosted verification pending |

- At 4774c34, Security & Standards 47024684064 completed 38 success, four failures, three conditional skips; Documentation 47024683404 passed. All six QA jobs, benchmarks and independent security tests passed; Psalm passed. All four failed jobs share one PHPStan nullsafe.neverNull finding in KeyRotationHelper.php:101 (analysis 143974822318). Remove redundant nullsafe operator inside the null-coalescing expression, as PHPStan directs; PHP coalescing preserves the absent-entry fallback. Named KeyRing verification remains single-resolution. No changes to tests, configuration or security policy.

| B09i4a | Align generic purpose-token identity and temporal admission | Submitted; hosted verification pending |

- PurposeToken metadata previously treated a present null subject as omission, although the issuance path never produces that representation. Reject a present malformed subject and explicitly enforce the required issuance/expiry contract at SignedPayloadCodec verification. Preserve subject omission, authenticated temporal failure metadata for well-formed expired/future tokens, and generic SignedPayload compatibility. Positive/negative authenticated fixture tests and migration note added. SEC / TYPE / CORE-01. B09i4 audit closure remains open until cumulative evidence and remaining review are reconciled.

| B09i4b | Parse signed URL query components incrementally | Submitted; hosted verification pending |

- Replace unbounded raw-query explode in SignedUrl with offset-local scanning. Malformed empty components and duplicate names now terminate without allocating an array for all delimiters; valid query semantics, percent decoding, canonical ordering and array policy remain unchanged. No strtok/global parser state, arbitrary size cap or new class. Regression covers encoded ampersands, empty values, leading/trailing/adjacent delimiters and delimiter floods at generation and verification boundaries. Memory remains proportional to valid unique parameters; deployment request-size policy remains the caller's responsibility. MEM / SEC / ASYNC. Exact-head hosted verification required.

| B09i4c | Validate file-stream encryption configuration before output mutation | Submitted; hosted verification pending |

- At 90ec326 Security & Standards 47029526792 completed 42 success, zero failures, three conditional skips; Documentation 47029526556 passed. Cumulative B09i2-i4b verified, including the previously reported PHPStan finding.
- FileProtector previously wrote the metadata prefix before SecretStream validated the key and chunk size. Pass the existing prefix as SecretStream framingPrefix (with the newline), retaining precisely the original AAD and byte layout. This removes one write operation and ensures invalid key/chunk configuration fails before the caller-owned output changes. Regression checks both input/output cursor and preserved destination bytes; existing frozen-format fixture and round trips retained. No new class or public API. DATA / CORE-01 / TYPE. Exact-head CI required.

| B11g / B12c | Tighten archive manifest and reconcile candidate evidence | Submitted; hosted verification pending |

- Verified 90ec326 run 47029526792: six QA configurations, three analysis jobs, three ordinary benchmarks, three production-only and three borrowed host versions, fourteen mutation profiles, independent JOSE/OIDC/HTTPS, AEGIS, Windows publication and release acceptance all successful. Documentation 47029526556 passed. Independent HTTPS job 143990729017 and release acceptance 143990729980 are the superseding candidate evidence. Three conditional skips: tag-only release, deferred matched Alpine FPM and conditional PHPForge Security Report. B02 and EPC-005 candidate gates verified; published consumer acceptance remains open.
- Archive gate now compares the entire regular-file manifest against tracked src and the six explicitly retained root package files, and rejects symbolic links. No change to .gitattributes, release routing, PHP matrix, thresholds or required checks. Updated migration guide for stream aliasing, staging, cancellation and temporal/query behavior. Workflow hygiene reviewed: concurrency enabled, hosted runners, PHP 8.4–8.6 matrix, independent specialist environments retained. B11 remains open for restoring matched-host gate and final verification; B12 remains open for final release version and consumer handoff. B09 exhaustive semantic audit not claimed complete. No release or merge.

| B09i4d | Remove redundant private PEM parsing dependency and correct wrapper fixture | Submitted; hosted verification pending |

- At 0f38ccc, Security & Standards 47030626805: 41 passed, one failed, three conditional skips; Documentation 47030626398 passed. The complete archive manifest, release acceptance, all static analysis and QA passed. Data-protection mutation job 143994455813 failed in ordinary preflight Jwks2Test private RSA export: phpseclib NoKeyLoadedException from PublicKeyLoader. Exact generated failing PEM was not retained; underlying upstream parser cause is unconfirmed. Native OpenSSL generated the key, so use its existing validated key detail interface for RSA and EC JWK export; retain phpseclib for import and unrelated algorithms. Validate algorithm, RSA minimum and EC curve; preserve secret-bearing explicit API and EC fixed widths. Require PEM input rather than native file URL loading. Reject present null private JWK use/oth metadata consistently with public JWK. Add encrypted PEM RSA/EC positive and wrong-passphrase negative controls and matching public thumbprints. Existing round-trip tests remain unchanged. Correct missing stream_eof in cancellation fixture; no mutation threshold change or rerun-only workaround. Exact-head CI required.

| B09i4e | Enforce Ed25519 seed consistency at private JWK boundaries | Submitted; hosted verification pending |

- At 5c4d55e Security & Standards 47033141921 completed 42 success, zero failures, three conditional skips; Documentation 47033141392 passed. Previous mutation preflight failure resolved on cumulative head. Archive and all non-deferred gates verified.
- JwkOkpCodec export and expanded-secret import previously relied on sodium_crypto_sign_publickey_from_secretkey, which extracts the embedded public suffix rather than verifying the seed. Apply the same seed-derived consistency check already used by AsymmetricSigningKeySet; reject a modified seed with unchanged suffix. Keep valid 32-byte seed and existing consistent 64-byte expanded-secret import, export format and X25519 behavior. Regression covers both boundaries and expanded-key positive control. No hot signing-path change, new class or dependency. SEC / CORE-01. Exact-head hosted verification required.

| B09i4f | Explicit native Ed25519 seed width validation | Submitted; hosted verification pending |

- At 1c6e873, Security & Standards 47034095867 completed 37 success, five failures, three conditional skips; Documentation 47034095193 passed. Four failures share PHPStan argument.type at JwkOkpCodec.php:151 (analysis 144006051064, release acceptance 144005852137): substr result lacks non-empty-string refinement. Validate exact seed width before native derivation, retaining full expanded secret consistency verification and typed denial. No test or analyzer weakening.
- The fifth failure, Windows publication job 144005852670, stopped inside setup-php fetching the Curl CA certificate bundle, before any project tests ran. This is a setup/download failure rather than observed file-publication failure. Preserve fail-fast, TLS verification and Windows gate; require successful new-head execution. No workflow workaround or claim of release readiness.

| B11h | Temporarily defer Windows publication on remediation PR only | Submitted; hosted verification pending |

- At 305d75c, Security & Standards 47034615262: 41 passed, one failed, three conditional skips. Documentation 47034614347 passed. All analyzer findings from B09i4e cleared; cumulative Linux quality, security, mutation, ordinary benchmark and archive gates passed. Windows setup-php CA bundle download failed before project tests in job 144007577756 and targeted retry 144009922776. Last verified Windows pass: 5c4d55e / job 144002673140. Successful and failed runs used the same setup-php action revision and named runner image. External download failure confirmed; responsible upstream service not established.
- Maintainer explicitly requested skipping the affected job temporarily to continue functional work. Limit the deferral to this PR branch; main, schedules and unrelated PRs retain existing conditions. The `windows-certification` label re-enables the unmodified job and the existing labeled/unlabeled trigger runs CI. Keep fail-fast, TLS and tests unchanged.
- [ ] Restore the original Windows job condition and obtain successful exact-head Windows publication evidence before merge/release. Do not count the deferral as a pass. Existing matched-host performance restoration remains separately required. Expected four conditional skips during remediation.

| B09i4g | Make fixed-width digest configuration errors deterministic | Submitted; hosted verification pending |

- Reviewed StringHasher, FileHasher, integrity guide, exception handling and architecture contracts. A non-null length override for fixed-width SHA verification was rejected only after successful digest grammar admission; malformed digest input masked the invalid configuration. Enforce the existing hash-operation length policy before digest grammar checks in both verifiers, including caller-owned streams. Invalid configuration now consistently raises HashingException; malformed digest with valid configuration remains false and does not consume input. Regression exercises string, local-path and stream verification with malformed and valid digest shapes. No additional hashing work, API or dependency change. Document precedence. TYPE / CORE-01 / DATA.
- Keep exhaustive semantic audit open: targeted review and zero analyzers are not a substitute for evidence on every file. Windows and matched-host gates remain explicitly deferred and must be restored before release.

| B12e | Reconcile compatibility impact, inventory and release checklist | Documentation submitted; candidate acceptance remains open |

- At 00ec7c1, Security & Standards 47036448618 attempt 1: 40 success, one failure, four conditional skips; Documentation 47036447902 passed. PHP 8.6 benchmark job 144014072716 exited 1 during PHPBench JSON execution; the raw uploaded result is empty/unusable. The PHPForge benchmark wrapper captures the command exit status; the log does not establish a measured regression or a runner fault. Targeted rerun requested (attempt 2); keep ordinary benchmark gate unchanged.
- Current recursive inventory: 296 source, 97 test, 29 docs, 13 benchmark files. Compare to main 65cf0e6: 177 commits ahead, 297 changed files, including 185 source and 81 test files; five new runtime files, no removed runtime files. The new transport contract, concrete adapter, context-aware resolver, policy exception and local-file publication helper address distinct correctness boundaries. No unsupported claim of class reduction or exhaustive review.
- Proposed version 4.0.0 (not approved): base RemoteJwks constructor accepted a generic PSR-18 ClientInterface; candidate rejects it unless the object implements RemoteJoseTransportInterface. This is a behavioral backward incompatibility even though the parameter type widened. Borrowed DNS adapter requirement and optional Runwire 4 migration reinforce the need for explicit migration guidance. Security fixes rejecting malformed inputs are distinct from the transport API contract break. Historical release notes preserved.
- Remaining acceptance checklist: finish B09 source-level review with file/range evidence (including remaining Exception and Generate files); reconcile all newly identified defects; verify exact candidate with non-deferred QA; approve release version; restore original Windows and matched-host conditions and obtain exact-head passes; finalize versioned notes and remove temporary plan before release only after recording evidence; publish only by maintainer action; retest actual published package under consumer PHP 8.5. No release gate is waived.

| B09i4h | Bound fixed-width encoded derivation inputs | Submitted; hosted verification pending |

- At d8cb719, Security & Standards 47037768676 completed 41 success, zero failures, four conditional skips; Documentation 47037768384 passed. All ordinary benchmarks, including PHP 8.6, passed. Earlier benchmark failure cause remains unknown; no threshold change. Windows and matched-host performance remain deferred.
- Reviewed all nine Generate files and all 27 Exception files across the preceding and current source reads. Exception hierarchy remains unchanged. KeyDeriver accepted unbounded encoded root key and password salt before enforcing their known raw widths. Check exact canonical encoded length before decode, retain Base64Url canonical validation and ConfigurationException semantics. Add oversized/invalid/noncanonical input regressions and raw/encoded derivation equivalence at minimal fixture cost. Variable-length HKDF inputs and caller-owned random generation lengths retain existing contracts. No new class or dependency; MEM / TYPE / SEC. Exact-head CI required.
- Exhaustive audit still open outside these modules; no inferred pass for unread files.

| B09i4i | Normalize Ristretto native rejection and redact secret parameters | Submitted; hosted verification pending |

- At 340d4b7 Security & Standards 47039038725 completed 41 success, zero failures, four conditional skips. Documentation 47039038434 passed. B09i4h cumulative verification complete.
- Source review: Ristretto255, BinaryCodec, Signature, PasswordGenerator, PasswordPolicy, PasswordHashOptions, PasswordPolicyValidator, PasswordStrength, SecurityPolicy, KeyCandidates and JwkPrivateKeyCodec. Ristretto multiplication and scalar inversion can reject correctly sized inputs at native Sodium boundary, notably zero scalars. Wrap SodiumException in InvalidKeyException without changing native acceptance; redact secret scalar and native private-key details parameters. Regression includes deterministic scalar-one positive control and zero negatives. No per-operation extra arithmetic or new classes. SEC / TYPE / CORE-01.
- Audit remains open outside evidenced reviewed files; green automated gates do not establish exhaustive semantic coverage.

| B12f | Finish candidate documentation and package contract reconciliation | Verified at 3819db8 |

- Reviewed active guide version references and requirements against Composer, archive policy and benchmark harness. Correct stale 3.2 getting-started requirement, historical 3.0 profile wording in current guides, PHP 8.4/8.5-only release language, benchmark adapter/baseline description and README. Preserve historical release notes and historical normative standards baseline; no new OAuth RFC conformance claim.
- Candidate upgrade guide now includes all recent compatibility changes (SHA verification precedence, fixed-width KDF admission, Ristretto rejection), consolidated candidate release notes and exact 340d4b7 evidence. Prior release candidate archive job 144022437100 passed exact file manifest, detailed QA and release guard; production-only installations passed across PHP 8.4–8.6. No Composer or packaging manifest modification required. Consumer feedback evidence already recorded at experiment 7acfd68.
- B12 deliverables implemented; final exact-head Sphinx/archive verification pending. Version 4.0.0 remains proposed, not a tag or publication. Versioned final notes, temporary plan removal and published-package validation remain B13/B04 release actions, not waived by this implementation. B09 exhaustive semantic review remains separately open; Windows/performance deferrals unchanged.

| B12g | Correct RST heading detected by strict Sphinx gate | Verified at 3819db8 |

- Documentation 47040164726 failed one warning at docs/crypto.rst:258 (Sphinx job 144026214439): title underline too short. Match heading width without changing Sphinx strictness. Security run 47040165320 was queued at inspection; no inferred result.

| B09i4j | Consolidate OAuth/OIDC metadata URI admission | Submitted; hosted verification pending |

- Reviewed AuthorizationCodeRecord, OAuthAccessTokenInspector/StatusRecord/StatusStoreInterface, OAuthAuthorizationApproval/Interaction, OAuthAuthorizationServerMetadata, OAuthClientKeySet, OAuthEndpointCapabilityCatalog, OAuthTokenResponse, OAuthProtocolError, OAuthIntrospectionResponse, OpenIdProviderMetadata, PersonalAccessTokenRecord/Policy/Abilities and AuthProtocolPolicy.
- OAuth and OIDC metadata duplicated HTTPS URI validation and permitted raw whitespace/controls, backslashes and port zero. Consolidate in the existing internal AuthProtocolPolicy, apply the existing 2048-byte URI ceiling, reject ambiguous raw input before parse_url, preserve endpoint query support and issuer query denial. Both consumers use the same contract; remove two private copies, no new class. Regression covers OAuth and OIDC rejection and positive endpoint query. SEC / TYPE / CORE-01. Document migration behavior. Exact-head CI required.

| B09i4k | Reuse validated native certificate and signing resources | Submitted; hosted verification pending |

- Reviewed OAuth authorization and access-token status/issue/result objects, client authentication result and method enums, capability/error/grant/endpoint enums, resource/revocation/introspection results, resolver interfaces, refresh grant/record/result/store contracts, OpenID interaction/authorization/subject interfaces and result objects, PAT record/ability/policy/store/result objects, AuthTokenClass. No additional concrete defect established in those reviewed data carriers and contracts.
- Reviewed CertificateInspector, CertificateOptions, CsrInspector, KeyExchange, KeyPairGenerator, OpenSSL CertificateAuthority/Builder/Parser/CsrBuilder/DiffieHellman/KeyPairGenerator/Signer and Sodium SessionKeyExchange/KeyPairFactory. CA signing previously passed the original unvalidated certificate string through native signing despite strict single-certificate admission elsewhere. Validate the CA certificate once before staging and pass its native resource. Self-signing reuses the already loaded private key instead of decoding/loading it twice; encrypted key support is covered by the existing direct CA chain regression. Added ambiguous CA input negative test. No public signature change or new abstraction. SEC / PKI / CORE-01.
- At be25a8c Documentation 47040479305 passed after the RST correction. Security run 47040479615 was still running at inspection; exact cumulative certification remains required. Full audit not inferred from this subset.

| B09i4l | Normalize native Sodium key-exchange rejection | Submitted; hosted verification pending |

- SessionKeyExchange validates sizes but native scalar multiplication and directional key derivation can reject low-order peer inputs of exactly the required size. Map SodiumException to the declared InvalidKeyException while retaining native validation and successful output. Regression includes zero-peer rejection in all three operations and a valid scalar multiplication. No extra cryptographic operation on successful paths. SEC / TYPE. Document non-retryable peer rejection. Exact-head CI required.

| B09i4m | Complete DPoP URI and compact-framing boundary review | Submitted; hosted verification pending |

- Reviewed DpopProof and RefreshTokenArtifact; DPoP manual compact split allocated a delimiter-sized array and accepted ambiguous raw URI characters/zero ports; public JWK exclusion omitted multi-prime private member oth. Bound compact split to four entries, reject ambiguous URI characters before parse_url, preserve valid HTTP(S) scheme, default port normalization and query exclusion; reject oth. Regression covers issue and verify, unchanged query exclusion, invalid JWK and delimiter flood. No replay policy change or new abstraction. SEC / MEM / TYPE.
- Additional source review: Certificate contracts, all seven certificate enums, directional key result, Sodium key generators, AEAD/Protection/Integrity enums and data-protection metadata/result; Internal SystemClock, CompactPayloadResult, EcdsaSignatureConverter, version enums, Json, SecureCompare, VersionedPayloadResult; Password compromised-checker contract and null implementation, hash enum and result DTOs; Security key/purpose/status/readiness/result DTOs and Token JWE enums/purpose and signed-payload result DTOs. No further concrete defect established in these reviewed units.
- At 8b8a3d6 Documentation 47040921748 passed; cumulative Security & Standards 47040922152 queued at inspection. All B12 content deliverables are implemented and previous package manifest verified; final candidate archive evidence remains required. B09 broad source coverage improved, but an exhaustive every-file review of tests/workflows and source call-chain evidence has not been independently established. Do not mark the exhaustive audit complete based on automated coverage alone.

| B09i4n | Preserve loaded OpenSSL signing key across native by-reference CSR call and resolve style findings | Verified at 3819db8 |

- At 751beea, Security & Standards 47041181479 completed 31 success, ten failures, four conditional skips; Documentation 47041180564 and PR check passed. All six QA configurations report the same Pint blank-line issue in SessionKeyExchange (e.g. job 144029840500), with Pest passing. Release candidate acceptance 144029779334 shows the same two missing blank lines. All three analysis jobs report PHPStan argument.type at CertificateBuilder.php:54 (144029840431); Psalm and Composer audit passed in inspected analysis. The native openssl_csr_new private-key argument is by reference, so its post-call type is widened. Pass a separate local variable to CSR generation, retaining the already validated native key for signing. No second key parse, suppression, or threshold change. Exact-head verification required.

| B09i4o | Complete public Ristretto scalar operation regression coverage | Verified at 3819db8 |

- PR #35 code-scanning discussion includes six PossiblyUnusedMethod notices on Ristretto255 scalar operations (alerts 6590–6595). All six are intentional public primitives. Add deterministic scalar field identity tests and malformed-width denial for reduceScalar, scalarAdd, scalarSubtract, scalarMultiply, scalarNegate and scalarComplement; no API annotation bypass, suppression or removal of supported operations. These are coverage improvements rather than a claim that historical nonblocking notices caused the latest failed CI.
- Re-reviewed CurlRemoteJoseTransport, NativeRemoteJoseHostResolver and PublicUnicastAddress; exact peer admission, TLS, no proxy/redirect, bounded response, resolver output checks and cancellation contract remain intact. Existing sanitizer file unchanged; no new taint escape. B02 independent network verification remains distinct from published consumer acceptance.
- Documentation 47041817103 passed at bc18005; security run 47041817448 queued at inspection. Recheck cumulative head before closure.

| B12h | Close verified candidate documentation and packaging deliverables | Complete at 3819db8 |

- Exact candidate 3819db87da44fca78f8e31347f8141b6717e11c2: Security & Standards [47041970304](https://github.com/infocyph/Epicrypt/actions/runs/47041970304) completed 41 success, zero failures, four conditional skips. [Strict Sphinx 47041969897](https://github.com/infocyph/Epicrypt/actions/runs/47041969897) and PR check passed. [Release candidate acceptance 144032410712](https://github.com/infocyph/Epicrypt/actions/runs/47041970304/job/144032410712) passed, including exact archive manifest and release guard. Production-only declared-extension checks passed on PHP 8.4 (144032410882), 8.5 (144032410572), 8.6 (144032410849). All active analysis, QA, independent interoperability, mutation and ordinary benchmark gates passed. B09i4i–o cumulative corrections verified at this revision.
- B12 candidate scope completed. Final release version approval, versioned notes and temporary plan removal after acceptance, exact release-head recheck, Windows/host performance restoration and published-package consumer retest remain B13/B11/B10/B04; none is waived or counted as a pass. Historical evidence remains valid only for the cited candidate. B09 exhaustive source/test/workflow review remains separately open.

| B09i4p | Strengthen authoritative refresh-store conformance coverage | Submitted; hosted verification pending |

- Reviewed test-side architecture/dependency guards, authentication and cross-capability parser corpora, snippet syntax verifier, documented OAuth lifecycle, sensitive-parameter reflection guard, OAuth client/authorization-code/refresh-token conformance suites and in-memory refresh implementation. The corpus tests establish crash resistance, not complete rejection for every input; retain separate explicit negative assertions in capability tests. In-memory stores are test doubles, not proof of production multi-worker atomicity.
- RefreshTokenStoreConformance previously exercised creation, rotation and revocation but omitted direct inspect() contract assertions. Assert unknown and mismatched authenticated state return INVALID, exact active state remains usable after inspection, consumed inspection does not revoke the successor, reuse revokes both records, and idle expiration is exclusive at the boundary. Extend the existing suite without production changes, additional class, or new dependency. Actual consumer durable-store acceptance remains B04.
- B12 completed at verified 3819db8; final release-head checks remain B13. Exact-head verification required for this test-only batch.

| B09i4q | Isolate stateful refresh inspection assertions | Verified at ef80c49 |

- At d965680 Security & Standards 47042815744 completed 37 success, four failures, four conditional skips; Documentation 47042815324 and PR check passed. All three analysis jobs and release acceptance report the same PHPStan argument.unresolvableType at RefreshTokenStoreConformance.php:65 (analysis 144035466852 and acceptance 144035290459). Psalm, all six QA configurations, interoperability, mutation and ordinary benchmark jobs passed.
- Stateful store inspection results legitimately change after create/rotate/reuse. Repeated inline PHPUnit assertSame calls cause analyzer narrowing across distinct store state transitions. Move the nine inspection assertions through one private typed test helper that performs a fresh inspect and exact enum comparison each time. Preserve all assertions, records and timestamps; no production change, ignore directive or configuration override. Require exact-head hosted verification.

| B09i4r | Parse complete PHP documentation blocks across blank lines | Verified at ef80c49 |

- Re-reviewed authorization-code, replay, access-token status, authorization, client, PAT and usage in-memory stores and state/PAT contract tests. These are test fixtures, not production distributed-store implementations. Do not infer real durable-store guarantees from them.
- Concrete test defect: SnippetSyntaxTest terminated a code block on the first unindented blank line following its opening PHP tag. Source inspection confirms 26 affected complete examples across getting-started.rst, crypto.rst, token.rst, oauth-lifecycle.rst and runwire-integration.rst alone. Preserve interior blank lines and stop only at dedented nonblank content, extracting through a small existing-test-file helper. Regression deliberately places invalid PHP after an interior blank and asserts the entire source and ParseError. Retain minimum count and TOKEN_PARSE, no exceptions/skip changes. All complete examples must now pass hosted QA; any newly exposed actual documentation errors must be corrected. B12 prior package/Sphinx evidence remains recorded, but full snippet revalidation is mandatory.
- At a60ff91 Documentation 47043681681 passed; cumulative Security & Standards 47043682753 queued at inspection. Do not infer analyzer result before latest completion.

| B09i4s | Enforce symmetric positive-integer admission in ECDSA conversion | Verified at 78754fe |

- At ef80c49 Security & Standards [47043857870](https://github.com/infocyph/Epicrypt/actions/runs/47043857870) completed 41 success, zero failures, four conditional skips; Documentation 47043857653 and PR check passed. Stateful refresh-store conformance and full PHP snippet validation verified. B12 remains closed.
- Reviewed smoke scripts for production-only installation, persistent Runwire host, independent PKI and HTTPS peer admission (including Python listener), Pathwise stream integration, mock transport and relevant workflow orchestration. Independent network checks require public positive controls and zero private dispatch; mocked transport is not network evidence. Matched-host certification remains deferred.
- Re-reviewed EcdsaSignatureConverter and its tests plus Jws/AsymmetricJwt call sites. DER decoding rejects zero r/s, whereas raw JOSE-to-DER conversion encoded zero and passed it to native verification. Reject zero coordinates at the same conversion boundary using the existing SignatureEncodingException, without additional work on valid inputs (reuse existing trim/check). JWS and JWT already catch conversion failures and deny signatures. Regression covers zero r/s and valid minimal coordinates for all three supported curve widths. No new class, dependency, wire-format or public API change. Exact-head CI required.

| B09i4t | Bound OKP key decoding and redact private JWK validation arguments | Submitted; hosted verification pending |
| B04a | Prepare and start focused original consumer feedback acceptance | Consumer commits submitted; installed-package evidence pending |

- At 78754fe [47045423795](https://github.com/infocyph/Epicrypt/actions/runs/47045423795) completed 41 success, zero failures, four conditional skips. Documentation 47045423494 passed. B09i4s cumulative verification complete.
- Re-reviewed JwkOkpCodec, JwkPrivateKeyCodec, JwkCertificateBinding and Jwks entrypoints. Check the encoded 32-byte public/seed widths (43 chars) and permit the existing expanded Ed25519 64-byte secret width (86 chars) only for that curve before Base64URL decode. Remove d from the public validation copy and redact secret-bearing arrays in both codecs and the public import entrypoint. Existing canonical decoding and seed/public equality checks remain unchanged; regression covers both valid curve imports and oversized/unsupported-width fields. No new class or dependency. MEM / SEC / TYPE.
- Consumer main f09b67dc35b0b975fc38267550f24715a77d5160 migrates the original isolated rebinding probe to the actual approved-peer adapter where installed, retaining the legacy reproduction path otherwise, independent HTTP peer observation and Composer version/reference evidence. Consumer 9d012d3a53b070bf9e1c437122efe407a298af9c adds the focused five-job published-graph acceptance workflow: original jwks-dns-rebind, pki, detached-crypto, consent-scope-policy plus jwks-dns-public positive control; all pgsql/worker/fused, PHP 8.5, existing frozen tuples and workers. No package pin, tag or vendor edit. See external feedback. B04 remains open for actual published-candidate installation and successful jobs; the separate Redis-backed remote-JWKS fixture still needs migration. Foundation PAT transaction behavior remains out of scope.
- B09 exhaustive test/source/workflow evidence remains open; no fabricated closure. B12 remains closed and deferred release gates unchanged.

| B09i4u | Bound EC public JWK coordinates before decoding | Submitted; exact-head hosted verification pending |

- At 35e4674 [Security & Standards 47048045404](https://github.com/infocyph/Epicrypt/actions/runs/47048045404) completed 41 success, zero failed, four conditional skips; [documentation 47048044712](https://github.com/infocyph/Epicrypt/actions/runs/47048044712) passed. B09i4t verified at that revision.
- SEC-01/SEC-02 (resource bounds and unchanged crypto), TYPE-01 (admission before decoding), STRUCT-01 (existing codec), COMPAT-02 (preserve valid inputs), FLOW-02/EXEC-03 (no gate change, exact-head tests pending): JwkPublicKeyCodec previously allocated decoded EC coordinates before checking the expected width. Derive canonical encoded width from the existing algorithm-specific byte width, reject invalid curve/length before decoding, and retain native canonical decoding and point checks. Tests cover positive imports and oversized/short coordinates on P-256, P-384 and P-521. No new class, public API, dependency, storage, concurrency or worker change; no benchmark claim. RSA/private/symmetric JWK and complete audit reconciliation remain open.

| B09i4v | Bound RSA and private EC JWK resource admission | Submitted; exact-head hosted verification pending |

- B09i4u at ddc09e4: documentation passed; at inspection Security & Standards 47049266596 had 40 successes, zero failures, four conditional skips and release-candidate acceptance still running. Do not claim completed certification until verified.
- SEC-01/TYPE-01: public RSA modulus/exponent encoded lengths bounded to 1366 characters (8192-bit maximum, existing generation enum ceiling); matching public/private export and native private import size policy. Private EC curve and field sizes are checked before phpseclib parsing. Forward only required cryptographic parameters, not unbounded unrelated metadata, to the existing loader. Retain metadata validation, multi-prime rejection and native key type/size checks. COMPAT-02: intentional upper bound for previously accepted oversized imported RSA JWKs and canonical EC private widths documented in migration guide; no valid generated key format change. STRUCT-01: reuse existing policy and codecs, no new classes or dependencies. FLOW-02/EXEC-03: regression tests for valid public/private RSA and EC imports and oversized fields, exact-head verification pending. No changes to storage, worker lifecycle, gates or security suppressions.

| B09i4w | Enforce symmetric JWK algorithm, purpose and key size | Submitted; exact-head hosted verification pending |

- SEC-01/SEC-02/TYPE-01: enforce the existing SymmetricJwtAlgorithm minimum key size on oct signing imports/exports, bound HMAC keys to 1024 bytes, and accept only the currently supported 256-bit symmetric encryption algorithms with exactly 32 bytes. Reject unknown algorithm/purpose combinations and bound encoded key length before decoding. COMPAT-02: the new HMAC maximum and strict supported algorithm/purpose contract are intentional compatibility changes documented in the upgrade guide; existing supported generated keys remain compatible. STRUCT-01: one cohesive helper, existing enum/policy, no new class/dependency. FLOW-02/EXEC-03: positive/negative import/export regressions across algorithms and maximum boundary; no gate or assertion weakening. No storage/runtime change. CI pending; earlier RSA/private batch requires cumulative verification.

| B09i4x | Redact key-bearing JWK and encoding boundary parameters | Submitted; exact-head hosted verification pending |

- SEC-01/OBS (secret-bearing traces): redaction now spans general JWK arrays and sets at import, resolution, thumbprint and certificate binding boundaries, DPoP public input, OAuth client key admission, remote JWKS normalization and Base64URL/PEM conversion. A public-key-labelled input can still carry private data before rejection. Do not infer public data from the variable name. Expand the existing reflection guard to JWK array parameters and explicitly test shared encoding boundary attributes. STRUCT-01: no new abstraction or production path; no token format, key policy, worker, dependency or detector configuration change. FLOW-02/EXEC-03: verify exact head; previous EC run 47049266596 had 40 success and four skips before its one remaining job was cancelled by superseding work, not a completed pass. RSA and symmetric batches require cumulative hosted acceptance.

| B09i4y | Resolve exact Pint constant ordering failure | Submitted; hosted verification pending |

- At 4375859, Security & Standards 47049997052 reported the same Pint ordered_class_elements finding in QA job 144059322859 and release acceptance 144059245320. The release processor output places MAX_SYMMETRIC_JWK_ENCODED_BYTES before MAX_SYMMETRIC_JWK_KEY_BYTES. Apply exactly that ordering; no logic, threshold, assertion, or detector change. Other jobs were unfinished or superseded at inspection. Require cumulative exact-head CI for B09i4u–y.

| B09i4y2 | Correct DPoP context redaction regression | Submitted; hosted verification pending |

- At e622149, run 47050290253 multiple mutation jobs failed the same baseline reflection test, identifying OAuthDpopContext::__construct::$publicJwk (job 144060358624, 465 tests passed). Apply the missing SensitiveParameter attribute at the promoted constructor parameter; retain the expanded detector and all assertions. SEC-01, FLOW-02. No runtime policy change; verify cumulative head.

| B09i4z | Bound JWK certificate-chain parsing and publication | Submitted; exact-head hosted verification pending |

- SEC-01/TYPE-01/MEM: bound public JWK certificate binding and x5c validation to lists of 1–16 entries and 1 MiB per encoded certificate input, before regex/Base64 allocation; apply the same PEM bound to reconstructed input. This uses the existing PKI certificate and intermediate bounds as a conservative limit; document the intentional compatibility restriction. Retain exact canonical DER, native certificate, thumbprint and leaf-key checks; binding remains distinct from trust-chain validation. Existing positive regression plus oversized PEM, x5c and count negatives. No new abstraction, dependency, storage or workflow change; FLOW-02/EXEC-03 exact-head verification pending.

| B09i4z2 | Correct symmetric fixture positive-length inference | Submitted; hosted verification pending |

- Analysis job 144060618594 at e622149 reports one Psalm ArgumentTypeCoercion at Jwks2Test.php:321, random_bytes($width - 1). PHPStan passed. Derive the one-byte-short test key from the already generated valid key with substr, retaining exact malformed-width assertion. No production change or suppression. The reflection failure in QA/mutation is separately addressed by B09i4y2. Exact-head verification pending.

| B09i5a | Reject private material at the remote public JWKS cache boundary | Submitted; exact-head hosted verification pending |

- SEC-01/DATA (public key cache ownership): a remote document could previously carry d/p/q/dp/dq/qi/oth/k or oct keys into the public-key cache and load result. Deny on member presence (including null) or symmetric key type, before publication. A policy rejection cannot use stale keys. A contaminated cached entry is evicted before retrieval; failure to invalidate remains fail closed. Existing malformed-structure and ordinary transient failure behavior preserved. No new dependencies, storage adapter, cache namespace or public API; compatibility tightening documented. Positive public retrieval and negative remote/cache/stale regressions added. FLOW-02/EXEC-03 exact-head verification pending.

| B09i5b | Correct remote JWKS formatter finding | Submitted; hosted verification pending |

- At 3278b58 run 47050859675, release job 144062262440 and QA job 144062365235 identify the same blank-line-before-try Pint rule in RemoteJwks::cached. Apply the processor's exact whitespace correction. Documentation 47050859320 passed. No runtime or detector change. Recheck cumulative head.

| B09i5c | Reconcile remote admission complexity and certificate boundary typing | Submitted; hosted verification pending |

- Analysis 144062365154 at 3278b58 reports PHPStan nullsafe.neverNull in cached(), complexity.functionLike (15) in normalizeKeys(), and both analyzers flag the list check on a parameter already documented as a list. The cache entry guarantees a non-null cache; use direct delete there. Separate cohesive per-key normalization from bounded collection traversal, preserving every rejection and cache policy. Document the certificate binding internal input as an array of string values before its explicit list admission; do not remove the runtime guard. STRUCT-01/TYPE-01/FLOW-02: source-level corrections only, no suppressions or gate change. Cumulative exact-head verification required.

| B09i5d | Resolve shared Psalm cache reference and exception findings | Submitted; hosted verification pending |

- At 1e3c5b7 run 47051326032, all three analysis workers fail the same two Psalm findings: PossiblyNullReference and MissingThrowsDocblock in RemoteJwks::cached (job 144063929004). PHPStan passes; documentation and 34 security jobs passed at inspection. Capture the cache adapter once, return immediately for null, use that non-null local for both get/delete, and document PSR-16 InvalidArgumentException propagated to the existing outer catch. No suppression, altered stale policy or new dependency. FLOW-02/TYPE-01/EXEC-03: cumulative verification pending.

| B09-final-a | Reconcile semantic review evidence and active guides | Submitted; final independent coverage and hosted verification pending |

- At bf303a3 run 47051776047, inspection shows 40 jobs successful, zero failures, four conditional skips and one running release-candidate job. All three analysis and six QA variants, independent interoperability, mutation and ordinary component benchmark jobs passed. Documentation 47051777171 passed. Record only observed results; the release-candidate job and subsequent exact-head verification remain mandatory.
- Current recursive inventory: 466 files, 296 source, 97 tests, 29 documentation, 13 benchmarks, two workflow definitions. Source group counts agree with B09. Cross-check prior named and grouped reviews (B09i through B09i5d) against current inventory, including certificate/crypto enums and contracts, all Generate and Exception files, Auth result/store/interaction carriers, security result/key metadata, internal binary/file helpers and Runwire context. Re-read larger previously group-referenced units: AuthorizationCodeArtifact, OAuthAuthorizationCodeIssuer, OpenIdAuthorizationCodeIssuer, OAuthAuthorizationInteraction, OAuthAccessTokenStatusRecord, RefreshTokenArtifactClaims/Grant/StoreInterface, OAuthJwksPublisher, RemoteJwksConfiguration, RemoteJoseResource, AeadAlgorithm and KeyMaterialGenerator. No new concrete issue was established in those additional reads.
- Reconciled authentication test assertions for protocol bounds, code/client/redirect/PKCE/identity binding, authorization state, private_key_jwt, bcrypt limits, refresh replay and authoritative state, OIDC claims and interaction, PAT lifecycle and retry timing; crypto and PKI tests for native feature support, fixed widths, vectors, key-purpose isolation, malformed and ambiguous certificate inputs; generation, password, integrity, file and stream tests for stable fixtures, exact digest policy, failure-safe publication, borrowed cancellation, task isolation and ownership; JWT/JWS/JWE tests for algorithm and claim bounds, replay expiry, distinct threshold keys, detached payloads, encryption recipient checks and phpseclib migration. Reviewed independent PHP/Node interoperability assertion/error paths and host comparator test. Combined with earlier explicit support, smoke, parser corpus and documentation test review. Test-case/assertion reconciliation is not a new full line-by-line inspection of every test helper.
- Active guides checked for consistency with migration and ownership contracts (including architecture, standards, benchmarking, crypto, certificate/PKI, generation, data protection, password, integrity, security, token, OAuth/OIDC, PAT, remote JOSE, Runwire and durable storage); historical release documents and Sphinx configuration retained. Update token and remote JOSE guides for the latest bounds and public-only cache admission; no example or public signature changes.
- CORE/FLOW/COMPAT/TYPE/STRUCT/REQUEST/MEM/SEC/DATA/OBS/CONFIG/OPS: current findings addressed in tracked batches; PERF matched-host certification remains B10 as directed. No new architecture or runtime ownership changes, no evidence of durable external store atomicity inferred from test doubles. B04 publication/consumer, B10 performance, B11 restored gates and B13 final certification remain distinct. Full per-file semantic evidence still requires reconciliation of grouped source notes and remaining test helper details; do not mark B09 complete from a CI pass alone.

| B11-final-a | Restore Windows file publication gate and reconcile consumer preparation | Submitted; exact-head platform verification pending |

- Exact head cc66806056c4630eae363f881ce0d6a796fc0a7a: [Security & Standards 47052300899](https://github.com/infocyph/Epicrypt/actions/runs/47052300899) completed 41 successful, zero failed and four conditional skips; [Documentation 47052300469](https://github.com/infocyph/Epicrypt/actions/runs/47052300469) completed successfully. B09i4u–B09i5d and B09-final-a cumulative hosted verification passed, including candidate archive acceptance. This is not a published package.
- B04b: consumer [5c12e56](https://github.com/infocyph/infbyte-app-experiment/commit/5c12e56d84eca9082e4371cc267ff40f91d4c476) replaces the mismatched loopback TLS destination with a matching synthetic public address bound to the dedicated hosted runner loopback, keeps the real Redis service and original assertions, selects the actual approved-peer adapter when installed, records independent listener peer evidence and Composer reference, adds the existing frozen workload to focused acceptance. Legacy PSR-18 path tests only the old package. Published-package and Foundation scope acceptance remain open.
- Remove temporary branch-specific Windows label restriction. Run the original Windows publication test on applicable PR/push events with all existing assertions and runner settings. No performance gate change (B10 remains deferred by maintainer), no change to release routing, analyzers, suppressions or dependency policy. B11 remains open until the Windows and deferred matched-host gates pass at the exact candidate; B13 remains open.
- B09 final helper review: reread Pest binding, MutableClock, dependency/architecture tests, fuzz and full snippet parser, Pathwise stream ownership/containment fixture and in-memory RemoteJoseMockTransport. Mock transport proves boundary forwarding only; independent HTTPS test remains mandatory. No new concrete production finding established in this subset. Full semantic reconciliation remains open rather than inferring closure from green CI.

| B09-final-b | Complete cumulative semantic audit inventory reconciliation | Completed for reviewed candidate f06cf40; tracker-only commit verification pending |

- Exact runtime/workflow candidate `f06cf402b2bc50a0cd094189a570c2dbaa1150af`: [Security & Standards 47053741807](https://github.com/infocyph/Epicrypt/actions/runs/47053741807) completed 42 successful, zero failed, three conditional skips. [Windows atomic file publication job 144071843851](https://github.com/infocyph/Epicrypt/actions/runs/47053741807/job/144071843851) and [Documentation 47053740477](https://github.com/infocyph/Epicrypt/actions/runs/47053740477) passed. Remaining skips: matched Alpine FPM performance, tag-only release, conditional security report. No performance or published-package claim.
- Reconcile all 296 source files to the cumulative named/capability-grouped B09 reviews. Re-read previously grouped OAuth status/result/issue and resolver contracts, refresh results/record/grant/store, OIDC interaction/claim/subject contracts and PAT result/ability/policy/store units, certificate contracts/enums/parser/Sodium factories, protection and integrity enums/DTOs, internal version enums, password result/checker/algorithm units, security key/status/readiness/result units and JOSE/payload result/enums. Together with B09-final-a and previous source review evidence, no further concrete defect was established in those reconciled units. The audit records cumulative review, not a fresh independent line-by-line reread of all files.
- Re-read the remaining storage conformance helpers: AuthorizationCodeStoreConformance, RefreshTokenStoreConformance, OAuthClientStoreConformance, InMemoryAuthorizationCodeStore, InMemoryJwtReplayStore, InMemoryOAuthAuthorizationStore, InMemoryOAuthAccessTokenStatusStore, InMemoryOAuthClientStore, InMemoryPersonalAccessTokenStore and InMemoryPersonalAccessTokenUsageStore. Their sequential contract assertions and fixture behavior do not demonstrate production distributed-store atomicity; adapter qualification remains B04/consumer-owned. Combine with B09i4p/r/s and B09-final-a test-case/assertion review, helper and workflow review, and active-guide consistency review. No additional B09 implementation finding remains open in the reviewed scope. Keep performance and publication gates separate.
- Consumer focused acceptance [47053637992](https://github.com/infocyph/infbyte-app-experiment/actions/runs/47053637992) at 5c12e56: 3 successes, 3 failures. The migrated Redis JWKS fixture [144071497741](https://github.com/infocyph/infbyte-app-experiment/actions/runs/47053637992/job/144071497741) passed using published Epicrypt 3.3 ref 65cf0e619d22ece5a2e52cfaa3988120cf170ff6 and legacy transport; independent listener observed all ten approved local peer requests. Public DNS and detached crypto passed. Rebinding and native PKI failures reproduce old installed package; consent scope blocked by Foundation PostgreSQL JSON equality. Retest the actual published remediation. No consumer package override.
- B09 closure is an implementation/audit disposition, not a guarantee of absence of bugs. The precise file register below associates the reviewed candidate inventory with cumulative evidence; group references describe prior grouped review, not a claim each file was reviewed in each listed batch. B10 performance remains deferred by maintainer; B11 now has Windows pass but awaits matched-host restoration; B13 version approval and published acceptance remain open. No merge or publication.

### B09 source file register (reviewed candidate f06cf40)

- `src/Auth/` (105) — B09a1–a8, B09e1/e3/e4, B09i4j/k/m/y2, B09-final-a/b: `Internal/AuthProtocolPolicy.php`, `OAuth/AuthorizationCode.php`, `OAuth/AuthorizationCodeArtifact.php`, `OAuth/AuthorizationCodeConsumeStatus.php`, `OAuth/AuthorizationCodeIssue.php`, `OAuth/AuthorizationCodeRecord.php`, `OAuth/AuthorizationCodeStoreInterface.php`, `OAuth/OAuthAccessTokenInspector.php`, `OAuth/OAuthAccessTokenIssue.php`, `OAuth/OAuthAccessTokenService.php`, `OAuth/OAuthAccessTokenStatusRecord.php`, `OAuth/OAuthAccessTokenStatusStoreInterface.php`, `OAuth/OAuthAccessTokenType.php`, `OAuth/OAuthAccessTokenValidationResult.php`, `OAuth/OAuthAccessTokenValidationStatus.php`, `OAuth/OAuthAuthorizationApproval.php`, `OAuth/OAuthAuthorizationAudienceResolverInterface.php`, `OAuth/OAuthAuthorizationCodeConsumeResult.php`, `OAuth/OAuthAuthorizationCodeConsumeStatus.php`, `OAuth/OAuthAuthorizationCodeConsumer.php`, `OAuth/OAuthAuthorizationCodeIssueResult.php`, `OAuth/OAuthAuthorizationCodeIssuer.php`, `OAuth/OAuthAuthorizationCodeTokenExtensionInterface.php`, `OAuth/OAuthAuthorizationInteraction.php`, `OAuth/OAuthAuthorizationInteractionRequirement.php`, `OAuth/OAuthAuthorizationRecord.php`, `OAuth/OAuthAuthorizationRequest.php`, `OAuth/OAuthAuthorizationRequestValidator.php`, `OAuth/OAuthAuthorizationResult.php`, `OAuth/OAuthAuthorizationServerMetadata.php`, `OAuth/OAuthAuthorizationStoreInterface.php`, `OAuth/OAuthClient.php`, `OAuth/OAuthClientAssertionResult.php`, `OAuth/OAuthClientAssertionStatus.php`, `OAuth/OAuthClientAssertionValidator.php`, `OAuth/OAuthClientAuthenticationFailureReason.php`, `OAuth/OAuthClientAuthenticationMethod.php`, `OAuth/OAuthClientAuthenticationResult.php`, `OAuth/OAuthClientAuthenticator.php`, `OAuth/OAuthClientKeySet.php`, `OAuth/OAuthClientSecret.php`, `OAuth/OAuthClientStoreInterface.php`, `OAuth/OAuthClientType.php`, `OAuth/OAuthDpopContext.php`, `OAuth/OAuthDpopValidator.php`, `OAuth/OAuthEndpointCapability.php`, `OAuth/OAuthEndpointCapabilityCatalog.php`, `OAuth/OAuthErrorCode.php`, `OAuth/OAuthGrantType.php`, `OAuth/OAuthIntrospectionEndpoint.php`, `OAuth/OAuthIntrospectionResponse.php`, `OAuth/OAuthIntrospectionResult.php`, `OAuth/OAuthJwksPublisher.php`, `OAuth/OAuthProtocolError.php`, `OAuth/OAuthResourceAccessTokenResult.php`, `OAuth/OAuthResourceAccessTokenStatus.php`, `OAuth/OAuthResourceAccessTokenValidator.php`, `OAuth/OAuthRevocationEndpoint.php`, `OAuth/OAuthRevocationResult.php`, `OAuth/OAuthScopeAudienceResolverInterface.php`, `OAuth/OAuthSingleAudienceResolver.php`, `OAuth/OAuthTokenEndpoint.php`, `OAuth/OAuthTokenResponse.php`, `OAuth/OAuthTokenResult.php`, `OAuth/OAuthTokenTypeHint.php`, `OAuth/RefreshTokenArtifact.php`, `OAuth/RefreshTokenArtifactClaims.php`, `OAuth/RefreshTokenArtifactIssue.php`, `OAuth/RefreshTokenGrant.php`, `OAuth/RefreshTokenInspectionResult.php`, `OAuth/RefreshTokenInspectionStatus.php`, `OAuth/RefreshTokenManager.php`, `OAuth/RefreshTokenRecord.php`, `OAuth/RefreshTokenRotationResult.php`, `OAuth/RefreshTokenRotationStatus.php`, `OAuth/RefreshTokenStoreInterface.php`, `Oidc/OpenIdAuthorizationCodeIssuer.php`, `Oidc/OpenIdAuthorizationRequest.php`, `Oidc/OpenIdAuthorizationRequestValidator.php`, `Oidc/OpenIdAuthorizationResult.php`, `Oidc/OpenIdClaimsProviderInterface.php`, `Oidc/OpenIdIdTokenIssue.php`, `Oidc/OpenIdIdTokenIssuer.php`, `Oidc/OpenIdInteractionErrorCode.php`, `Oidc/OpenIdInteractionPolicy.php`, `Oidc/OpenIdInteractionRequirement.php`, `Oidc/OpenIdInteractionResult.php`, `Oidc/OpenIdInteractionState.php`, `Oidc/OpenIdPrompt.php`, `Oidc/OpenIdProviderMetadata.php`, `Oidc/OpenIdSubjectIdentifierProviderInterface.php`, `Oidc/OpenIdSubjectType.php`, `Oidc/OpenIdTokenResponseExtension.php`, `Oidc/OpenIdUserInfoProjector.php`, `Personal/PersonalAccessTokenAbilities.php`, `Personal/PersonalAccessTokenIssue.php`, `Personal/PersonalAccessTokenManager.php`, `Personal/PersonalAccessTokenPolicy.php`, `Personal/PersonalAccessTokenRecord.php`, `Personal/PersonalAccessTokenStoreInterface.php`, `Personal/PersonalAccessTokenUsageStoreInterface.php`, `Personal/PersonalAccessTokenValidationResult.php`, `Personal/PersonalAccessTokenValidationStatus.php`, `Personal/PersonalAccessTokenWildcardPolicy.php`, `Token/AuthTokenClass.php`.
- `src/Certificate/` (34) — B09c1/c7, B09i4k/m, B09i4z, B09-final-b: `CertificateChainVerifier.php`, `CertificateExpiry.php`, `CertificateFingerprint.php`, `CertificateInspector.php`, `CertificateKeyMatcher.php`, `CertificateOptions.php`, `Contract/KeyExchangeInterface.php`, `Contract/KeyPairGeneratorInterface.php`, `CsrInspector.php`, `Enum/CertificateDigest.php`, `Enum/CertificatePurpose.php`, `Enum/ExtendedKeyUsage.php`, `Enum/KeyExchangeBackend.php`, `Enum/KeyUsage.php`, `Enum/OpenSslCurveName.php`, `Enum/OpenSslRsaBits.php`, `KeyExchange.php`, `KeyPairGenerator.php`, `OpenSSL/CertificateAuthority.php`, `OpenSSL/CertificateBuilder.php`, `OpenSSL/CertificateParser.php`, `OpenSSL/CsrBuilder.php`, `OpenSSL/DiffieHellman.php`, `OpenSSL/KeyPairGenerator.php`, `OpenSSL/Support/OpenSslCertificateSigner.php`, `OpenSSL/Support/OpenSslExtensionConfig.php`, `PemNormalizer.php`, `Pkcs12.php`, `Sodium/DirectionalSessionKeys.php`, `Sodium/KeyPairGenerator.php`, `Sodium/SessionKeyExchange.php`, `Sodium/SigningKeyPairGenerator.php`, `Sodium/Support/SodiumKeyPairFactory.php`, `Support/Pem.php`.
- `src/Crypto/` (10) — B09c4/c7, B09h1–h4, B09i4m/s, B09-final-b: `AeadCipher.php`, `BinaryCodec.php`, `Enum/AeadAlgorithm.php`, `Mac.php`, `PublicKeyBoxCipher.php`, `Ristretto255.php`, `SealedBoxCipher.php`, `SecretBoxCipher.php`, `SecretStream.php`, `Signature.php`.
- `src/DataProtection/` (8) — B09c5, B09h1–h4, B09i4m, B09-final-a/b: `EnvelopeProtector.php`, `FileProtector.php`, `ProtectedPayload.php`, `ProtectionAlgorithm.php`, `ProtectionMetadata.php`, `ProtectionOptions.php`, `ProtectionResult.php`, `StringProtector.php`.
- `src/Exception/` (27) — B09i4h (all 27): `ConfigurationException.php`, `Crypto/CryptoException.php`, `Crypto/DecryptionException.php`, `Crypto/EncryptionException.php`, `Crypto/InvalidKeyException.php`, `Crypto/InvalidNonceException.php`, `Crypto/SignatureException.php`, `EpicryptException.php`, `FileAccessException.php`, `Integrity/HashingException.php`, `Integrity/IntegrityException.php`, `Password/InvalidPasswordException.php`, `Password/PasswordException.php`, `Password/PasswordHashException.php`, `Password/SecretProtectionException.php`, `SigningKeyReadinessException.php`, `Token/ExpiredTokenException.php`, `Token/InvalidClaimException.php`, `Token/InvalidTokenException.php`, `Token/KeyResolutionException.php`, `Token/NotYetValidTokenException.php`, `Token/RemoteJosePolicyException.php`, `Token/SignatureEncodingException.php`, `Token/TokenException.php`, `Token/UnsupportedAlgorithmException.php`, `Token/UnsupportedTokenFormatException.php`, `Token/WrongTokenContextException.php`.
- `src/Generate/` (9) — B09c7, B09i2, B09i4h (all nine), B09-final-a: `KeyMaterial/Enum/HkdfAlgorithm.php`, `KeyMaterial/Enum/KeyMaterialEncoding.php`, `KeyMaterial/Enum/KeyPurpose.php`, `KeyMaterial/KeyDeriver.php`, `KeyMaterial/KeyMaterialGenerator.php`, `NonceGenerator.php`, `RandomBytesGenerator.php`, `SaltGenerator.php`, `Support/LengthGuard.php`.
- `src/Integration/` (1) — B09c7, B09h1–h4, B09-final-a: `Runwire/RunwireExecutionContext.php`.
- `src/Integrity/` (3) — B09c7, B09i4g/m, B09-final-a/b: `FileHasher.php`, `IntegrityAlgorithm.php`, `StringHasher.php`.
- `src/Internal/` (19) — B09b1, B09c1/c4/c5, B09d3/d4, B09h1–h4, B09i3, B09i4m/s/x, B09-final-b: `Base64Url.php`, `BinaryKey.php`, `Clock/SystemClock.php`, `CompactPayloadResult.php`, `EcdsaSignatureConverter.php`, `Enum/EncryptedPayloadVersion.php`, `Enum/SignedPayloadAlgorithm.php`, `Enum/SignedPayloadVersion.php`, `Enum/SignedUrlVersion.php`, `Enum/WrappedSecretVersion.php`, `Json.php`, `KeyCandidates.php`, `LocalFileIO.php`, `SecureCompare.php`, `SecurityPolicy.php`, `SignedPayloadCodec.php`, `StreamIO.php`, `VersionedPayload.php`, `VersionedPayloadResult.php`.
- `src/Password/` (14) — B09d1/d2, B09i1, B09i4m, B09-final-b: `Contract/CompromisedPasswordCheckerInterface.php`, `Enum/PasswordHashAlgorithm.php`, `Generator/PasswordGenerator.php`, `Generator/PasswordPolicy.php`, `NullCompromisedPasswordChecker.php`, `PasswordHashOptions.php`, `PasswordHasher.php`, `PasswordPolicyResult.php`, `PasswordPolicyValidator.php`, `PasswordStrength.php`, `PasswordVerificationResult.php`, `Secret/SecureSecretSerializer.php`, `Secret/UnwrappedSecretResult.php`, `Secret/WrappedSecretManager.php`.
- `src/Security/` (20) — B09d1/d3/d4, B09e3/e5, B09i2/i3, B09i4a/m, B09-final-b: `ActionToken.php`, `AsymmetricSigningKeySet.php`, `CsrfTokenManager.php`, `EmailVerificationToken.php`, `Enum/SecurityTokenPurpose.php`, `KeyMetadata.php`, `KeyPurpose.php`, `KeyRing.php`, `KeyRingEntry.php`, `KeyRotationHelper.php`, `KeyStatus.php`, `KeyVerificationResult.php`, `PasswordResetToken.php`, `RememberToken.php`, `SignedUrl.php`, `SignedUrlOptions.php`, `SignedUrlVerificationResult.php`, `SigningKeyReadinessFailureReason.php`, `Support/AbstractPurposeToken.php`, `Support/SignedUrlGuard.php`.
- `src/Token/` (46) — B09b1–b9, B09d4/d5, B09e4, B09i4m/o/s/t–y, B09i5a–d, B09-final-a/b: `Jwt/AsymmetricJwt.php`, `Jwt/ContextAwareRemoteJoseHostResolverInterface.php`, `Jwt/CurlRemoteJoseTransport.php`, `Jwt/DpopProof.php`, `Jwt/Enum/AsymmetricJwtAlgorithm.php`, `Jwt/Enum/JweContentEncryptionAlgorithm.php`, `Jwt/Enum/JweKeyManagementAlgorithm.php`, `Jwt/Enum/SymmetricJwtAlgorithm.php`, `Jwt/Jwe.php`, `Jwt/Jwks.php`, `Jwt/Jws.php`, `Jwt/JwtClaims.php`, `Jwt/JwtFailureReason.php`, `Jwt/JwtPolicy.php`, `Jwt/JwtProfile.php`, `Jwt/JwtReplayMode.php`, `Jwt/JwtReplayStoreInterface.php`, `Jwt/JwtValidator.php`, `Jwt/JwtVerificationResult.php`, `Jwt/OpenIdIdTokenValidator.php`, `Jwt/RemoteJoseHostResolverInterface.php`, `Jwt/RemoteJoseTransportInterface.php`, `Jwt/RemoteJwks.php`, `Jwt/RemoteJwksConfiguration.php`, `Jwt/Support/AesKeyWrap.php`, `Jwt/Support/JosePolicy.php`, `Jwt/Support/JweContentCipher.php`, `Jwt/Support/JweKeyManager.php`, `Jwt/Support/JwkCertificateBinding.php`, `Jwt/Support/JwkOkpCodec.php`, `Jwt/Support/JwkPrivateKeyCodec.php`, `Jwt/Support/JwkPublicKeyCodec.php`, `Jwt/Support/JwkThumbprint.php`, `Jwt/Support/JwsGeneralDocument.php`, `Jwt/Support/JwsSignature.php`, `Jwt/Support/JwtToken.php`, `Jwt/Support/NativeRemoteJoseHostResolver.php`, `Jwt/Support/PublicUnicastAddress.php`, `Jwt/Support/RemoteJoseResource.php`, `Jwt/SymmetricJwt.php`, `Opaque/OpaqueToken.php`, `Payload/PurposeToken.php`, `Payload/PurposeTokenFailureReason.php`, `Payload/PurposeTokenVerificationResult.php`, `Payload/SignedPayload.php`, `Payload/SignedPayloadVerificationResult.php`.

### Test and support inventory (file-level assertion/contract reconciliation)

The test paths below were reconciled against B09i4p/r/s, B09-final-a, B11-final-a and B09-final-b plus earlier focused regressions; where applicable the review was of test assertions rather than a new line-by-line read of every fixture. No automated test is treated as proof of all runtime behavior.

- `tests/` (2): `ArchTest.php`, `Pest.php`.
- `tests/Architecture/` (1): `DependencyBoundaryTest.php`.
- `tests/Auth/` (24): `AuthParserPropertyTest.php`, `AuthProtocolPolicyTest.php`, `OAuth/AuthorizationCodeArtifactTest.php`, `OAuth/AuthorizationCodeRecordTest.php`, `OAuth/AuthorizationCodeStoreConformanceTest.php`, `OAuth/OAuthAuthorizationCodeLifecycleTest.php`, `OAuth/OAuthAuthorizationInteractionTest.php`, `OAuth/OAuthAuthorizationRequestValidatorTest.php`, `OAuth/OAuthAuthorizationSecurityTest.php`, `OAuth/OAuthClientAssertionValidatorTest.php`, `OAuth/OAuthClientAuthenticatorTest.php`, `OAuth/OAuthClientKeySetTest.php`, `OAuth/OAuthClientStoreConformanceTest.php`, `OAuth/OAuthClientTest.php`, `OAuth/OAuthEndpointCapabilityCatalogTest.php`, `OAuth/OAuthStateStoreContractTest.php`, `OAuth/OAuthTokenLifecyclePhaseETest.php`, `OAuth/RefreshTokenArtifactTest.php`, `OAuth/RefreshTokenManagerTest.php`, `OAuth/RefreshTokenStoreConformanceTest.php`, `Oidc/OpenIdAuthorizationTest.php`, `Oidc/OpenIdProviderTest.php`, `Personal/PersonalAccessTokenManagerTest.php`, `Personal/PersonalAccessTokenStoreContractTest.php`.
- `tests/Certificate/` (4): `HardeningTest.php`, `Pkcs12InteropTest.php`, `PkiModelTest.php`, `SodiumAdvancedTest.php`.
- `tests/Crypto/` (4): `AeadContextTest.php`, `CoreServicesTest.php`, `MatrixCoverageTest.php`, `NativeFunctionCoverageTest.php`.
- `tests/DataProtection/` (4): `Epicrypt2Test.php`, `FileProtectionTest.php`, `FilePublicationSafetyTest.php`, `FileStreamProtectionTest.php`.
- `tests/Documentation/` (2): `OAuthLifecycleTest.php`, `SnippetSyntaxTest.php`.
- `tests/Fuzz/` (1): `ParserFuzzTest.php`.
- `tests/Generate/` (3): `GenerationTest.php`, `KeyMaterialGeneratorTest.php`, `PurposeKeyDerivationTest.php`.
- `tests/Integration/` (2): `Pathwise4StreamInteropTest.php`, `RunwireExecutionContextTest.php`.
- `tests/Integrity/` (2): `AllowlistTest.php`, `FileHasherStreamTest.php`.
- `tests/Internal/` (2): `BinaryKeyTest.php`, `EcdsaSignatureConverterTest.php`.
- `tests/Interop/` (4): `auth-epicrypt.php`, `auth-jose.mjs`, `epicrypt.php`, `jose.mjs`.
- `tests/Password/` (1): `Epicrypt2PasswordTest.php`.
- `tests/Security/` (6): `AsymmetricSigningKeySetTest.php`, `KeyRingTest.php`, `PurposeTokenBoundaryTest.php`, `SensitiveParameterTest.php`, `SignedUrlHardeningTest.php`, `SignedUrlRotationTest.php`.
- `tests/Smoke/` (6): `core-no-pathwise.php`, `host-rpm-comparator-test.sh`, `persistent-runwire-host.php`, `pki-staging.php`, `remote-jose-peer-server.py`, `remote-jose-peer.php`.
- `tests/Support/` (13): `AuthorizationCodeStoreConformance.php`, `InMemoryAuthorizationCodeStore.php`, `InMemoryJwtReplayStore.php`, `InMemoryOAuthAccessTokenStatusStore.php`, `InMemoryOAuthAuthorizationStore.php`, `InMemoryOAuthClientStore.php`, `InMemoryPersonalAccessTokenStore.php`, `InMemoryPersonalAccessTokenUsageStore.php`, `InMemoryRefreshTokenStore.php`, `MutableClock.php`, `OAuthClientStoreConformance.php`, `RefreshTokenStoreConformance.php`, `RemoteJoseMockTransport.php`.
- `tests/Token/` (16): `Jwt/AuthKeyPurposeTest.php`, `Jwt/AuthTokenClassTest.php`, `Jwt/JosePolicyTest.php`, `Jwt/JoseProfilesTest.php`, `Jwt/JweTest.php`, `Jwt/Jwks2Test.php`, `Jwt/JwsTest.php`, `Jwt/Jwt2Test.php`, `Jwt/Phpseclib4MigrationTest.php`, `Jwt/PublicUnicastAddressTest.php`, `Jwt/RemoteJwksTest.php`, `Jwt/ReplayExpiryBoundaryTest.php`, `OpaqueTokenTest.php`, `PurposeTokenTest.php`, `SignedPayloadTemporalClaimsTest.php`, `SignedPayloadV2FixtureTest.php`.

### Documentation and workflow inventory

Documentation (29): `_static/theme.css`, `architecture.rst`, `authentication-standards.rst`, `benchmarking.rst`, `certificate.rst`, `conf.py`, `crypto.rst`, `data-protection.rst`, `error-handling.rst`, `generate.rst`, `getting-started.rst`, `index.rst`, `integrity.rst`, `migration-3.0.rst`, `oauth-lifecycle.rst`, `password.rst`, `personal-access-tokens.rst`, `pki-hardening.rst`, `plans/epicrypt-production-remediation.md`, `production-remediation-upgrade.rst`, `release-notes-3.2.0.rst`, `release-notes-3.3.0.rst`, `remote-jose-security.rst`, `requirements.txt`, `runwire-integration.rst`, `security-recommendations.rst`, `security.rst`, `token-storage.rst`, `token.rst`. Evidence: B09c6, B09i4i, B09i4r, B09-final-a, B11-final-a, B09-final-b; Sphinx and complete snippet checks passed. Workflows: `.github/workflows/documentation.yml` and `.github/workflows/security-standards.yml`; archive, concurrency, exact-head matrix and gate restoration reviewed. Benchmarks remain tracked separately in B10 (component jobs passed; matched host deferred).

| B10-final-a / B11-final-b | Resume full matched-host performance certification | Submitted; hosted measurements pending |

- Exact head e37d55f [47054507699](https://github.com/infocyph/Epicrypt/actions/runs/47054507699) completed 42 success, zero failed, three conditional skips; [Documentation 47054536430](https://github.com/infocyph/Epicrypt/actions/runs/47054536430) passed. B09 closure verified.
- Maintainer requested completion of remaining batches. Restore the original unconditional PR matched-host matrix (six candidate and two identical-code controls); Windows is already restored. Resolve the latest preceding published 3.3 annotated tag to 65cf0e619d22ece5a2e52cfaa3988120cf170ff6, matching consumer Composer inventory; replace historical 3.2 default in both CI and local harness, retain explicit historical overrides. Use same candidate host dependency set (including Runwire 4) for all source variants; not a comparison of historical package dependency graphs.
- Candidate's stricter borrowed DNS contract would deny the prior benchmark resolver. Supply a deterministic context-aware resolver when the interface exists, retaining the old fixture for historical sources; assert context activity before the immediate response. Run full per-mode preflight before warmup. No production source, security policy, workload assertion or threshold changed. The 2% paired median RPM, 5% trial spread, 256 MiB process-tree RSS, three 60s trials, 60s warmups, persistent soak and worker replacement remain unchanged.
- FLOW-02/EXEC-03/PERF/SEC-02: collect exact-head raw evidence for all eight jobs. Do not classify a regression, unstable measurement, preflight error or absent artifact as a pass. B10/B11/B13 remain open; B04 requires actual published package and external Foundation integration. No release or merge.

| B10-final-b | Remove byte-at-a-time borrowed header-read overhead | Submitted; matched-host validation pending |

- At a69f7f4 [47055600375](https://github.com/infocyph/Epicrypt/actions/runs/47055600375): 47 success, 3 failures, 2 conditional skips; documentation passed. All non-performance jobs passed. Unbound candidate paired RPM: c1 -0.795%, c4 -1.278%, c8 -0.975%. A/A controls: borrowed -0.117%, unbound -1.133%. Borrowed candidate c1 -5.161% (144078036460), c8 -4.389% (144078036507); c4 baseline spread >5% (144078036555). Preserve failures and raw artifacts; no instability-based waiver or threshold change.
- PERF-01/SEC-02: compare the mixed workload and 3.3 source. StreamIO::readLine added a full borrowed-context validation after every single-byte native read, on the protected-file header hot path. This is a concrete avoidable operation count, not a measured attribution of the entire regression. Use bounded fgets reads of at most 256 logical bytes including the terminator/sentinel, check context immediately after each native call (including EOF), checkpoint between reads, preserve exact LF framing, binary content, line-length bound and following stream position. The native call can still block as documented; no cancellation ownership change. Add positive widths around 256-byte boundary, CR/NUL preservation, trailing binary frame, oversized/unterminated rejection, and cancellation on EOF or successful terminator. No new class, dependency, suppression, threshold or workload change.
- Full eight-job matched-host matrix must pass at new exact head; retain 2% paired RPM, 5% spread and 256 MiB RSS limits, all positive/negative security tests and Windows publication. B10/B11/B13 stay open. B04 remains published-package dependent.

| B10-final-c | Correct regression fixture closure return types | Submitted; exact-head verification pending |

- Run 47058336607 at 859b34d: release processor job 144087271443 and Psalm analysis jobs 144087351156/144087351181 report three missing closure return types in RunwireExecutionContextTest.php:466–469 (bool for verify, string for hash and readLine). PHPStan passed in inspected analysis jobs; documentation passed. Apply the exact processor-inferred native types; retain every cancellation and framing assertion. No production change, suppression, threshold or workflow change. At precommit inspection job counts {"success":37,"in_progress":9,"failure":4,"skipped":1}; incomplete performance evidence is not a pass. Require cumulative exact-head certification; B10/B11/B13 remain open.

| B10-final-d | Avoid duplicate validation in non-scheduling checkpoints | Submitted; cumulative hosted verification pending |

- Exact head ae50191 [47058808528](https://github.com/infocyph/Epicrypt/actions/runs/47058808528) first attempt: 47 pass, 3 fail, 2 conditional skips. Unbound c1 +1.223%, c4 -0.960%, c8 +0.298%; borrowed c4 -1.636%, c8 -1.608% passed after bounded-header optimization. Borrowed c1 and both identical-code controls rejected >5% trial spread. Documentation 47058808087 passed. Retried failed workers on unchanged head; both controls passed and cumulative 49 pass, 1 fail, 2 skips. Remaining borrowed c1 job 144096577079: baseline median 20734.44 RPM, candidate median 20098.97 RPM, paired ratio 0.978020259 (-2.198%); artifact 15697742090. This is a measured failure, not waived as noise. Retain all prior evidence.
- PERF-01/PERF-02/SEC-02: checkpoint() validates before and after the optional scheduler call even when scope is absent. No-scope mode has no intervening callback, I/O or yield; return immediately after full assertActive() rather than repeating PID, request ownership, completion and cancellation checks. Scoped path and its post-check remain unchanged. This removes an avoidable operation count on the actual borrowed FPM path; improvement is unmeasured until CI. Existing cancelled, wrong-runtime, wrong-task, EOF, partial-write and publication regressions stay intact; explicitly check completion of an already-bound non-scheduling request and cancellation during a scheduler yield.
- No new class, dependencies, benchmark budgets or configuration changes. Full exact-head matrix required; B10/B11/B13 remain open; B04 remains published-package dependent.

| B10-final-e | Optimize JOSE parser and public-key encoding hot paths; isolate component measurements | Submitted; hosted verification pending |

- Exact head baf218d [47063544717](https://github.com/infocyph/Epicrypt/actions/runs/47063544717): 46 success, four failures, two conditional skips; documentation passed. Borrowed c1 -2.783%, c4 -2.020%; borrowed c8 and unbound c8 rejected candidate spread >5%. Unbound c1 -0.625%, c4 -0.843%; identical-code controls borrowed +0.787%, unbound +0.985%. All other gates passed. Prior no-scope checkpoint change did not establish a full performance pass.
- Review the 13 PHPForge engineering sections and execution checkpoints against the mixed request path (file protection, integrity, JWT, JWKS miss/hit, borrowed cancellation), principles blob c1f68be02b22a4d3377b7be91f563b12e7f68955. CORE: preserve package scope; FLOW: use hosted evidence and regression tests; PERF: remove repeated work and measure component plus full mixed RPM; COMPAT: unchanged wire format, algorithm and API; TYPE: bounded parser and native key validation retained; STRUCT: remove two private generic OID helpers instead of creating an abstraction; REQUEST: skip ordinary JSON byte runs using native strcspn, retaining structural admission; MEM: no new cache or persistent state; SEC: retain escaped duplicate, nesting, member and size guards, canonical decoding and native point validation; DATA: no cached verification decision or persistence change; OBS: retain short component logs and valid response counts separately; CONFIG: no dependency or deployment budget change; OPS: same hosted FPM pool, worker replacement, full warmup, trials, soak and RSS limits. EXEC-03 exact-head verification pending.
- JwtToken scans every byte in PHP, including ordinary value/key bytes. Native bounded spans skip only bytes that the existing scanner ignores; preserve backslash handling and native full JSON validation. JwkPublicKeyCodec repeatedly encodes a finite set of immutable OIDs on every public key import. Use exact DER constants for the three supported curves and RSA, keeping DER length encoding and OpenSSL point/key validation; remove unused curveOid and derOid. Tests verify byte-identical native-generated public PEM for every supported EC curve and RSA, long/escaped JSON values, nested and escaped duplicates, invalid escapes and trailing bytes. No algorithm or trust change. These are concrete operation-count reductions on the exercised JOSE path; no unmeasured speedup claim.
- Diagnostic borrowed c1 jobs retain separate stream, JOSE and cancellation 10-second response-validated measurements for both variants ahead of full mixed warmup. These are diagnostic only, not an alternative certification gate. Do not waive invalid/unstable/regressed full measurements. All 2% RPM, 5% spread, 256 MiB RSS, trial duration/count and persistent/Windows checks unchanged. B10/B11/B13 remain open; B04 remains publication-dependent.

| B10-final-f1 | P1 StreamIO: admit stream mode once and avoid repeated chunk allocation | Submitted; cumulative hosted verification pending |

- PERf-02/TYPE-01/REQUEST/MEM/SEC-02: trace readChunk/writeAll callers in current source (SecretStream and FileHasher; direct integration fixture uses an admitted writable stream). Public SecretStream encrypt/decrypt, FileProtector stream entry points and FileHasher hashStream validate resource and immutable open mode before any frame/chunk work; retain those guards and readLine's own validation. Internal readChunk/writeAll require an already admitted resource, retain open resource-type validation at each entry and all existing native I/O/checkpoint/cancellation checks. Do not cache stream metadata or resource ids. Eliminate the redundant final feof call after EOF is established (which could itself invoke a wrapper after the cancellation guard), and avoid slicing a full <=64 KiB write. Preserve partial write retry bounds, EOF/no-progress handling and return values. This is an internal helper precondition clarification, not a supported public API change. Add public entry rejection tests for wrong stream modes including zero-byte input and unchanged position. No new classes, caches or dependencies. FLOW/OPS: exact-head CI and matched RPM required; no budget change.

| B10-final-f2 | P1 SecretStream: simplify frame lifecycle without dropping boundary guards | Submitted; cumulative hosted verification pending |

- PERF-02/STRUCT-01/SEC-02: decryptFrame's finalSeen parameter is always false at every invocation because the caller returns immediately after validating the final frame and EOF. Remove the unreachable state/guard and check the actual returned final tag, retaining trailing data rejection and missing/short-frame rejection. Remove only adjacent context checks subsumed by writeAll's admission/post-I/O checks, readChunk's EOF/post-I/O checks, next iteration checkpoint and the public encrypt/decrypt final checks. No check around user code, native I/O, scheduling or publication removed; maintain key state zeroization and cancellation propagation. Add empty/exact/partial frame tests with and without trailing data. Use real temporary file modes in the preceding public boundary regression fixtures rather than relying on wrapper-specific modes. No wire/API change, new dependency, cache or class. FLOW-02: exact-head analysis, security, interoperability and performance pending.

| B10-final-f3 | P1 RemoteJwks: avoid copies on decoded input, preserve cache snapshots | Submitted; cumulative hosted verification pending |

- PERF-02/REQUEST/MEM/TYPE/SEC/DATA: native JSON decoding creates operation-owned arrays without PHP reference aliases. Validate the same list, member names, recursive member budgets and forbidden private/symmetric keys, then return those arrays directly rather than building a second JWK and list. Keep the existing per-entry copy for untrusted cache data to detach top-level member references; do not trust cache values or retain verification decisions across requests. The snapshot flag is private and selected only at the known JSON/cache ingress. No change to cache key, freshness, stale policy, cancellation, DNS, transport, key admission or exception taxonomy. Skip constructing unused cache entries when no cache adapter was supplied; still preserve load's clock and context checks. Add decoded extension preservation and cache reference detachment/re-read regression. No new public API, classes, dependency or acceptance gate. Exact-head analysis and sustained RPM verification required.

| B10-final-f4 | Restore parser complexity compliance and reconcile superseded worker diagnostics | Submitted; cumulative hosted verification pending |

- da0777d run 47069414463 reported exactly one PHPStan complexity diagnostic (14 vs max 12) in JwtToken::rejectDuplicateObjectKeys on all three analysis workers and release acceptance (501 tests passed, 2350 assertions; Psalm passed). f2 run 47070339005 reproduced that same finding in job 144128326967. Move the native inert-byte scan into the for-loop initialization and increment, so reaching end-of-input exits through the loop condition instead of introducing another nested branch. Preserve structural token processing, escaped strings, duplicate/member/depth bounds and full native JSON validation. No additional method or detector exception.
- f1 run 47070131933 mutation baseline (144127284220) reported two tests failing because PHP memory wrappers do not guarantee the requested read/write modes. Corrected in f2 with real local file mode fixtures, preserving the same boundary assertions. Remaining superseded jobs were cancelled, not certified. f2 test/mutation jobs completed successfully where observed (32 successes, one complexity failure, one skip, other jobs unfinished at supersession). Full exact-head analysis, QA, mutations, release candidate and performance remain required.
- All three P1 scopes implemented (f1–f3); prior diagnostic and performance failures retained. No acceptance or suppression change, no dependencies or new classes.

| B10-final-f5 | Correct Psalm reference-fixture unused assignment diagnostic | Submitted; exact-head verification pending |

- At ac49969 run 47070938176, analysis jobs 144130119295 and 144130119434 both pass PHPStan and report the same Psalm UnusedVariable at RemoteJwksTest.php:872 (assignment to a cache-referenced kid). Assert the reread value against the assigned variable directly; the original snapshot-stability and request-count checks remain, and the assignment is now explicitly consumed. No production changes or suppression. Prior parser complexity finding cleared in inspected analysis jobs. Documentation passed; counts before commit {"success":32,"in_progress":16,"skipped":1,"failure":2}. Unfinished jobs are not certified. B10/B11/B13 remain open; no change to gates.

| B10-final-g1 | P2 FileProtector: eliminate metadata sorting and duplicate AAD encoding | Submitted; cumulative hosted verification pending |

- Exact head a484e55 [47071466419](https://github.com/infocyph/Epicrypt/actions/runs/47071466419) completed 49 passes, one failure, two conditional skips; docs 47071465870 passed. All six candidate measurements passed: borrowed c1 -0.218%, c4 +0.633%, c8 -0.684%; unbound c1 +0.499%, c4 +0.923%, c8 +0.721%. Identical-code unbound +1.939%; identical-code borrowed job 144131871984 rejected baseline spread >5%, not a demonstrated candidate regression. Retain failure evidence. Candidate borrowed c1 short component diagnostics stream 26811.56->27192.35, JOSE 56701.00->57705.07, cancel 148962.14->149456.58 RPM; diagnostic only. Maintainer directed all P2 optimizations before further certification.
- PERF-02/REQUEST-01/MEM/TYPE-01/SEC-02: exact seven-member metadata admission is order independent; compare cardinality and missing keys against immutable field map rather than allocating and sorting key list. Encode expected AAD once per read, reuse the same value for strict match and returned validated projection. Preserve prefix/size checks, all metadata value checks and original authenticated bytes (no reserialization before SecretStream verification). Tests construct authenticated reordered metadata including null kid and binary AAD, and reject missing/extra/substituted members before output. No persistent cache, public API, wire format, cryptography, dependency or threshold change. Exact-head hosted verification pending.

| B10-final-g2 | P2 Base64Url: avoid padding and decode/re-encode allocation | Submitted; cumulative hosted verification pending |

- PERF-02/REQUEST-01/MEM/SEC-02/TYPE-01: retain anchored nonempty Base64URL alphabet admission. Canonical unpadded encoding requires length residue 0, 2 or 3; residue 2 final sextet has four unused zero bits (AQgw); residue 3 has two (AEIMQUYcgkosw048). Check those exact sets before native strict base64_decode, which accepts unpadded input; no padding allocation or full re-encode required. Invalid inputs retain ConfigurationException, empty encode unchanged. Do not alter the native encode path or adopt an unmeasured alternative codec. Regression tests cover every last sextet for 2/3/4-character segments, forbidden characters/whitespace/padding/lengths and independent sodium canonical roundtrips at binary and large-input boundaries. No algorithms, dependency, API, persistent state or gate changes; hosted verification required.

| B10-final-g3 | P2 LocalFileIO: avoid unnecessary filesystem queries and scheme matching | Submitted; cumulative hosted verification pending |

- PERF-02/REQUEST-01/OPS/SEC-02: only run the existing anchored scheme regex when a path contains its mandatory :// delimiter. Test ordinary, drive-letter and embedded-delimiter paths plus empty/NUL and wrapper rejection. Resolve the output dirname once, check regular file first (common existing destination), retain directory and symlink classification for other destinations, and bypass the Windows-only destination-existence query on POSIX where rename already handles both states. Keep canonical same-path checks, realpath containment, readability/writability, staging location and mode, locking, flush, before-publish cancellation, cleanup, native rename and Windows backup/rollback. No cached filesystem state, skipped trust-boundary validation or change to publication semantics. Add directory-target rejection before writer invocation; existing new/replacement, failure, cancellation and Windows regressions remain mandatory.
- All three requested P2 optimizations committed g1–g3. Prior exact-head a484e55 passed all six candidate performance cases, but borrowed A/A control failed variance. No gates or budgets relaxed. Subsequent exact-head cumulative CI required; B10/B11/B13 remain open, B04 publication-dependent. No merge or release.

| B10-final-g4 | Resolve P2 Psalm and PHPCS findings without weakening admission | Submitted; cumulative hosted verification pending |

- Exact head 2e5f971 [47078107813](https://github.com/infocyph/Epicrypt/actions/runs/47078107813) produced three analyzer failures, six QA failures and release acceptance failure. Psalm jobs 144154959101/144154959129 report InvalidLiteralArgument in Base64Url.php:21 and UnusedClosureParam in FilePublicationSafetyTest.php:199; PHPStan passed. PHPCS job 144154959146 reports only the unused stream parameter; release processor 144154746400 exits 2 at PHPCBF. Documentation 47078106438 passed. Precommit counts {"failure":10,"success":32,"in_progress":8,"skipped":2}; incomplete measurements not certified.
- Use native strspn with the final single-byte input as subject and identical allowed tail-character sets as masks. This is exact membership checking after existing alphabet and nonempty admission, not a relaxation or reintroduction of the re-encode cycle. Existing exhaustive tail-sextet and sodium interoperability fixtures retained. The deliberately unreachable directory-target writer requires no arguments; remove its unused formal parameter, retaining the failure if invoked. No suppressions, dependency or threshold changes. TYPE/STRUCT/FLOW/SEC-02: require cumulative exact-head CI before B10/B11/B13 closure.

Update this table with every batch, source locations, before/after findings, job links, remaining risks and compatibility decisions. Never claim green based on stale or skipped required checks.
