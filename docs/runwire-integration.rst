Runwire integration
===================

Epicrypt optionally borrows an existing Runwire 4 execution context
to check cancellation and deadlines during lengthy streaming operations.
Without Runwire installed or without an explicit context, all existing crypto,
file and remote JOSE paths remain ordinary synchronous PHP operations.

Installation and ownership
--------------------------

Only callers opting into this integration install infocyph/runwire ^4.0.1.

.. code-block:: bash

   composer require 'infocyph/runwire:^4.0.1'

The host owns the runtime, request and optional active coroutine scope.
Epicrypt never starts or stops the runtime, creates workers, owns a task
or completes a caller-owned request.

Bind the host objects and pass the same context across intermediaries:

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
   use Infocyph\Epicrypt\DataProtection\FileProtector;
   use Infocyph\Epicrypt\DataProtection\ProtectionOptions;

   // The host supplies $runtime, $request, $scope and caller-owned streams.
   $context = new RunwireExecutionContext($runtime, $request, $scope);
   $metadata = (new FileProtector())->protectStream(
       $input, $output, $base64UrlKey,
       new ProtectionOptions('archive/v1'),
       context: $context,
   );

The optional named context argument is available on SecretStream encrypt
and decrypt methods (file and stream), FileProtector variants, FileHasher
hash and verify methods (file and stream), RemoteJwks::load and resolve.
Do not store a per-request context on static or globally shared owners.

An intermediary can accept the Epicrypt context and forward the same object:

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
   use Infocyph\Epicrypt\Integrity\FileHasher;

   function artifactDigest(string $path, ?RunwireExecutionContext $context = null): string
   {
       return new FileHasher()->hash($path, context: $context);
   }

Alternatively, forward the host's RuntimeContext, RequestContext and optional
CoroutineScope through intermediaries and construct the Epicrypt binding inside
the owning task at the final boundary. A context may be omitted when Runwire
is unavailable; an explicitly invalid or cancelled binding is rejected.

Cancellation and coroutine scheduling
-------------------------------------

A borrowed context checks its PID, request/runtime identity, completion,
request cancellation/deadline and a task-local binding to the live host scope.
Construct the binding inside the owning scope/task, then forward it only
within that task or intentionally inherited child work; unrelated or previously
started sibling tasks must not reuse the binding.
Task-local binding snapshots hold weak references, so discarding contexts
does not accumulate markers inside a long-lived task. Creating a new binding
copies the snapshot without changing bindings visible to existing siblings.
checkpointEvery defaults to 256 and is bounded to 1-1000000. A live
CoroutineScope and the RUNWIRE_COROUTINES capability are both necessary
for cooperative yieldNow; capability alone does not create a scheduler.
Without a scope, cancellation still works without coroutine operations.

Local-file paths preserve existing atomic staging and publication cleanup.
The host's cancellation state is checked again after a staged write and before
atomic replacement, so cancellation does not publish a completed staging file.
When cancelled, an existing destination remains intact. Caller-owned
output streams may contain partial data: the host owns their publication.
Remote JWKS cancellation from DNS resolution, HTTP, cache or caller-supplied clock operations is propagated and
is not converted into a stale cached key result. Stale expiry is checked
after a failed refresh, including time spent waiting for the transport.
Stream reads and writes with borrowed execution check cancellation between
bounded native I/O operations; partial write retries use bounded buffers.
Header parsing checks cancellation periodically and preserves cancellation
instead of wrapping it as invalid ciphertext. A blocking native read/write
or filesystem lock cannot be interrupted by these cooperative checks; hosts
must supply suitable stream timeout and scheduling policies.
Regular file and remote JOSE I/O remain synchronous at the Epicrypt boundary;
caller-owned approved-peer transports must enforce the transport contract and
bounded timeouts, and propagate borrowed cancellation. Remote DNS names with a
borrowed context require a ``ContextAwareRemoteJoseHostResolverInterface``
implementation that enforces the host's deadline during DNS resolution.
The native synchronous resolver is not cancellable mid-lookup and is not used
for a context-bound DNS request.

Runwire ^4.0.1 is the tested optional integration baseline. The package does
not impose a Composer conflict on applications using other Runwire versions;
those applications must validate their chosen integration. No production
Pathwise dependency is introduced. See :doc:`data-protection`, :doc:`integrity`, and
:doc:`remote-jose-security` for the underlying security boundaries.
