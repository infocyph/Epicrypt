<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Integration;

use DateTimeImmutable;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Internal\StreamIO;
use Infocyph\Epicrypt\Crypto\SecretStream;
use Infocyph\Epicrypt\DataProtection\FileProtector;
use Infocyph\Epicrypt\DataProtection\ProtectionOptions;
use Infocyph\Epicrypt\Integrity\FileHasher;
use Infocyph\Epicrypt\Integrity\IntegrityAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\ContextAwareRemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwks;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwksConfiguration;
use InvalidArgumentException;
use LogicException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Psr\Clock\ClockInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseTransportInterface;
use Infocyph\Epicrypt\Tests\Support\RemoteJoseMockTransport;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use Infocyph\Runwire\Coroutine\CoroutineRuntime;
use Infocyph\Runwire\Coroutine\CoroutineScope;
use Infocyph\Runwire\Exception\CancelledException;
use Infocyph\Runwire\Runtime\Enum\RuntimeDriver;
use Infocyph\Runwire\RuntimeCapabilities;
use Infocyph\Runwire\RequestContext;
use Infocyph\Runwire\Runtime\Enum\CancellationReason;
use Infocyph\Runwire\RuntimeContext;
use RuntimeException;
use WeakReference;

it('uses only borrowed runtime objects and supports checkpoints without a scheduler', function () {
    $runtime = RuntimeContext::standalone();
    $context = new RunwireExecutionContext($runtime, checkpointEvery: 1);

    expect($context->runtime)->toBe($runtime)
        ->and($context->scope)->toBeNull()
        ->and($context->request)->toBeNull();
    $context->checkpoint();
    $context->checkpoint();
    expect($runtime->pid)->toBe(getmypid());
});

it('rejects missing lifecycle integrity, wrong PID, invalid intervals, and replaced requests', function () {
    $runtime = RuntimeContext::standalone();
    expect(fn () => new RunwireExecutionContext($runtime, checkpointEvery: 0))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new RunwireExecutionContext($runtime, checkpointEvery: 1_000_001))->toThrow(InvalidArgumentException::class);

    $otherRuntime = RuntimeContext::fromCapabilities($runtime->capabilities, 'standalone', pid: $runtime->pid + 1);
    expect(fn () => new RunwireExecutionContext($otherRuntime))->toThrow(LogicException::class);
    expect(fn () => new RunwireExecutionContext($runtime, RequestContext::create(RuntimeContext::standalone())))
        ->toThrow(LogicException::class);
});

it('rejects cancelled and completed request lifecycles without owning their termination', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $context->checkpoint();

    expect($request->completed())->toBeFalse();
    $request->cancel(CancellationReason::HOST_CANCELLED);
    expect(fn () => $context->checkpoint())->toThrow(CancelledException::class);

    $completed = RequestContext::create($runtime);
    $completedContext = new RunwireExecutionContext($runtime, $completed);
    $completedContext->checkpoint();
    $completed->complete();
    expect(fn () => new RunwireExecutionContext($runtime, $completed))->toThrow(LogicException::class)
        ->and(fn () => $completedContext->checkpoint())->toThrow(LogicException::class);
});

it('forwards one borrowed context through direct and intermediary stream operations without owning resources', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request, checkpointEvery: 1);
    $bridge = static fn(RunwireExecutionContext $borrowed, callable $operation): mixed => $operation($borrowed);
    $source = fopen('php://temp', 'w+b');
    $encrypted = fopen('php://temp', 'w+b');
    $restored = fopen('php://temp', 'w+b');
    if ($source === false || $encrypted === false || $restored === false) {
        throw new RuntimeException('Unable to allocate borrowed stream fixtures.');
    }
    fwrite($source, str_repeat('runwire-borrowed', 1000));
    rewind($source);
    $secret = new SecretStream(random_bytes(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES));

    try {
        $bytes = $bridge($context, static fn(RunwireExecutionContext $forwarded): int =>
            $secret->encryptStream($source, $encrypted, 1024, context: $forwarded));
        expect($bytes)->toBeGreaterThan(0);
        rewind($encrypted);
        $secret->decryptStream($encrypted, $restored, 1024, $context);
        rewind($restored);
        expect(stream_get_contents($restored))->toBe(str_repeat('runwire-borrowed', 1000))
            ->and($context->runtime)->toBe($runtime);

        rewind($restored);
        $digest = hash('sha256', str_repeat('runwire-borrowed', 1000));
        expect((new FileHasher())->verifyStream($restored, $digest, context: $context))->toBeTrue();
        expect(get_resource_type($source))->toBe('stream')
            ->and(get_resource_type($restored))->toBe('stream')
            ->and($request->completed())->toBeFalse();
    } finally {
        fclose($source);
        fclose($encrypted);
        fclose($restored);
    }
});

it('does not publish or replace a local output for an already cancelled borrowed request', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $directory = sys_get_temp_dir() . '/epicrypt-runwire-' . bin2hex(random_bytes(8));
    mkdir($directory, 0700);
    $source = $directory . '/source.txt';
    $target = $directory . '/target.txt';
    file_put_contents($source, 'new-secret-data');
    file_put_contents($target, 'previous-output');
    $key = random_bytes(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES);
    $request->cancel(CancellationReason::HOST_CANCELLED);

    try {
        expect(fn () => (new SecretStream($key))->encrypt($source, $target, context: $context))
            ->toThrow(CancelledException::class);
        expect(fn () => (new FileProtector())->protectWithBinaryKey(
            $source,
            $target,
            $key,
            new ProtectionOptions('runwire-cancellation'),
            context: $context,
        ))->toThrow(CancelledException::class);
        expect(file_get_contents($target))->toBe('previous-output')
            ->and(glob($directory . '/.epicrypt-*'))->toBe([]);
    } finally {
        unlink($source);
        unlink($target);
        rmdir($directory);
    }
});

it('does not return stale JWKS when host cancellation occurs during HTTP refresh', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $client = new class($request) implements RemoteJoseTransportInterface {
        public function __construct(private RequestContext $request) {}

        /** @param non-empty-list<string> $approvedPeers */
        #[\Override]
        public function sendRequestToApprovedPeers(RequestInterface $request, string $approvedUri, array $approvedPeers, ?RunwireExecutionContext $context = null): ResponseInterface
        {
            unset($request, $approvedUri, $approvedPeers, $context);
            $this->request->cancel(CancellationReason::HOST_CANCELLED);

            return new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}');
        }
    };
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willReturn([
        'jwks' => ['keys' => []],
        'freshUntil' => 999,
        'staleUntil' => 1200,
    ]);
    $resolver = new class implements ContextAwareRemoteJoseHostResolverInterface {
        #[\Override]
        public function resolve(string $hostname, ?RunwireExecutionContext $context = null): array
        {
            unset($hostname, $context);

            return ['8.8.8.8'];
        }
    };
    $clock = new class implements ClockInterface {
        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@1000');
        }
    };
    $remote = new RemoteJwks(
        $client,
        new Psr17Factory(),
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        $cache,
        $clock,
        $resolver,
    );

    expect(fn () => $remote->load(context: $context))->toThrow(CancelledException::class);
});

it('checks liveness and yields only inside a live borrowed host coroutine scope', function () {
    $capabilities = new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true);
    $runtime = RuntimeContext::fromCapabilities($capabilities, 'epicrypt-test');
    $request = RequestContext::create($runtime);
    $events = [];
    $borrowed = null;

    $digest = (new CoroutineRuntime())->run(function (CoroutineScope $scope) use (
        $runtime,
        $request,
        &$events,
        &$borrowed,
    ): string {
        $borrowed = new RunwireExecutionContext($runtime, $request, $scope, checkpointEvery: 1);
        $task = $scope->spawn(static function () use (&$events): void {
            $events[] = 'host-task';
        });
        $stream = fopen('php://temp', 'w+b');
        if ($stream === false) {
            throw new RuntimeException('Unable to allocate Runwire fixture stream.');
        }
        fwrite($stream, str_repeat('owned-by-host', 4096));
        rewind($stream);

        try {
            $hash = (new FileHasher())->hashStream($stream, context: $borrowed);
            $task->await();
            $events[] = 'epicrypt-complete';

            return $hash;
        } finally {
            fclose($stream);
        }
    });
    expect($digest)->toBe(hash('sha256', str_repeat('owned-by-host', 4096)))
        ->and($events)->toBe(['host-task', 'epicrypt-complete'])
        ->and($request->completed())->toBeFalse();
    if (!$borrowed instanceof RunwireExecutionContext) {
        throw new RuntimeException('Borrowed context was not created.');
    }
    expect(fn () => $borrowed->checkpoint())->toThrow(LogicException::class);
});

it('rejects a borrowed scope from an unrelated task', function () {
    $runtime = RuntimeContext::fromCapabilities(
        new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true),
        'epicrypt-wrong-task',
    );
    $borrowed = null;
    $outcome = null;

    (new CoroutineRuntime())->run(function (CoroutineScope $scope) use ($runtime, &$borrowed, &$outcome): void {
        $sibling = $scope->spawn(static function () use (&$borrowed, &$outcome): void {
            if (!$borrowed instanceof RunwireExecutionContext) {
                throw new RuntimeException('Borrowed context was not created.');
            }
            try {
                $borrowed->checkpoint();
            } catch (LogicException) {
                $outcome = 'rejected';
            }
        });
        $borrowed = new RunwireExecutionContext($runtime, RequestContext::create($runtime), $scope);
        $sibling->await();
    });

    expect($outcome)->toBe('rejected');
});

it('rejects cancellation after a staged write and before atomic publication', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $directory = sys_get_temp_dir() . '/epicrypt-publication-' . bin2hex(random_bytes(8));
    mkdir($directory, 0700);
    $target = $directory . '/existing.txt';
    file_put_contents($target, 'previous-content');

    try {
        expect(fn() => \Infocyph\Epicrypt\Internal\StreamIO::withAtomicLocalOutput(
            $target,
            static function ($stream) use ($request): void {
                fwrite($stream, 'new-content');
                $request->cancel(CancellationReason::HOST_CANCELLED);
            },
            static fn() => $context->assertActive(),
        ))->toThrow(CancelledException::class);
        expect(file_get_contents($target))->toBe('previous-content')
            ->and(glob($directory . '/.epicrypt-*'))->toBe([]);
    } finally {
        unlink($target);
        rmdir($directory);
    }
});

it('does not bypass cancelled contexts when a supplied digest is malformed', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate Runwire fixture stream.');
    }
    $request->cancel(CancellationReason::HOST_CANCELLED);

    try {
        expect(fn() => (new FileHasher())->verifyStream($stream, 'bad-digest', context: $context))
            ->toThrow(CancelledException::class);
    } finally {
        fclose($stream);
    }
});

it('preserves separate borrowed request cancellation across interleaved host tasks', function () {
    $runtime = RuntimeContext::fromCapabilities(
        new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true),
        'epicrypt-isolated',
    );
    $first = RequestContext::create($runtime);
    $second = RequestContext::create($runtime);
    $events = [];

    (new CoroutineRuntime())->run(function (CoroutineScope $scope) use ($runtime, $first, $second, &$events): void {
        $one = new RunwireExecutionContext($runtime, $first, $scope, checkpointEvery: 1);
        $two = new RunwireExecutionContext($runtime, $second, $scope, checkpointEvery: 1);
        $a = $scope->spawn(static function () use ($first, $one, &$events): void {
            $first->cancel(CancellationReason::HOST_CANCELLED);
            try {
                $one->checkpoint();
            } catch (CancelledException) {
                $events['a'] = 'cancelled';
            }
        });
        $b = $scope->spawn(static function () use ($two, &$events): void {
            $two->checkpoint();
            $events['b'] = 'active';
        });
        $a->await();
        $b->await();
        $two->checkpoint();
    });

    expect($events)->toBe(['a' => 'cancelled', 'b' => 'active'])
        ->and($second->completed())->toBeFalse()
        ->and($first->completed())->toBeFalse();
});

it('releases discarded bindings inside a long-lived coroutine task', function () {
    $runtime = RuntimeContext::fromCapabilities(
        new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true),
        'epicrypt-binding-lifetime',
    );

    (new CoroutineRuntime())->run(function (CoroutineScope $scope) use ($runtime): void {
        $request = RequestContext::create($runtime);
        $context = new RunwireExecutionContext($runtime, $request, $scope);
        $reference = WeakReference::create($context);
        unset($context);
        expect($reference->get())->toBeNull();
        gc_collect_cycles();
        $before = memory_get_usage(false);

        for ($index = 0; $index < 20_000; $index++) {
            $context = new RunwireExecutionContext($runtime, $request, $scope);
            unset($context);
        }

        gc_collect_cycles();
        expect(memory_get_usage(false) - $before)->toBeLessThan(2_097_152);
        expect($request->completed())->toBeFalse();
    });
});

it('does not expose child-created bindings to the parent or an earlier sibling', function () {
    $runtime = RuntimeContext::fromCapabilities(
        new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true),
        'epicrypt-binding-snapshot',
    );
    $childContext = null;
    $events = [];

    (new CoroutineRuntime())->run(function (CoroutineScope $scope) use ($runtime, &$childContext, &$events): void {
        $parentContext = new RunwireExecutionContext($runtime, RequestContext::create($runtime), $scope);
        $earlier = $scope->spawn(function () use ($scope, &$childContext, &$events): void {
            while ($childContext === null) {
                $scope->yieldNow();
            }
            expect(fn () => $childContext->checkpoint())->toThrow(LogicException::class);
            $events[] = 'sibling-rejected';
        });
        $child = $scope->spawn(function () use ($runtime, $scope, $parentContext, &$childContext, &$events): void {
            $parentContext->checkpoint();
            $childContext = new RunwireExecutionContext($runtime, RequestContext::create($runtime), $scope);
            $childContext->checkpoint();
            $events[] = 'child-active';
        });
        $child->await();
        $earlier->await();
        if (!$childContext instanceof RunwireExecutionContext) {
            throw new RuntimeException('Child context was not created.');
        }
        expect(fn () => $childContext->checkpoint())->toThrow(LogicException::class);
        $parentContext->checkpoint();
    });

    expect($events)->toContain('child-active', 'sibling-rejected');
});

it('rejects cancellation during a terminal stream read', function (IntegrityAlgorithm $algorithm, bool $verify, ?string $line = null) {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $wrapper = new class {
        public mixed $context = null;

        private bool $ended = false;

        public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
        {
            unset($path, $mode, $options, $openedPath);

            return true;
        }

        /**
         * @throws \RuntimeException
         */
        public function stream_read(int $count): string
        {
            unset($count);
            if (!is_resource($this->context)) {
                throw new RuntimeException('Missing stream wrapper context.');
            }
            $options = stream_context_get_options($this->context);
            $wrapperOptions = $options['epicryptcanceleof'] ?? null;
            $request = is_array($wrapperOptions) ? ($wrapperOptions['request'] ?? null) : null;
            if (!$request instanceof RequestContext) {
                throw new RuntimeException('Missing cancellation fixture request.');
            }
            $request->cancel(CancellationReason::HOST_CANCELLED);
            $this->ended = true;
            $result = $wrapperOptions['line'] ?? '';

            return is_string($result) ? $result : '';
        }

        public function stream_eof(): bool
        {
            return $this->ended;
        }
    };
    stream_wrapper_register('epicryptcanceleof', $wrapper::class);
    $stream = fopen('epicryptcanceleof://input', 'rb', false, stream_context_create([
        'epicryptcanceleof' => ['request' => $request, 'line' => $line],
    ]));
    if ($stream === false) {
        stream_wrapper_unregister('epicryptcanceleof');
        throw new RuntimeException('Unable to open cancellation fixture stream.');
    }
    $hasher = new FileHasher($algorithm);
    $digest = $algorithm === IntegrityAlgorithm::BLAKE2B
        ? sodium_bin2hex(sodium_crypto_generichash(''))
        : hash($algorithm->value, '');

    try {
        $operation = $verify
            ? fn (): bool => $hasher->verifyStream($stream, $digest, context: $context)
            : fn (): string => $hasher->hashStream($stream, context: $context);
        if ($line !== null) {
            $operation = fn (): string => StreamIO::readLine($stream, 256, $context);
        }
        expect($operation)->toThrow(CancelledException::class);
        expect(get_resource_type($stream))->toBe('stream');
    } finally {
        fclose($stream);
        stream_wrapper_unregister('epicryptcanceleof');
    }
})->with([
    'SHA256 hash' => [IntegrityAlgorithm::SHA256, false],
    'SHA256 verify' => [IntegrityAlgorithm::SHA256, true],
    'BLAKE2b hash' => [IntegrityAlgorithm::BLAKE2B, false],
    'BLAKE2b verify' => [IntegrityAlgorithm::BLAKE2B, true],
    'line EOF' => [IntegrityAlgorithm::SHA256, false, ''],
    'line terminator' => [IntegrityAlgorithm::SHA256, false, "header\n"],
]);

it('preserves borrowed cancellation from every JWKS cache operation', function (string $operation, bool $cancelParent) {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $cancelled = $cancelParent ? $request : RequestContext::create($runtime);
    $cache = $this->createMock(CacheInterface::class);
    $cache->method($operation)->willReturnCallback(static function () use ($cancelled): never {
        $cancelled->cancel(CancellationReason::HOST_CANCELLED);
        $cancelled->cancellation->throwIfCancelled();
        throw new RuntimeException('Cancellation was not raised.');
    });
    $client = new RemoteJoseMockTransport(new Psr17Factory());
    $client->addResponse(new Response(200, [
        'Content-Type' => 'application/jwk-set+json',
        'Cache-Control' => $operation === 'delete' ? 'no-store' : 'max-age=60',
    ], '{"keys":[]}'));
    $resolver = new class implements ContextAwareRemoteJoseHostResolverInterface {
        #[\Override]
        public function resolve(string $hostname, ?RunwireExecutionContext $context = null): array
        {
            unset($hostname, $context);

            return ['8.8.8.8'];
        }
    };
    $remote = new RemoteJwks(
        $client,
        new Psr17Factory(),
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        $cache,
        hostResolver: $resolver,
    );

    expect(fn () => $remote->load(context: $context))->toThrow(CancelledException::class);
})->with([
    'request get' => ['get', true],
    'request set' => ['set', true],
    'request delete' => ['delete', true],
    'child get' => ['get', false],
    'child set' => ['set', false],
    'child delete' => ['delete', false],
]);

it('preserves cancellation during clock reads before returning cached JWKS', function (bool $fresh, int $timestamp, bool $clockFails) {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willReturn([
        'jwks' => ['keys' => []],
        'freshUntil' => $fresh ? 1100 : 999,
        'staleUntil' => 1200,
    ]);
    $client = $this->createMock(RemoteJoseTransportInterface::class);
    $client->expects($fresh ? $this->never() : $this->once())->method('sendRequestToApprovedPeers')
        ->willThrowException(new RuntimeException('Unavailable JWKS endpoint.'));
    $resolver = new class implements ContextAwareRemoteJoseHostResolverInterface {
        #[\Override]
        public function resolve(string $hostname, ?RunwireExecutionContext $context = null): array
        {
            unset($hostname, $context);

            return ['8.8.8.8'];
        }
    };
    $clock = new class($request, $fresh ? 1 : 2, $timestamp, $clockFails) implements ClockInterface {
        private int $reads = 0;

        public function __construct(private RequestContext $request, private int $cancelOnRead, private int $timestamp, private bool $clockFails) {}

        /**
         * @throws \RuntimeException
         */
        #[\Override]
        public function now(): DateTimeImmutable
        {
            if (++$this->reads === $this->cancelOnRead) {
                $this->request->cancel(CancellationReason::HOST_CANCELLED);
                if ($this->clockFails) {
                    throw new RuntimeException('Clock provider failed after cancellation.');
                }
            }

            return new DateTimeImmutable('@' . ($this->reads === $this->cancelOnRead ? $this->timestamp : 1000));
        }
    };
    $remote = new RemoteJwks($client, new Psr17Factory(), new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'), $cache, $clock, $resolver);

    expect(fn () => $remote->load(context: $context))->toThrow(CancelledException::class);
    expect($request->completed())->toBeFalse();
})->with([
    'fresh cached keys' => [true, 1000, false],
    'stale fallback keys' => [false, 1000, false],
    'expired stale keys' => [false, 1200, false],
    'fresh clock failure' => [true, 1000, true],
    'stale clock failure' => [false, 1000, true],
    'expired clock failure' => [false, 1200, true],
]);

it('preserves cancellation raised by a JOSE host resolver before stale fallback', function (bool $cancelParent, bool $discovery) {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $cancelled = $cancelParent ? $request : RequestContext::create($runtime);
    $resolver = new class($cancelled) implements ContextAwareRemoteJoseHostResolverInterface {
        public function __construct(private RequestContext $request) {}

        /**
         * @throws \Infocyph\Runwire\Exception\CancelledException
         * @throws \RuntimeException
         */
        #[\Override]
        public function resolve(string $hostname, ?RunwireExecutionContext $context = null): never
        {
            unset($hostname);
            if ($context === null) {
                throw new RuntimeException('Borrowed DNS context was not forwarded.');
            }
            $this->request->cancel(CancellationReason::HOST_CANCELLED);
            $this->request->cancellation->throwIfCancelled();

            throw new RuntimeException('Cancellation was not raised.');
        }
    };
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willReturn([
        'jwks' => ['keys' => []],
        'freshUntil' => 999,
        'staleUntil' => 1200,
    ]);
    $client = $this->createMock(RemoteJoseTransportInterface::class);
    $client->expects($this->never())->method('sendRequestToApprovedPeers');
    $clock = new class implements ClockInterface {
        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@1000');
        }
    };
    $remote = new RemoteJwks(
        $client,
        new Psr17Factory(),
        new RemoteJwksConfiguration('https://issuer.example', $discovery ? null : 'https://issuer.example/jwks'),
        $cache,
        $clock,
        $resolver,
    );

    expect(fn () => $remote->load(context: $context))->toThrow(CancelledException::class);
    expect($request->completed())->toBeFalse();
})->with([
    'parent JWKS' => [true, false],
    'child JWKS' => [false, false],
    'parent discovery' => [true, true],
    'child discovery' => [false, true],
]);

it('rejects non-contextual DNS before dispatch and never uses stale data for the policy denial', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $resolver = $this->createMock(RemoteJoseHostResolverInterface::class);
    $resolver->expects($this->never())->method('resolve');
    $transport = $this->createMock(RemoteJoseTransportInterface::class);
    $transport->expects($this->never())->method('sendRequestToApprovedPeers');
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willReturn([
        'jwks' => ['keys' => []],
        'freshUntil' => 999,
        'staleUntil' => 1200,
    ]);
    $clock = new class implements ClockInterface {
        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@1000');
        }
    };
    $remote = new RemoteJwks(
        $transport,
        new Psr17Factory(),
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        $cache,
        $clock,
        $resolver,
    );

    expect(fn () => $remote->load(context: $context))->toThrow(RemoteJosePolicyException::class)
        ->and($request->completed())->toBeFalse();
});

it('observes borrowed cancellation before continuing a large stream write', function () {
    $runtime = RuntimeContext::standalone();
    $request = RequestContext::create($runtime);
    $context = new RunwireExecutionContext($runtime, $request);
    $wrapper = new class {
        public mixed $context = null;

        public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
        {
            unset($path, $mode, $options, $openedPath);

            return true;
        }

        public function stream_eof(): bool
        {
            return false;
        }

        /** @throws RuntimeException */
        public function stream_write(string $data): int
        {
            if (!is_resource($this->context)) {
                throw new RuntimeException('Missing stream wrapper context.');
            }
            $options = stream_context_get_options($this->context);
            $wrapperOptions = $options['epicryptcancelwrite'] ?? null;
            $request = is_array($wrapperOptions) ? ($wrapperOptions['request'] ?? null) : null;
            if (!$request instanceof RequestContext) {
                throw new RuntimeException('Missing cancellation fixture request.');
            }
            if (!$request->cancelled()) {
                $request->cancel(CancellationReason::HOST_CANCELLED);
            }

            return strlen($data);
        }
    };
    stream_wrapper_register('epicryptcancelwrite', $wrapper::class);
    $stream = fopen('epicryptcancelwrite://output', 'wb', false, stream_context_create([
        'epicryptcancelwrite' => ['request' => $request],
    ]));
    if ($stream === false) {
        stream_wrapper_unregister('epicryptcancelwrite');
        throw new RuntimeException('Unable to open cancellation fixture stream.');
    }

    try {
        expect(fn () => StreamIO::writeAll($stream, str_repeat('x', 1_048_576), $context))->toThrow(CancelledException::class)
            ->and($request->completed())->toBeFalse()
            ->and(get_resource_type($stream))->toBe('stream');
        $position = ftell($stream);
        expect(is_int($position) && $position > 0 && $position <= 65_536)->toBeTrue();
    } finally {
        fclose($stream);
        stream_wrapper_unregister('epicryptcancelwrite');
    }
});

it('reads bounded protected headers without consuming the next frame', function (bool $borrowed) {
    $context = $borrowed ? new RunwireExecutionContext(RuntimeContext::standalone()) : null;
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to open header fixture stream.');
    }

    try {
        foreach ([0, 1, 255, 256, 257, 512] as $width) {
            $header = str_repeat('a', $width);
            rewind($stream);
            ftruncate($stream, 0);
            fwrite($stream, $header . "\n" . "frame\0data");
            rewind($stream);
            expect(StreamIO::readLine($stream, max(1, $width), $context))->toBe($header)
                ->and(stream_get_contents($stream))->toBe("frame\0data");
        }
        foreach (["abc\r\n", "abc\0def\n"] as $header) {
            rewind($stream);
            ftruncate($stream, 0);
            fwrite($stream, $header);
            rewind($stream);
            expect(StreamIO::readLine($stream, 16, $context))->toBe(substr($header, 0, -1));
        }
        foreach ([str_repeat('a', 257) . "\n", str_repeat('a', 256), 'short'] as $invalid) {
            rewind($stream);
            ftruncate($stream, 0);
            fwrite($stream, $invalid);
            rewind($stream);
            expect(fn () => StreamIO::readLine($stream, 256, $context))->toThrow(\Infocyph\Epicrypt\Exception\FileAccessException::class);
        }
    } finally {
        fclose($stream);
    }
})->with([false, true]);

it('revalidates borrowed request cancellation after yielding to a host task', function () {
    $runtime = RuntimeContext::fromCapabilities(
        new RuntimeCapabilities(RuntimeDriver::NATIVE, supportsRunwireCoroutines: true),
        'epicrypt-post-yield',
    );
    $request = RequestContext::create($runtime);

    (new CoroutineRuntime())->run(function (CoroutineScope $scope) use ($runtime, $request): void {
        $context = new RunwireExecutionContext($runtime, $request, $scope, checkpointEvery: 1);
        $task = $scope->spawn(static function () use ($request): void {
            $request->cancel(CancellationReason::HOST_CANCELLED);
        });
        expect(fn () => $context->checkpoint())->toThrow(CancelledException::class);
        $task->await();
    });
    expect($request->completed())->toBeFalse();
});
