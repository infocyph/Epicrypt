<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt;

use Error;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Internal\Clock\SystemClock;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Support\JosePolicy;
use Infocyph\Epicrypt\Token\Jwt\Support\NativeRemoteJoseHostResolver;
use Infocyph\Epicrypt\Token\Jwt\Support\RemoteJoseResource;
use Infocyph\Runwire\Exception\CancelledException;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\SimpleCache\CacheInterface;
use Throwable;

final readonly class RemoteJwks
{
    private const array PRIVATE_JWK_MEMBERS = [
        'd' => true,
        'p' => true,
        'q' => true,
        'dp' => true,
        'dq' => true,
        'qi' => true,
        'oth' => true,
        'k' => true,
    ];

    private string $cacheKey;

    private RemoteJoseResource $resource;

    /**
     * @throws RemoteJosePolicyException
     * @throws \JsonException
     */
    public function __construct(
        ClientInterface|RemoteJoseTransportInterface $client,
        RequestFactoryInterface $requestFactory,
        private RemoteJwksConfiguration $configuration,
        private ?CacheInterface $cache = null,
        private ClockInterface $clock = new SystemClock(),
        ?RemoteJoseHostResolverInterface $hostResolver = null,
    ) {
        if (!$client instanceof RemoteJoseTransportInterface) {
            throw new RemoteJosePolicyException('Remote JWKS requires an approved-peer transport.');
        }
        $this->resource = new RemoteJoseResource(
            $client,
            $requestFactory,
            $configuration->maximumResponseBytes,
            $configuration->maximumKeys,
            $hostResolver ?? new NativeRemoteJoseHostResolver(),
        );
        $hosts = array_values(array_unique($configuration->allowedJwksHosts));
        sort($hosts, SORT_STRING);
        $identity = [
            $configuration->issuer,
            $configuration->jwksUri,
            $configuration->minimumTtl,
            $configuration->maximumTtl,
            $configuration->staleTtl,
            $configuration->maximumResponseBytes,
            $configuration->maximumKeys,
            $configuration->allowHttp,
            $hosts,
        ];
        $this->cacheKey = hash('sha256', "epicrypt\0jwks\0v3\0" . json_encode($identity, JSON_THROW_ON_ERROR));
    }

    /**
     * @return array{keys: list<array<string, mixed>>}
     * @throws KeyResolutionException
     * @throws RemoteJosePolicyException
     * @throws CancelledException
     * @throws Error
     */
    public function load(bool $forceRefresh = false, ?RunwireExecutionContext $context = null): array
    {
        $context?->assertActive();

        try {
            $cached = $forceRefresh ? null : $this->cached();
        } catch (Throwable $exception) {
            $this->throwCacheFailure('Remote JWKS cache lookup failed.', $exception, $context);
        }
        $context?->assertActive();
        $now = $this->currentTimestamp($context);
        if ($cached !== null && $cached['freshUntil'] > $now) {
            return $cached['jwks'];
        }

        try {
            [$jwks, $cachePolicy] = $this->fetch($context);
        } catch (Throwable $exception) {
            $context?->assertActive();
            $this->assertRefreshFailureMayUseStale($exception);
            if ($cached !== null && $cached['staleUntil'] > $this->currentTimestamp($context)) {
                return $cached['jwks'];
            }
            if ($exception instanceof KeyResolutionException) {
                throw $exception;
            }

            throw new KeyResolutionException('Remote JWKS resolution failed.', 0, $exception);
        }

        $context?->assertActive();
        $result = $this->storeFetched($jwks, $cachePolicy, $now, $context);
        $context?->assertActive();

        return $result;
    }

    /**
     * @throws KeyResolutionException
     * @throws CancelledException
     * @throws Error
     */
    public function resolve(string $kid, AsymmetricJwtAlgorithm $algorithm, ?RunwireExecutionContext $context = null): string
    {
        $jwks = $this->load(false, $context);

        try {
            return new Jwks()->resolvePublicKeyByKid($jwks, $kid, $algorithm);
        } catch (KeyResolutionException) {
            $jwks = $this->load(true, $context);

            return new Jwks()->resolvePublicKeyByKid($jwks, $kid, $algorithm);
        }
    }

    /** @throws CancelledException|RemoteJosePolicyException|Error */
    private function assertRefreshFailureMayUseStale(Throwable $exception): void
    {
        if ($exception instanceof CancelledException || $exception instanceof RemoteJosePolicyException || $exception instanceof Error) {
            throw $exception;
        }
    }

    /**
     * @return array{jwks: array{keys: list<array<string, mixed>>}, freshUntil: int, staleUntil: int}|null
     * @throws KeyResolutionException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    private function cached(): ?array
    {
        $cache = $this->cache;
        if ($cache === null) {
            return null;
        }
        $entry = $cache->get($this->cacheKey);
        if (!is_array($entry) || !is_int($entry['freshUntil'] ?? null) || !is_int($entry['staleUntil'] ?? null)
            || !is_array($entry['jwks'] ?? null)) {
            return null;
        }

        try {
            $keys = $this->normalizeKeys($entry['jwks']['keys'] ?? null, snapshot: true);
        } catch (RemoteJosePolicyException) {
            if ($cache->delete($this->cacheKey) === false) {
                throw new KeyResolutionException('Remote JWKS cache invalidation failed.');
            }

            return null;
        }
        if ($keys === null || $entry['staleUntil'] < $entry['freshUntil']) {
            return null;
        }

        return ['jwks' => ['keys' => $keys], 'freshUntil' => $entry['freshUntil'], 'staleUntil' => $entry['staleUntil']];
    }

    private function currentTimestamp(?RunwireExecutionContext $context): int
    {
        try {
            return $this->clock->now()->getTimestamp();
        } finally {
            $context?->assertActive();
        }
    }

    /**
     * @return array{array{keys: list<array<string, mixed>>}, array{maxAge: int|null, noStore: bool, noCache: bool}}
     * @throws RemoteJosePolicyException
     * @throws KeyResolutionException
     * @throws CancelledException
     * @throws \InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Infocyph\Epicrypt\Exception\Token\InvalidTokenException
     */
    private function fetch(?RunwireExecutionContext $context): array
    {
        $uri = $this->configuration->jwksUri;
        if ($uri === null) {
            [$metadata] = $this->resource->fetch($this->configuration->discoveryUri(), context: $context);
            if (($metadata['issuer'] ?? null) !== $this->configuration->issuer || !is_string($metadata['jwks_uri'] ?? null)) {
                throw new RemoteJosePolicyException('OpenID discovery metadata does not match the configured issuer.');
            }
            $uri = $metadata['jwks_uri'];

            try {
                $this->configuration->validateJwksUrl($uri);
            } catch (ConfigurationException $exception) {
                throw new RemoteJosePolicyException('Discovered JWKS destination is not approved.', 0, $exception);
            }
        }
        [$document, $cachePolicy] = $this->resource->fetch($uri, jwks: true, context: $context);
        $keys = $this->normalizeKeys($document['keys'] ?? null, snapshot: false);
        if ($keys === null) {
            throw new KeyResolutionException('Remote JWKS keys collection is invalid or exceeds its bound.');
        }

        return [['keys' => $keys], $cachePolicy];
    }

    /**
     * @return array<string, mixed>|null
     * @throws RemoteJosePolicyException
     */
    private function normalizeKey(#[\SensitiveParameter] mixed $key, bool $snapshot): ?array
    {
        if (!is_array($key)) {
            return null;
        }
        if (($key['kty'] ?? null) === 'oct' || array_intersect_key($key, self::PRIVATE_JWK_MEMBERS) !== []) {
            throw new RemoteJosePolicyException('Remote JWKS must not contain private or symmetric key material.');
        }

        try {
            JosePolicy::assertMemberCount($key, JosePolicy::MAX_JWK_MEMBERS, 'Remote JWK');
        } catch (Throwable) {
            return null;
        }
        $entry = [];
        foreach ($key as $name => $value) {
            if (!is_string($name)) {
                return null;
            }
            if ($snapshot) {
                $entry[$name] = $value;
            }
        }
        if ($snapshot) {
            return $entry;
        }

        /** @var array<string, mixed> $key All member names were validated above. */
        return $key;
    }

    /**
     * @return list<array<string, mixed>>|null
     * @throws RemoteJosePolicyException
     */
    private function normalizeKeys(#[\SensitiveParameter] mixed $keys, bool $snapshot): ?array
    {
        if (!is_array($keys) || !array_is_list($keys) || count($keys) > $this->configuration->maximumKeys) {
            return null;
        }

        $normalized = [];
        foreach ($keys as $key) {
            $entry = $this->normalizeKey($key, $snapshot);
            if ($entry === null) {
                return null;
            }
            if ($snapshot) {
                $normalized[] = $entry;
            }
        }
        if ($snapshot) {
            return $normalized;
        }

        /** @var list<array<string, mixed>> $keys All entries were validated above. */
        return $keys;
    }

    /**
     * @param array{keys: list<array<string, mixed>>} $jwks
     * @param array{maxAge: int|null, noStore: bool, noCache: bool} $cachePolicy
     * @return array{keys: list<array<string, mixed>>}
     * @throws KeyResolutionException
     * @throws CancelledException
     */
    private function storeFetched(#[\SensitiveParameter] array $jwks, array $cachePolicy, int $now, ?RunwireExecutionContext $context): array
    {
        if ($this->cache === null) {
            return $jwks;
        }

        try {
            if ($cachePolicy['noStore']) {
                if ($this->cache->delete($this->cacheKey) === false) {
                    throw new KeyResolutionException('Remote JWKS cache invalidation failed.');
                }

                return $jwks;
            }

            $ttl = $cachePolicy['noCache']
                ? 0
                : max($this->configuration->minimumTtl, min(
                    $this->configuration->maximumTtl,
                    $cachePolicy['maxAge'] ?? $this->configuration->maximumTtl,
                ));
            $staleTtl = $cachePolicy['noCache'] ? 0 : $this->configuration->staleTtl;
            $entry = [
                'jwks' => $jwks,
                'freshUntil' => $now + $ttl,
                'staleUntil' => $now + $ttl + $staleTtl,
            ];
            if ($this->cache->set($this->cacheKey, $entry, max(1, $ttl + $staleTtl)) === false) {
                throw new KeyResolutionException('Remote JWKS cache write failed.');
            }

            return $jwks;
        } catch (Throwable $exception) {
            $this->throwCacheFailure('Remote JWKS cache operation failed.', $exception, $context);
        }
    }

    /**
     * @throws CancelledException
     * @throws KeyResolutionException
     */
    private function throwCacheFailure(string $message, Throwable $exception, ?RunwireExecutionContext $context): never
    {
        $context?->assertActive();
        if ($exception instanceof CancelledException) {
            throw $exception;
        }

        throw new KeyResolutionException($message, 0, $exception);
    }
}
