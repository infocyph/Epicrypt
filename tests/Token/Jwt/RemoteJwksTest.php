<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Token\Jwt;

use DateInterval;
use Infocyph\Epicrypt\Tests\Support\RemoteJoseMockTransport as Client;
use Infocyph\Epicrypt\Certificate\Enum\OpenSslRsaBits;
use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Jwks;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseTransportInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwks;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwksConfiguration;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Psr\Http\Message\StreamInterface;
use Psr\SimpleCache\CacheInterface;
use RuntimeException;

function remoteJwksClock(int $timestamp): \Infocyph\Epicrypt\Tests\Support\MutableClock
{
    return new \Infocyph\Epicrypt\Tests\Support\MutableClock($timestamp);
}

function remoteJwksCache(): CacheInterface
{
    return new class implements CacheInterface {
        /** @var array<string, mixed> */
        public array $values = [];

        #[\Override]
        public function get(string $key, mixed $default = null): mixed
        {
            return $this->values[$key] ?? $default;
        }

        #[\Override]
        public function set(string $key, mixed $value, DateInterval|int|null $ttl = null): bool
        {
            unset($ttl);
            $this->values[$key] = $value;

            return true;
        }

        #[\Override]
        public function delete(string $key): bool
        {
            unset($this->values[$key]);

            return true;
        }

        #[\Override]
        public function clear(): bool
        {
            $this->values = [];

            return true;
        }

        #[\Override]
        public function getMultiple(iterable $keys, mixed $default = null): iterable
        {
            foreach ($keys as $key) {
                yield $key => $this->get($key, $default);
            }
        }

        /**
         * @param iterable<mixed, mixed> $values
         * @throws \InvalidArgumentException
         * @throws \Psr\SimpleCache\InvalidArgumentException
         */
        #[\Override]
        public function setMultiple(iterable $values, DateInterval|int|null $ttl = null): bool
        {
            foreach ($values as $key => $value) {
                if (!is_string($key)) {
                    throw new \InvalidArgumentException('Cache key must be a string.');
                }
                $this->set($key, $value, $ttl);
            }

            return true;
        }

        #[\Override]
        public function deleteMultiple(iterable $keys): bool
        {
            foreach ($keys as $key) {
                $this->delete($key);
            }

            return true;
        }

        #[\Override]
        public function has(string $key): bool
        {
            return array_key_exists($key, $this->values);
        }
    };
}

/** @param array<string, list<string>> $answers */
function remoteJwksResolver(array $answers = []): RemoteJoseHostResolverInterface
{
    $answers += [
        'cdn.example' => ['9.9.9.9'],
        'issuer.example' => ['1.1.1.1'],
        'keys.example' => ['8.8.8.8'],
    ];

    return new class($answers) implements RemoteJoseHostResolverInterface {
        /** @param array<string, list<string>> $answers */
        public function __construct(private array $answers) {}

        #[\Override]
        public function resolve(string $hostname): array
        {
            return $this->answers[$hostname] ?? [];
        }
    };
}

function remoteJwksCacheKey(RemoteJwksConfiguration $configuration): string
{
    $hosts = array_values(array_unique($configuration->allowedJwksHosts));
    sort($hosts, SORT_STRING);

    return hash('sha256', "epicrypt\0jwks\0v3\0" . json_encode([
        $configuration->issuer,
        $configuration->jwksUri,
        $configuration->minimumTtl,
        $configuration->maximumTtl,
        $configuration->staleTtl,
        $configuration->maximumResponseBytes,
        $configuration->maximumKeys,
        $configuration->allowHttp,
        $hosts,
    ], JSON_THROW_ON_ERROR));
}

it('uses one forced refresh to resolve a rolled over remote key', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $old = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $current = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $jwks = new Jwks();
    $oldSet = ['keys' => [$jwks->exportPublicKeyToJwk($old['public'], 'old', AsymmetricJwtAlgorithm::RS256)]];
    $currentSet = ['keys' => [$jwks->exportPublicKeyToJwk($current['public'], 'current', AsymmetricJwtAlgorithm::RS256)]];
    $client->addResponse(new Response(200, ['Content-Type' => 'application/json'], json_encode($oldSet, JSON_THROW_ON_ERROR)));
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], json_encode($currentSet, JSON_THROW_ON_ERROR)));

    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration(
            'https://issuer.example',
            'https://keys.example/jwks',
            allowedJwksHosts: ['keys.example'],
        ),
        hostResolver: remoteJwksResolver(),
    );

    expect($remote->resolve('current', AsymmetricJwtAlgorithm::RS256))->toContain('PUBLIC KEY')
        ->and($client->getRequests())->toHaveCount(2);
});

it('binds discovery to the configured issuer and enforces response bounds', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/json'], json_encode([
        'issuer' => 'https://attacker.example',
        'jwks_uri' => 'https://keys.example/jwks',
    ], JSON_THROW_ON_ERROR)));
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example'),
        hostResolver: remoteJwksResolver(),
    );
    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class);

    $oversized = new Client($factory);
    $oversized->addResponse(new Response(200, ['Content-Type' => 'application/json'], str_repeat('x', 1025)));
    $bounded = new RemoteJwks(
        $oversized,
        $factory,
        new RemoteJwksConfiguration(
            'https://issuer.example',
            'https://keys.example/jwks',
            maximumResponseBytes: 1024,
            allowedJwksHosts: ['keys.example'],
        ),
        hostResolver: remoteJwksResolver(),
    );
    expect(fn () => $bounded->load())->toThrow(KeyResolutionException::class);
});

it('enforces same-host or explicitly allowed JWKS destinations', function () {
    expect(new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks')->jwksUri)
        ->toBe('https://issuer.example/jwks')
        ->and(new RemoteJwksConfiguration(
            'https://issuer.example',
            'https://cdn.example/jwks',
            allowedJwksHosts: ['cdn.example'],
        )->jwksUri)->toBe('https://cdn.example/jwks')
        ->and(fn () => new RemoteJwksConfiguration('https://issuer.example', 'https://cdn.example/jwks'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('http://issuer.example'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('https://127.0.0.1'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('https://[::1]'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('https://localhost'))
        ->toThrow(ConfigurationException::class);
});

it('rejects ambiguous issuer and JWKS destinations before DNS or transport', function (string $uri) {
    expect(fn () => new RemoteJwksConfiguration($uri))->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('https://issuer.example', $uri))->toThrow(ConfigurationException::class);
})->with([
    'short numeric host' => ['https://127.1'],
    'hexadecimal numeric host' => ['https://0x7f000001'],
    'decimal numeric host' => ['https://2130706433'],
    'trailing-dot localhost' => ['https://localhost.'],
    'zero port' => ['https://issuer.example:0'],
    'control character' => ["https://issuer.example/\nkeys"],
]);

it('rejects issuer queries but preserves explicit JWKS query strings', function () {
    expect(fn () => new RemoteJwksConfiguration('https://issuer.example?tenant=1'))->toThrow(ConfigurationException::class)
        ->and(fn () => new RemoteJwksConfiguration('https://issuer.example?'))->toThrow(ConfigurationException::class)
        ->and(new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks?tenant=1')->jwksUri)
        ->toBe('https://issuer.example/jwks?tenant=1');
});

it('requires approved media types and rejects every visible redirect status', function () {
    $factory = new Psr17Factory();
    foreach ([
        new Response(200, [], '{"keys":[]}'),
        new Response(200, ['Content-Type' => 'text/html'], '{"keys":[]}'),
        new Response(301, ['Location' => 'https://issuer.example/other']),
        new Response(302, ['Location' => 'https://issuer.example/other']),
        new Response(303, ['Location' => 'https://issuer.example/other']),
        new Response(307, ['Location' => 'https://issuer.example/other']),
        new Response(308, ['Location' => 'https://issuer.example/other']),
    ] as $response) {
        $client = new Client($factory);
        $client->addResponse($response);
        $remote = new RemoteJwks(
            $client,
            $factory,
            new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
            hostResolver: remoteJwksResolver(),
        );
        expect(fn () => $remote->load())->toThrow(KeyResolutionException::class);
    }
});

it('rejects private reserved mixed empty and malformed DNS answers before sending', function (array $addresses) {
    foreach ($addresses as $address) {
        if (!is_string($address)) {
            throw new RuntimeException('Unexpected DNS fixture type.');
        }
    }
    $addresses = array_values($addresses);
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        hostResolver: remoteJwksResolver(['issuer.example' => $addresses]),
    );

    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class)
        ->and($client->getRequests())->toHaveCount(0);
})->with([
    'private IPv4' => [['10.0.0.1']],
    'loopback IPv4' => [['127.0.0.1']],
    'link local metadata IPv4' => [['169.254.169.254']],
    'loopback IPv6' => [['::1']],
    'link local IPv6' => [['fe80::1']],
    'IPv4 mapped loopback' => [['::ffff:127.0.0.1']],
    'shared address' => [['100.64.0.1']],
    'benchmark address' => [['198.18.0.1']],
    'documentation IPv4' => [['192.0.2.1']],
    'multicast IPv4' => [['224.0.0.1']],
    'multicast IPv6' => [['ff02::1']],
    'documentation IPv6' => [['2001:db8::1']],
    'mapped multicast' => [['::ffff:224.0.0.1']],
    'NAT64' => [['64:ff9b::7f00:1']],
    '6to4' => [['2002:7f00:1::1']],
    'Teredo' => [['2001:0:4136:e378::1']],
    'mixed public and transition' => [['1.1.1.1', '64:ff9b::7f00:1']],
    'oversized answer set' => [array_fill(0, 65, '1.1.1.1')],
    'mixed public shared' => [['1.1.1.1', '100.64.0.1']],
    'mixed public multicast' => [['1.1.1.1', '224.0.0.1']],
    'mixed public and private' => [['1.1.1.1', '10.0.0.1']],
    'empty resolution' => [[]],
    'malformed resolution' => [['not-an-ip']],
]);

it('re-resolves before every outbound request and fails a rebinding attempt closed', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $resolver = new class implements RemoteJoseHostResolverInterface {
        public int $calls = 0;

        #[\Override]
        public function resolve(string $hostname): array
        {
            unset($hostname);

            return ++$this->calls === 1 ? ['1.1.1.1'] : ['10.0.0.1'];
        }
    };
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        hostResolver: $resolver,
    );

    expect($remote->load())->toBe(['keys' => []]);
    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class)
        ->and($resolver->calls)->toBe(2)
        ->and($client->getRequests())->toHaveCount(1);
});

it('rejects remote JWKS documents whose structural member budget is exceeded', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $jwk = [];
    for ($index = 0; $index < 33; $index++) {
        $jwk['field_' . $index] = 'x';
    }
    $client->addResponse(new Response(
        200,
        ['Content-Type' => 'application/jwk-set+json'],
        json_encode(['keys' => [$jwk]], JSON_THROW_ON_ERROR),
    ));
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration(
            'https://issuer.example',
            'https://issuer.example/jwks',
            maximumKeys: 1,
        ),
        hostResolver: remoteJwksResolver(),
    );

    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class);
});

it('discards malformed cached JWKS and retrieves a fresh bounded document', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $cache = remoteJwksCache();
    $issuer = 'https://issuer.example';
    $jwksUri = 'https://issuer.example/jwks';
    $oversizedJwk = [];
    for ($index = 0; $index < 33; $index++) {
        $oversizedJwk['field_' . $index] = 'x';
    }
    $cache->set(remoteJwksCacheKey(new RemoteJwksConfiguration($issuer, $jwksUri, maximumKeys: 1)), [
        'jwks' => ['keys' => [$oversizedJwk]],
        'freshUntil' => 1_700_000_100,
        'staleUntil' => 1_700_000_200,
    ]);
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration($issuer, $jwksUri, maximumKeys: 1),
        $cache,
        remoteJwksClock(1_700_000_000),
        remoteJwksResolver(),
    );

    expect($remote->load())->toBe(['keys' => []])
        ->and($client->getRequests())->toHaveCount(1);
});

it('uses stale JWKS only after an ordinary refresh failure and never for force refresh', function () {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $configuration = new RemoteJwksConfiguration(
        'https://issuer.example',
        'https://issuer.example/jwks',
        minimumTtl: 1,
        maximumTtl: 1,
        staleTtl: 30,
    );
    $initialClient = new Client($factory);
    $initialClient->addResponse(new Response(
        200,
        ['Content-Type' => 'application/jwk-set+json', 'Cache-Control' => 'max-age=1'],
        '{"keys":[]}',
    ));
    $initial = new RemoteJwks(
        $initialClient,
        $factory,
        $configuration,
        $cache,
        remoteJwksClock(1_700_000_000),
        remoteJwksResolver(),
    );
    expect($initial->load())->toBe(['keys' => []]);

    $failingClient = new Client($factory);
    $failingClient->addResponse(new Response(503, ['Content-Type' => 'application/json'], '{}'));
    $failingClient->addResponse(new Response(503, ['Content-Type' => 'application/json'], '{}'));
    $staleReader = new RemoteJwks(
        $failingClient,
        $factory,
        $configuration,
        $cache,
        remoteJwksClock(1_700_000_002),
        remoteJwksResolver(),
    );

    expect($staleReader->load())->toBe(['keys' => []]);
    expect(fn () => $staleReader->load(true))->toThrow(KeyResolutionException::class)
        ->and($failingClient->getRequests())->toHaveCount(2);
});

it('checks stale expiry after a slow refresh failure', function (int $finishedAt, bool $allowed) {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $configuration = new RemoteJwksConfiguration(
        'https://issuer.example',
        'https://issuer.example/jwks',
        minimumTtl: 1,
        maximumTtl: 1,
        staleTtl: 2,
    );
    $clock = remoteJwksClock(998);
    $initialClient = new Client($factory);
    $initialClient->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $initial = new RemoteJwks($initialClient, $factory, $configuration, $cache, $clock, remoteJwksResolver());
    expect($initial->load())->toBe(['keys' => []]);
    $clock->timestamp = 1000;
    $failingClient = $this->createMock(RemoteJoseTransportInterface::class);
    $failingClient->method('sendRequestToApprovedPeers')->willReturnCallback(static function () use ($clock, $finishedAt): never {
        $clock->timestamp = $finishedAt;
        throw new RuntimeException('Transport failed after waiting.');
    });
    $remote = new RemoteJwks($failingClient, $factory, $configuration, $cache, $clock, remoteJwksResolver());

    if ($allowed) {
        expect($remote->load())->toBe(['keys' => []]);
    } else {
        expect(fn () => $remote->load())->toThrow(KeyResolutionException::class);
    }
})->with([
    'before stale expiry' => [1000, true],
    'at stale expiry' => [1001, false],
    'after stale expiry' => [1002, false],
]);

it('honors max-age no-cache and no-store using the injected clock', function (string $cacheControl, int $expectedRequests) {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $headers = ['Content-Type' => 'application/jwk-set+json', 'Cache-Control' => $cacheControl];
    $client->addResponse(new Response(200, $headers, '{"keys":[]}'));
    $client->addResponse(new Response(200, $headers, '{"keys":[]}'));
    $cache = remoteJwksCache();
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration(
            'https://issuer.example',
            'https://issuer.example/jwks',
            minimumTtl: 1,
            maximumTtl: 300,
        ),
        $cache,
        remoteJwksClock(1_700_000_000),
        remoteJwksResolver(),
    );

    $remote->load();
    $remote->load();
    expect($client->getRequests())->toHaveCount($expectedRequests);
})->with([
    'bounded max-age cache hit' => ['max-age=120', 1],
    'no-cache forces retrieval' => ['no-cache, max-age=120', 2],
    'no-store prevents persistence' => ['no-store, max-age=120', 2],
]);

it('rejects non-public literal JOSE issuer addresses during configuration', function (string $url) {
    expect(fn () => new RemoteJwksConfiguration($url))->toThrow(ConfigurationException::class);
})->with([
    'shared IPv4' => ['https://100.64.0.1'],
    'benchmark IPv4' => ['https://198.18.0.1'],
    'documentation IPv4' => ['https://192.0.2.1'],
    'multicast IPv4' => ['https://224.0.0.1'],
    'documentation IPv6' => ['https://[2001:db8::1]'],
    'multicast IPv6' => ['https://[ff02::1]'],
    'mapped multicast' => ['https://[::ffff:224.0.0.1]'],
]);

it('accepts allowed public literal JOSE issuer addresses', function (string $url) {
    expect(new RemoteJwksConfiguration($url)->issuer)->toBe($url);
})->with([
    'global IPv4' => ['https://8.8.8.8'],
    'global IPv6' => ['https://[2001:4860:4860::8888]'],
    'mapped public IPv4' => ['https://[::ffff:8.8.8.8]'],
]);

it('fails closed when a remote JOSE stream makes no read progress', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $body = $this->createMock(StreamInterface::class);
    $body->method('getSize')->willReturn(null);
    $body->method('eof')->willReturn(false);
    $reads = 0;
    $body->method('read')->willReturnCallback(static function (int $size) use (&$reads): string {
        unset($size);
        if (++$reads > 4) {
            throw new RuntimeException('Stalled-stream test guard.');
        }

        return '';
    });
    $client->addResponse((new Response(200, ['Content-Type' => 'application/jwk-set+json']))
        ->withBody($body));
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        hostResolver: remoteJwksResolver(),
    );

    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class, 'Remote JOSE response stream made no progress.');
    expect($reads)->toBe(1);
});

function remoteJwksStrictCache(): CacheInterface
{
    return new class implements CacheInterface {
        /** @var array<string, mixed> */
        private array $values = [];

        /**
         * @throws \InvalidArgumentException
         */
        private function assertKey(string $key): void
        {
            if (strlen($key) > 64 || preg_match('/\A[A-Za-z0-9_.]+\z/D', $key) !== 1) {
                throw new InvalidArgumentException('Invalid PSR-16 key.');
            }
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function get(string $key, mixed $default = null): mixed
        {
            $this->assertKey($key);

            return $this->values[$key] ?? $default;
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function set(string $key, mixed $value, DateInterval|int|null $ttl = null): bool
        {
            unset($ttl);
            $this->assertKey($key);
            $this->values[$key] = $value;

            return true;
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function delete(string $key): bool
        {
            $this->assertKey($key);
            unset($this->values[$key]);

            return true;
        }

        #[\Override]
        public function clear(): bool
        {
            $this->values = [];

            return true;
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function getMultiple(iterable $keys, mixed $default = null): iterable
        {
            foreach ($keys as $key) {
                yield $key => $this->get($key, $default);
            }
        }

        /**
         * @param iterable<mixed, mixed> $values
         * @throws \InvalidArgumentException
         * @throws \Psr\SimpleCache\InvalidArgumentException
         */
        #[\Override]
        public function setMultiple(iterable $values, DateInterval|int|null $ttl = null): bool
        {
            foreach ($values as $key => $value) {
                if (!is_string($key)) {
                    throw new \InvalidArgumentException('Cache key must be a string.');
                }
                $this->set($key, $value, $ttl);
            }

            return true;
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function deleteMultiple(iterable $keys): bool
        {
            foreach ($keys as $key) {
                $this->delete($key);
            }

            return true;
        }

        /**
         * @throws \InvalidArgumentException
         */
        #[\Override]
        public function has(string $key): bool
        {
            $this->assertKey($key);

            return array_key_exists($key, $this->values);
        }
    };
}

it('uses PSR-16-compatible cache keys and isolates different JWKS policies', function () {
    $factory = new Psr17Factory();
    $cache = remoteJwksStrictCache();
    $clock = remoteJwksClock(1000);
    $issuer = 'https://issuer.example';
    $url = 'https://keys.example/jwks';
    $hosts = ['keys.example', 'cdn.example'];
    $baseline = new RemoteJwksConfiguration($issuer, $url, minimumTtl: 1, maximumTtl: 3600, allowedJwksHosts: $hosts);
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $remote = new RemoteJwks($client, $factory, $baseline, $cache, $clock, remoteJwksResolver());
    expect($remote->load())->toBe(['keys' => []]);

    $equivalent = new RemoteJwksConfiguration(
        $issuer,
        $url,
        minimumTtl: 1,
        maximumTtl: 3600,
        allowedJwksHosts: array_reverse($hosts),
    );
    $cacheHitClient = new Client($factory);
    expect((new RemoteJwks($cacheHitClient, $factory, $equivalent, $cache, $clock, remoteJwksResolver()))->load())
        ->toBe(['keys' => []])
        ->and($cacheHitClient->getRequests())->toHaveCount(0);

    $strict = new RemoteJwksConfiguration($issuer, $url, minimumTtl: 1, maximumTtl: 5, staleTtl: 0, allowedJwksHosts: $hosts);
    $strictClient = new Client($factory);
    $strictClient->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    expect((new RemoteJwks($strictClient, $factory, $strict, $cache, remoteJwksClock(1100), remoteJwksResolver()))->load())
        ->toBe(['keys' => []])
        ->and($strictClient->getRequests())->toHaveCount(1);
});

it('does not substitute stale JWKS when the metadata cache write fails', function () {
    $factory = new Psr17Factory();
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willReturn([
        'jwks' => ['keys' => []],
        'freshUntil' => 999,
        'staleUntil' => 1200,
    ]);
    $cache->method('set')->willThrowException(new RuntimeException('Cache unavailable.'));
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        $cache,
        remoteJwksClock(1000),
        remoteJwksResolver(),
    );

    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class, 'Remote JWKS cache operation failed.')
        ->and($client->getRequests())->toHaveCount(1);
});

it('fails closed on cache lookup errors without issuing an HTTP request', function () {
    $factory = new Psr17Factory();
    $cache = $this->createMock(CacheInterface::class);
    $cache->method('get')->willThrowException(new RuntimeException('Cache lookup failed.'));
    $client = new Client($factory);
    $remote = new RemoteJwks(
        $client,
        $factory,
        new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks'),
        $cache,
        remoteJwksClock(1000),
        remoteJwksResolver(),
    );

    expect(fn () => $remote->load())->toThrow(KeyResolutionException::class, 'Remote JWKS cache lookup failed.')
        ->and($client->getRequests())->toHaveCount(0);
});


it('rejects a generic PSR-18 client before any dispatch', function () {
    $factory = new Psr17Factory();
    $client = new \Http\Mock\Client($factory);
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks');

    expect(fn () => new RemoteJwks($client, $factory, $configuration, hostResolver: remoteJwksResolver()))
        ->toThrow(RemoteJosePolicyException::class)
        ->and($client->getRequests())->toHaveCount(0);
});

it('passes the exact approved peer set with the original request authority', function () {
    $factory = new Psr17Factory();
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $uri = 'https://issuer.example/jwks';
    $addresses = ['1.1.1.1', '2606:4700:4700::1111'];
    $remote = new RemoteJwks($client, $factory, new RemoteJwksConfiguration('https://issuer.example', $uri),
        hostResolver: remoteJwksResolver(['issuer.example' => $addresses]));

    expect($remote->load())->toBe(['keys' => []])
        ->and($client->approvedPeerSets)->toBe([$addresses])
        ->and($client->approvedUris)->toBe([$uri])
        ->and((string) $client->getRequests()[0]->getUri())->toBe($uri);
});

it('does not return stale JWKS after destination policy rejection', function () {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $clock = remoteJwksClock(1000);
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks', minimumTtl: 1, maximumTtl: 1, staleTtl: 30);
    $remote = new RemoteJwks($client, $factory, $configuration, $cache, $clock, remoteJwksResolver());
    expect($remote->load())->toBe(['keys' => []]);
    $clock->timestamp = 1002;
    $denied = new RemoteJwks($client, $factory, $configuration, $cache, $clock, remoteJwksResolver(['issuer.example' => ['10.0.0.1']]));

    expect(fn () => $denied->load())->toThrow(RemoteJosePolicyException::class)
        ->and($client->getRequests())->toHaveCount(1);
});

it('never returns stale keys when the transport or resolver has a programming error', function (bool $resolverFailure) {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $clock = remoteJwksClock(1000);
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks', minimumTtl: 1, maximumTtl: 1, staleTtl: 30);
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    expect(new RemoteJwks($client, $factory, $configuration, $cache, $clock, remoteJwksResolver())->load())->toBe(['keys' => []]);
    $clock->timestamp = 1002;

    $failure = new \TypeError('Host adapter failed its programming contract.');
    $transport = $this->createMock(RemoteJoseTransportInterface::class);
    $transport->expects($resolverFailure ? $this->never() : $this->once())->method('sendRequestToApprovedPeers')->willThrowException($failure);
    $resolver = remoteJwksResolver();
    if ($resolverFailure) {
        $resolver = $this->createMock(RemoteJoseHostResolverInterface::class);
        $resolver->expects($this->once())->method('resolve')->willThrowException($failure);
    }
    $remote = new RemoteJwks($transport, $factory, $configuration, $cache, $clock, $resolver);

    expect(fn () => $remote->load())->toThrow(\TypeError::class, 'Host adapter failed its programming contract.');
})->with([false, true]);

/** @param array<string, mixed> $key */
it('rejects private and symmetric remote JWKS without caching or stale fallback', function (array $key) {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $clock = remoteJwksClock(1000);
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks', minimumTtl: 1, maximumTtl: 1, staleTtl: 30);
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], '{"keys":[]}'));
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], json_encode(['keys' => [$key]], JSON_THROW_ON_ERROR)));
    $remote = new RemoteJwks($client, $factory, $configuration, $cache, $clock, remoteJwksResolver());
    expect($remote->load())->toBe(['keys' => []]);
    $cacheKey = remoteJwksCacheKey($configuration);
    $previous = $cache->get($cacheKey);
    $clock->timestamp = 1002;

    expect(fn () => $remote->load())->toThrow(RemoteJosePolicyException::class)
        ->and($cache->get($cacheKey))->toBe($previous)
        ->and($client->getRequests())->toHaveCount(2);
})->with([
    'private scalar' => [['kty' => 'EC', 'd' => 'synthetic']],
    'explicit null private member' => [['kty' => 'RSA', 'qi' => null]],
    'symmetric type' => [['kty' => 'oct']],
    'symmetric material' => [['kty' => 'OKP', 'k' => 'synthetic']],
]);

it('evicts contaminated cached JWKS before fetching public keys', function () {
    $factory = new Psr17Factory();
    $cache = remoteJwksCache();
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks');
    $cacheKey = remoteJwksCacheKey($configuration);
    $cache->set($cacheKey, [
        'jwks' => ['keys' => [['kty' => 'RSA', 'd' => 'synthetic']]],
        'freshUntil' => 1100,
        'staleUntil' => 1200,
    ]);
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json', 'Cache-Control' => 'no-store'], '{"keys":[]}'));
    $remote = new RemoteJwks($client, $factory, $configuration, $cache, remoteJwksClock(1000), remoteJwksResolver());

    expect($remote->load())->toBe(['keys' => []])
        ->and($cache->has($cacheKey))->toBeFalse()
        ->and($client->getRequests())->toHaveCount(1);
});

it('preserves decoded public JWKS metadata and detaches cache member references', function () {
    $factory = new Psr17Factory();
    $configuration = new RemoteJwksConfiguration('https://issuer.example', 'https://issuer.example/jwks');
    $key = ['kty' => 'RSA', 'kid' => 'first', 'extension' => ['tag' => 'keep']];
    $client = new Client($factory);
    $client->addResponse(new Response(200, ['Content-Type' => 'application/jwk-set+json'], json_encode(['keys' => [$key]], JSON_THROW_ON_ERROR)));
    $remote = new RemoteJwks($client, $factory, $configuration, hostResolver: remoteJwksResolver());
    expect($remote->load())->toBe(['keys' => [$key]]);

    $cache = remoteJwksCache();
    $kid = 'first';
    $key['kid'] = &$kid;
    $cache->set(remoteJwksCacheKey($configuration), [
        'jwks' => ['keys' => [$key]],
        'freshUntil' => 1100,
        'staleUntil' => 1200,
    ]);
    $cached = new RemoteJwks($client, $factory, $configuration, $cache, remoteJwksClock(1000), remoteJwksResolver());
    $loaded = $cached->load();
    $kid = 'second';
    expect($loaded['keys'][0]['kid'])->toBe('first')
        ->and($cached->load()['keys'][0]['kid'])->toBe('second')
        ->and($client->getRequests())->toHaveCount(1);
});
