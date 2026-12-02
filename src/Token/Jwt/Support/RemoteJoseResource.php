<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Exception;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Token\Jwt\ContextAwareRemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseTransportInterface;
use Infocyph\Runwire\Exception\CancelledException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamInterface;

/** @internal Bounded approved-peer JSON resource boundary. */
final readonly class RemoteJoseResource
{
    public function __construct(
        private RemoteJoseTransportInterface $client,
        private RequestFactoryInterface $requestFactory,
        private int $maximumBytes,
        private int $maximumKeys,
        private RemoteJoseHostResolverInterface $hostResolver,
    ) {}

    /**
     * @return array{array<string, mixed>, array{maxAge: int|null, noStore: bool, noCache: bool}}
     * @throws KeyResolutionException
     * @throws RemoteJosePolicyException
     * @throws CancelledException
     * @throws \InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Infocyph\Epicrypt\Exception\Token\InvalidTokenException
     */
    public function fetch(string $uri, bool $jwks = false, ?RunwireExecutionContext $context = null): array
    {
        $context?->assertActive();
        $approvedPeers = $this->approvedPeers($uri, $context);
        $context?->assertActive();

        try {
            $request = $this->requestFactory->createRequest('GET', $uri)
                ->withHeader('Accept', $jwks ? 'application/jwk-set+json, application/json' : 'application/json');
            if ((string) $request->getUri() !== $uri || $request->getMethod() !== 'GET'
                || $request->getHeaderLine('Host') !== $request->getUri()->getAuthority()) {
                throw new RemoteJosePolicyException('Remote JOSE request factory changed the approved destination.');
            }
            $response = $this->client->sendRequestToApprovedPeers($request, $uri, $approvedPeers, $context);
        } catch (ClientExceptionInterface $exception) {
            throw new KeyResolutionException('Remote JOSE request failed.', 0, $exception);
        }
        $context?->assertActive();
        if ($response->getStatusCode() >= 300 && $response->getStatusCode() < 400) {
            throw new RemoteJosePolicyException('Remote JOSE redirects are not permitted.');
        }
        if ($response->getStatusCode() !== 200) {
            throw new KeyResolutionException(sprintf('Remote JOSE endpoint returned HTTP %d.', $response->getStatusCode()));
        }
        $contentType = strtolower(trim(explode(';', $response->getHeaderLine('Content-Type'), 2)[0]));
        $allowedMediaTypes = $jwks ? ['application/jwk-set+json', 'application/json'] : ['application/json'];
        if (!in_array($contentType, $allowedMediaTypes, true)) {
            throw new KeyResolutionException('Remote JOSE endpoint returned a non-JSON content type.');
        }
        $json = $this->readBoundedBody($response->getBody(), $context);

        $maximumMembers = $jwks
            ? 1 + ($this->maximumKeys * (JosePolicy::MAX_JWK_MEMBERS + 1))
            : JosePolicy::MAX_DOCUMENT_MEMBERS;

        $context?->assertActive();

        return [
            JwtToken::decodeJsonObject($json, 'remote JOSE document', $this->maximumBytes, $maximumMembers),
            $this->cachePolicy($response->getHeaderLine('Cache-Control')),
        ];
    }

    /**
     * @return non-empty-list<string>
     * @throws RemoteJosePolicyException
     * @throws KeyResolutionException
     * @throws CancelledException
     */
    private function approvedPeers(string $uri, ?RunwireExecutionContext $context): array
    {
        $host = parse_url($uri, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            throw new RemoteJosePolicyException('Remote JOSE target host is invalid.');
        }
        $host = strtolower(trim($host, '[]'));

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return PublicUnicastAddress::validatePeers([$host]);
        }
        if ($context !== null && !$this->hostResolver instanceof ContextAwareRemoteJoseHostResolverInterface) {
            throw new RemoteJosePolicyException('Borrowed remote JOSE execution requires a context-aware DNS resolver.');
        }

        try {
            $addresses = $this->hostResolver instanceof ContextAwareRemoteJoseHostResolverInterface
                ? $this->hostResolver->resolve($host, $context)
                : $this->hostResolver->resolve($host);
        } catch (CancelledException|RemoteJosePolicyException $exception) {
            throw $exception;
        } catch (Exception $exception) {
            throw new KeyResolutionException('Remote JOSE host resolution failed.', 0, $exception);
        }

        return PublicUnicastAddress::validatePeers($addresses);
    }

    /** @return array{maxAge: int|null, noStore: bool, noCache: bool} */
    private function cachePolicy(string $cacheControl): array
    {
        $maxAge = preg_match('/(?:^|,)\s*max-age\s*=\s*(\d+)/i', $cacheControl, $matches) === 1
            ? filter_var($matches[1], FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]])
            : null;

        return [
            'maxAge' => $maxAge === false ? 0 : $maxAge,
            'noStore' => preg_match('/(?:^|,)\s*no-store(?:\s*(?:,|$))/i', $cacheControl) === 1,
            'noCache' => preg_match('/(?:^|,)\s*no-cache(?:\s*(?:,|$))/i', $cacheControl) === 1,
        ];
    }

    /**
     * @throws KeyResolutionException
     * @throws \RuntimeException
     * @throws CancelledException
     */
    private function readBoundedBody(StreamInterface $body, ?RunwireExecutionContext $context): string
    {
        if (($size = $body->getSize()) !== null && $size > $this->maximumBytes) {
            throw new KeyResolutionException('Remote JOSE response exceeds the configured size bound.');
        }
        $json = '';
        while (!$body->eof()) {
            $context?->checkpoint();
            $chunk = $body->read(min(8192, ($this->maximumBytes + 1) - strlen($json)));
            if ($chunk === '') {
                throw new KeyResolutionException('Remote JOSE response stream made no progress.');
            }
            $json .= $chunk;
            if (strlen($json) > $this->maximumBytes) {
                throw new KeyResolutionException('Remote JOSE response exceeds the configured size bound.');
            }
        }

        $context?->assertActive();

        return $json;
    }
}
