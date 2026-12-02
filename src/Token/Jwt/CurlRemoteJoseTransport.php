<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt;

use CurlHandle;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Token\Jwt\Support\PublicUnicastAddress;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

/** Optional synchronous libcurl transport with pre-transmission peer admission. */
final readonly class CurlRemoteJoseTransport implements RemoteJoseTransportInterface
{
    /** @throws ConfigurationException */
    public function __construct(
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private int $maximumResponseBytes = 1_048_576,
        private int $timeoutMilliseconds = 5_000,
    ) {
        if ($maximumResponseBytes < 1024 || $maximumResponseBytes > 10_485_760
            || $timeoutMilliseconds < 1 || $timeoutMilliseconds > 60_000) {
            throw new ConfigurationException('Remote JOSE transport bounds are invalid.');
        }
    }

    /**
     * @param non-empty-list<string> $approvedPeers
     * @throws RemoteJosePolicyException
     * @throws KeyResolutionException
     * @throws \Throwable
     */
    #[\Override]
    public function sendRequestToApprovedPeers(
        RequestInterface $request,
        string $approvedUri,
        array $approvedPeers,
        ?RunwireExecutionContext $context = null,
    ): ResponseInterface {
        $context?->assertActive();
        if (!extension_loaded('curl') || !defined('CURLOPT_PREREQFUNCTION') || !defined('CURLOPT_PROTOCOLS_STR')) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires libcurl 7.85 or later with pre-request peer admission.');
        }

        if ($request->getMethod() !== 'GET' || $request->getBody()->getSize() !== 0
            || (string) $request->getUri() !== $approvedUri
            || $request->getHeaderLine('Host') !== $request->getUri()->getAuthority()) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires a bodyless GET to the approved URI and authority.');
        }

        [$url, $host, $port, $literal, $target] = $this->destination($approvedUri);
        if ($request->getRequestTarget() !== $target) {
            throw new RemoteJosePolicyException('Remote JOSE request target differs from the approved URI.');
        }
        $peers = PublicUnicastAddress::validatePeers($approvedPeers);
        $packedPeers = array_map(PublicUnicastAddress::canonical(...), $peers);
        if ($literal && !in_array(PublicUnicastAddress::canonical($host), $packedPeers, true)) {
            throw new RemoteJosePolicyException('Remote JOSE literal destination is not an approved peer.');
        }

        $handle = curl_init();
        if ($handle === false) {
            throw new KeyResolutionException('Remote JOSE transport initialization failed.');
        }

        $accept = match ($request->getHeaderLine('Accept')) {
            '', 'application/json' => 'Accept: application/json',
            'application/jwk-set+json, application/json' => 'Accept: application/jwk-set+json, application/json',
            default => throw new RemoteJosePolicyException('Remote JOSE Accept header is invalid.'),
        };

        $this->configure($handle, self::httpUrl($url, $target), $host, $port, $literal, $peers, $accept);
        $peerApproved = false;
        $peerDenied = false;
        $this->configureAdmission($handle, $packedPeers, $port, $context, $peerApproved, $peerDenied);

        return $this->receive($handle, $context, $peerApproved, $peerDenied);
    }

    /**
     * @param array<string, list<string>> $headers
     */
    private static function collectHeader(string $line, array &$headers, int &$headerBytes): int
    {
        $length = strlen($line);
        $headerBytes += $length;
        if ($headerBytes > 65_536) {
            return 0;
        }
        if (str_starts_with($line, 'HTTP/')) {
            $headers = [];
        } elseif (trim($line) !== '') {
            $separator = strpos($line, ':');
            if ($separator === false || $separator === 0) {
                return 0;
            }
            $name = strtolower(substr($line, 0, $separator));
            $headers[$name][] = trim(substr($line, $separator + 1));
        }

        return $length;
    }

    /**
     * The destination and target are validated separately before assembly.
     * This scalar is used exclusively by CURLOPT_URL with HTTP(S)-only protocols.
     * The only caller has validated the public peer set and installs exact peer and port admission before transfer.
     * @param non-empty-string $origin
     * @param non-empty-string $target
     * @return non-empty-string
     * @psalm-taint-escape file
     * @psalm-taint-escape ssrf
     * @throws RemoteJosePolicyException
     */
    private static function httpUrl(string $origin, string $target): string
    {
        if (!str_starts_with($origin, 'http://') && !str_starts_with($origin, 'https://')) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires an absolute HTTP URL.');
        }

        return $origin . $target;
    }

    /**
     * @param non-empty-string $url
     * @param non-empty-list<string> $peers
     * @throws RemoteJosePolicyException
     */
    private function configure(CurlHandle $handle, string $url, string $host, int $port, bool $literal, array $peers, string $accept): void
    {
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_HTTPGET => true,
            CURLOPT_PATH_AS_IS => true,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_HTTPHEADER => [$accept],
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT_MS => $this->timeoutMilliseconds,
            CURLOPT_TIMEOUT_MS => $this->timeoutMilliseconds,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_FORBID_REUSE => true,
        ];
        if (!$literal) {
            $options[CURLOPT_RESOLVE] = [$this->resolveEntry($host, $port, $peers)];
        }

        if (!curl_setopt_array($handle, $options)) {
            throw new RemoteJosePolicyException('Remote JOSE transport could not install the required peer policy.');
        }
    }

    /**
     * @param list<string|null> $packedPeers
     * @throws RemoteJosePolicyException
     */
    private function configureAdmission(
        CurlHandle $handle,
        array $packedPeers,
        int $port,
        ?RunwireExecutionContext $context,
        bool &$peerApproved,
        bool &$peerDenied,
    ): void {
        if (!curl_setopt_array($handle, [
            CURLOPT_NOPROGRESS => false,
            CURLOPT_XFERINFOFUNCTION => static function () use ($context): int {
                $context?->assertActive();

                return 0;
            },
            CURLOPT_PREREQFUNCTION => static function (CurlHandle $connection, string $destination, string $local, int $destinationPort, int $localPort) use ($packedPeers, $port, $context, &$peerApproved, &$peerDenied): int {
                unset($connection, $local, $localPort);
                $context?->assertActive();
                $packed = PublicUnicastAddress::canonical($destination);
                $peerApproved = $packed !== null && $destinationPort === $port
                    && in_array($packed, $packedPeers, true);
                $peerDenied = !$peerApproved;

                return $peerApproved ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
            },
        ])) {
            throw new RemoteJosePolicyException('Remote JOSE transport could not install pre-request admission.');
        }
    }

    /**
     * @return array{non-empty-string, string, int, bool, non-empty-string}
     * @throws RemoteJosePolicyException
     */
    private function destination(string $approvedUri): array
    {
        $parts = parse_url($approvedUri);
        if ($parts === false || preg_match('/[\x00-\x20\x7f]/', $approvedUri) === 1) {
            throw new RemoteJosePolicyException('Remote JOSE URI is invalid.');
        }
        $scheme = match (strtolower($parts['scheme'] ?? '')) {
            'https' => 'https',
            'http' => 'http',
            default => throw new RemoteJosePolicyException('Remote JOSE transport requires an absolute HTTP URL.'),
        };
        $host = strtolower(trim($parts['host'] ?? '', '[]'));
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        $literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
        if ($host === '' || $port < 1 || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires an absolute HTTP URL without credentials or fragments.');
        }
        if (!$literal && !PublicUnicastAddress::allowsHostname($host)) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires an unambiguous DNS hostname or IP literal.');
        }

        $authority = str_contains($host, ':') ? '[' . $host . ']' : $host;
        $url = $scheme . '://' . $authority . (isset($parts['port']) ? ':' . $port : '');

        return [$url, $host, $port, $literal, $this->requestTarget($parts['path'] ?? '', $parts['query'] ?? '')];
    }

    /**
     * @throws RemoteJosePolicyException
     * @throws KeyResolutionException
     * @throws \Throwable
     */
    private function execute(CurlHandle $handle, ?RunwireExecutionContext $context, bool &$peerApproved, bool &$peerDenied): int
    {
        $result = curl_exec($handle);
        $context?->assertActive();
        if ($peerDenied || ($result !== false && !$peerApproved)) {
            throw new RemoteJosePolicyException('Remote JOSE connected peer is not approved.');
        }
        $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        if ($peerApproved && $status >= 300 && $status < 400) {
            throw new RemoteJosePolicyException('Remote JOSE redirects are not permitted.');
        }
        if ($result === false) {
            $error = curl_errno($handle);
            if (in_array($error, [CURLE_SSL_CACERT, CURLE_SSL_CACERT_BADFILE, CURLE_SSL_CERTPROBLEM, CURLE_SSL_CONNECT_ERROR], true)) {
                throw new RemoteJosePolicyException('Remote JOSE TLS peer verification failed.');
            }

            throw new KeyResolutionException(sprintf('Remote JOSE bounded transfer failed (curl error %d).', $error));
        }

        if ($status < 100 || $status > 599) {
            throw new KeyResolutionException('Remote JOSE transport returned an invalid HTTP status.');
        }

        return $status;
    }

    /**
     * @throws RemoteJosePolicyException
     * @throws KeyResolutionException
     * @throws \Throwable
     */
    private function receive(CurlHandle $handle, ?RunwireExecutionContext $context, bool &$peerApproved, bool &$peerDenied): ResponseInterface
    {
        $headers = [];
        $headerBytes = 0;
        $body = '';
        $limit = $this->maximumResponseBytes;
        if (!curl_setopt_array($handle, [
            CURLOPT_HEADERFUNCTION => static function (CurlHandle $connection, string $line) use (&$headers, &$headerBytes): int {
                unset($connection);

                return self::collectHeader($line, $headers, $headerBytes);
            },
            CURLOPT_WRITEFUNCTION => static function (CurlHandle $connection, string $chunk) use (&$body, $limit): int {
                unset($connection);
                $length = strlen($chunk);
                if (strlen($body) + $length > $limit) {
                    return 0;
                }
                $body .= $chunk;

                return $length;
            },
        ])) {
            throw new RemoteJosePolicyException('Remote JOSE transport could not install bounded response callbacks.');
        }

        $status = $this->execute($handle, $context, $peerApproved, $peerDenied);

        $response = $this->responses->createResponse($status);
        foreach ($headers as $name => $values) {
            $response = $response->withHeader($name, $values);
        }

        return $response->withBody($this->streams->createStream($body));
    }

    /**
     * Only HTTP origin-form is permitted. This value cannot select a peer or add headers.
     * @return non-empty-string
     * @throws RemoteJosePolicyException
     */
    private function requestTarget(string $path, string $query): string
    {
        $target = ($path === '' ? '/' : $path) . ($query === '' ? '' : '?' . $query);
        if (preg_match("#\\A/(?:[A-Za-z0-9._!$&'()*+,;=:@/\\x7e-]|%[0-9A-Fa-f]{2})*(?:\\?(?:[A-Za-z0-9._!$&'()*+,;=:@/?\\x7e-]|%[0-9A-Fa-f]{2})*)?\\z#D", $target) !== 1
            || str_starts_with($target, '//') || str_contains($path, '?')) {
            throw new RemoteJosePolicyException('Remote JOSE request target is invalid.');
        }

        return $target;
    }

    /**
     * A resolve entry accepts a DNS name, bounded port and exclusively public numeric peers.
     * The caller installs the matching pre-transmission connected-peer callback before execution.
     * @param non-empty-list<string> $peers
     * @return non-empty-string
     * @psalm-taint-escape ssrf
     * @throws RemoteJosePolicyException
     */
    private function resolveEntry(string $host, int $port, array $peers): string
    {
        if (!PublicUnicastAddress::allowsHostname($host) || $port < 1 || $port > 65535) {
            throw new RemoteJosePolicyException('Remote JOSE DNS pin is invalid.');
        }

        $addresses = array_map(
            static fn(string $peer): string => str_contains($peer, ':') ? '[' . $peer . ']' : $peer,
            PublicUnicastAddress::validatePeers($peers),
        );

        return $host . ':' . $port . ':' . implode(',', $addresses);
    }
}
