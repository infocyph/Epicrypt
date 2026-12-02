<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt;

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
        array $approvedPeers,
        ?RunwireExecutionContext $context = null,
    ): ResponseInterface {
        $context?->assertActive();
        if (!extension_loaded('curl') || !defined('CURLOPT_PREREQFUNCTION') || !defined('CURLOPT_PROTOCOLS_STR')) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires libcurl 7.85 or later with pre-request peer admission.');
        }

        $uri = $request->getUri();
        $scheme = strtolower($uri->getScheme());
        $host = strtolower(trim($uri->getHost(), '[]'));
        $port = $uri->getPort() ?? ($scheme === 'https' ? 443 : 80);
        $literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
        if (!in_array($scheme, ['http', 'https'], true) || $host === ''
            || (!$literal && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false)
            || $uri->getUserInfo() !== '' || $uri->getFragment() !== ''
            || $port < 1 || $port > 65535 || $request->getMethod() !== 'GET'
            || $request->getBody()->getSize() !== 0) {
            throw new RemoteJosePolicyException('Remote JOSE transport requires an absolute, bodyless HTTP GET.');
        }

        $peers = PublicUnicastAddress::validatePeers($approvedPeers);
        $packedPeers = array_map(PublicUnicastAddress::canonical(...), $peers);
        if ($literal && !in_array(PublicUnicastAddress::canonical($host), $packedPeers, true)) {
            throw new RemoteJosePolicyException('Remote JOSE literal destination is not an approved peer.');
        }

        $addresses = array_map(static fn (string $peer): string => str_contains($peer, ':') ? '[' . $peer . ']' : $peer, $peers);
        $handle = curl_init();
        if ($handle === false) {
            throw new KeyResolutionException('Remote JOSE transport initialization failed.');
        }

        $peerApproved = false;
        $peerDenied = false;
        $body = '';
        $headerBytes = 0;
        $headers = [];
        $limit = $this->maximumResponseBytes;
        $accept = $request->getHeaderLine('Accept');
        if (str_contains($accept, "\r") || str_contains($accept, "\n")) {
            throw new RemoteJosePolicyException('Remote JOSE Accept header is invalid.');
        }

        $options = [
            CURLOPT_URL => (string) $uri,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_HTTPGET => true,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_HTTPHEADER => ['Accept: ' . ($accept === '' ? 'application/json' : $accept)],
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
            CURLOPT_NOPROGRESS => false,
            CURLOPT_XFERINFOFUNCTION => static function () use ($context): int {
                $context?->assertActive();

                return 0;
            },
            CURLOPT_PREREQFUNCTION => static function (\CurlHandle $handle, string $destination, string $local, int $destinationPort, int $localPort) use ($packedPeers, $port, $context, &$peerApproved, &$peerDenied): int {
                $context?->assertActive();
                $packed = PublicUnicastAddress::canonical($destination);
                $peerApproved = $packed !== null && $destinationPort === $port
                    && in_array($packed, $packedPeers, true);
                $peerDenied = !$peerApproved;

                return $peerApproved ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
            },
            CURLOPT_HEADERFUNCTION => static function (\CurlHandle $handle, string $line) use (&$headers, &$headerBytes): int {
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
            },
            CURLOPT_WRITEFUNCTION => static function (\CurlHandle $handle, string $chunk) use (&$body, $limit): int {
                $length = strlen($chunk);
                if (strlen($body) + $length > $limit) {
                    return 0;
                }
                $body .= $chunk;

                return $length;
            },
        ];
        if (!$literal) {
            $options[CURLOPT_RESOLVE] = [$host . ':' . $port . ':' . implode(',', $addresses)];
        }

        if (!curl_setopt_array($handle, $options)) {
            throw new RemoteJosePolicyException('Remote JOSE transport could not install the required peer policy.');
        }
        $result = curl_exec($handle);
        $context?->assertActive();
        if ($peerDenied || ($result !== false && !$peerApproved)) {
            throw new RemoteJosePolicyException('Remote JOSE connected peer is not approved.');
        }
        if ($result === false) {
            throw new KeyResolutionException('Remote JOSE bounded transfer failed.');
        }

        $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        if (!is_int($status) || $status < 100 || $status > 599) {
            throw new KeyResolutionException('Remote JOSE transport returned an invalid HTTP status.');
        }

        $response = $this->responses->createResponse($status);
        foreach ($headers as $name => $values) {
            $response = $response->withHeader($name, $values);
        }

        return $response->withBody($this->streams->createStream($body));
    }
}
