<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Internal\Base64Url;
use OpenSSLCertificate;

/** @internal X.509/JWK binding boundary shared by JWKS operations. */
final class JwkCertificateBinding
{
    private const int MAX_CERTIFICATE_BYTES = 1_048_576;

    private const int MAX_CHAIN_CERTIFICATES = 16;

    /**
     * @param array<string, mixed> $jwk
     * @param array<array-key, string> $certificateChainPem
     * @return array<string, mixed>
     * @throws KeyResolutionException
     */
    public function bind(#[\SensitiveParameter] array $jwk, array $certificateChainPem): array
    {
        if ($certificateChainPem === [] || count($certificateChainPem) > self::MAX_CHAIN_CERTIFICATES || !array_is_list($certificateChainPem)) {
            throw new KeyResolutionException('A certificate chain must contain between 1 and 16 certificates.');
        }
        $encodedChain = [];
        foreach ($certificateChainPem as $certificatePem) {
            [$der, $certificate] = $this->parseCertificate($certificatePem);
            if ($encodedChain === []) {
                // x5t is legacy RFC 7517 metadata, not a signature or trust decision.
                $jwk['x5t'] = $this->fingerprint($certificate, 'sha1');
                $jwk['x5t#S256'] = $this->fingerprint($certificate, 'sha256');
            }
            $encodedChain[] = base64_encode($der);
        }
        $jwk['x5c'] = $encodedChain;

        return $jwk;
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    public function validate(#[\SensitiveParameter] array $jwk, string $jwkPublicKey): void
    {
        $leaf = $this->leafCertificate($jwk);
        $this->validateThumbprint($jwk, 'x5t', 'sha1', $leaf);
        $this->validateThumbprint($jwk, 'x5t#S256', 'sha256', $leaf);

        $certificateKey = openssl_pkey_get_public($leaf);
        $jwkKey = openssl_pkey_get_public($jwkPublicKey);
        $certificateDetails = $certificateKey === false ? false : openssl_pkey_get_details($certificateKey);
        $jwkDetails = $jwkKey === false ? false : openssl_pkey_get_details($jwkKey);
        if (!is_array($certificateDetails) || !is_array($jwkDetails)
            || !is_string($certificateDetails['key'] ?? null) || !is_string($jwkDetails['key'] ?? null)
            || !hash_equals($certificateDetails['key'], $jwkDetails['key'])) {
            throw new KeyResolutionException('JWK public key does not match the leaf certificate.');
        }
    }

    /**
     * @param mixed $certificatePem Native export or caller PEM input validated at runtime.
     * @throws KeyResolutionException
     */
    private function decodeCertificatePem(mixed $certificatePem): string
    {
        if (!is_string($certificatePem) || strlen($certificatePem) > self::MAX_CERTIFICATE_BYTES || preg_match(
            '/\A-----BEGIN CERTIFICATE-----\R([A-Za-z0-9+\/=\r\n]+)-----END CERTIFICATE-----\R?\z/',
            $certificatePem,
            $matches,
        ) !== 1) {
            throw new KeyResolutionException('Unable to read certificate for JWK binding.');
        }
        $body = preg_replace('/\s+/', '', $matches[1]);
        $der = is_string($body) ? base64_decode($body, true) : false;
        if (!is_string($der) || $der === '' || base64_encode($der) !== $body) {
            throw new KeyResolutionException('Unable to encode certificate for JWK binding.');
        }

        return $der;
    }

    /** @throws KeyResolutionException */
    private function fingerprint(OpenSSLCertificate $certificate, string $algorithm): string
    {
        $digest = openssl_x509_fingerprint($certificate, $algorithm, true);
        if (!is_string($digest) || $digest === '') {
            throw new KeyResolutionException('Unable to calculate X.509 certificate fingerprint.');
        }

        return Base64Url::encode($digest);
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    private function leafCertificate(#[\SensitiveParameter] array $jwk): OpenSSLCertificate
    {
        $chain = $jwk['x5c'] ?? null;
        if (!is_array($chain) || $chain === [] || count($chain) > self::MAX_CHAIN_CERTIFICATES || !array_is_list($chain) || !is_string($chain[0])) {
            throw new KeyResolutionException('JWK x5c must be a non-empty certificate list.');
        }
        $leaf = null;
        foreach ($chain as $certificate) {
            $der = is_string($certificate) && strlen($certificate) <= self::MAX_CERTIFICATE_BYTES
                ? base64_decode($certificate, true)
                : false;
            if (!is_string($der) || $der === '' || base64_encode($der) !== $certificate) {
                throw new KeyResolutionException('JWK x5c contains an invalid certificate.');
            }
            $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
            [, $parsed] = $this->parseCertificate($pem);
            $leaf ??= $parsed;
        }

        return $leaf;
    }

    /**
     * @return array{string, OpenSSLCertificate}
     * @throws KeyResolutionException
     */
    private function parseCertificate(string $certificatePem): array
    {
        $der = $this->decodeCertificatePem($certificatePem);
        $certificate = openssl_x509_read($certificatePem);
        $normalized = '';
        if ($certificate === false || !openssl_x509_export($certificate, $normalized) || $normalized === '') {
            throw new KeyResolutionException('Unable to read certificate for JWK binding.');
        }

        if (!hash_equals($der, $this->decodeCertificatePem($normalized))) {
            throw new KeyResolutionException('JWK certificate must contain exactly one DER certificate.');
        }

        return [$der, $certificate];
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    private function validateThumbprint(#[\SensitiveParameter] array $jwk, string $name, string $hash, OpenSSLCertificate $leaf): void
    {
        if (!array_key_exists($name, $jwk)) {
            return;
        }
        if (!is_string($jwk[$name]) || !hash_equals($this->fingerprint($leaf, $hash), $jwk[$name])) {
            throw new KeyResolutionException(sprintf('JWK %s does not match the leaf certificate.', $name));
        }
    }
}
