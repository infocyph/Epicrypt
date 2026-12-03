<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\Json;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use phpseclib4\Crypt\PublicKeyLoader;

/** @internal Explicit secret-bearing JWK import/export boundary. */
final class JwkPrivateKeyCodec
{
    /**
     * @return array<string, mixed>
     * @throws KeyResolutionException
     */
    public function export(
        #[\SensitiveParameter]
        string $privateKeyPem,
        string $kid,
        AsymmetricJwtAlgorithm $algorithm,
        #[\SensitiveParameter]
        string $password,
    ): array {
        if (!str_starts_with(ltrim($privateKeyPem), '-----BEGIN ')) {
            throw new KeyResolutionException('Private JWK export requires PEM key material.');
        }
        $resource = openssl_pkey_get_private($privateKeyPem, $password);
        $details = $resource === false ? false : openssl_pkey_get_details($resource);
        if (!is_array($details) || !$this->matchesDetails($details, $algorithm)) {
            throw new KeyResolutionException('Unable to export a matching private key as JWK.');
        }
        $jwk = $algorithm->isRsa() ? $this->exportRsa($details) : $this->exportEc($details, $algorithm);
        $jwk['kid'] = $kid;
        $jwk['alg'] = $algorithm->value;
        $jwk['use'] = 'sig';
        $jwk['key_ops'] = ['sign'];
        $this->validateShape($jwk, $algorithm);

        return $jwk;
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    public function import(
        #[\SensitiveParameter]
        array $jwk,
        AsymmetricJwtAlgorithm $algorithm,
    ): string {
        $this->validateShape($jwk, $algorithm);

        try {
            $pem = PublicKeyLoader::loadPrivateKey(Json::encode($jwk))->toString('PKCS8');
        } catch (\Throwable $exception) {
            throw new KeyResolutionException('JWK private parameters are invalid or inconsistent.', 0, $exception);
        }
        $resource = openssl_pkey_get_private($pem);
        $details = $resource === false ? false : openssl_pkey_get_details($resource);
        if (!is_array($details) || !$this->matchesDetails($details, $algorithm)) {
            throw new KeyResolutionException('JWK private key does not match its declared algorithm.');
        }

        return $pem;
    }

    /**
     * @param array<mixed, mixed> $details
     * @return array<string, mixed>
     * @throws KeyResolutionException
     */
    private function exportEc(#[\SensitiveParameter] array $details, AsymmetricJwtAlgorithm $algorithm): array
    {
        [$curve, $width] = match ($algorithm) {
            AsymmetricJwtAlgorithm::ES256 => ['P-256', 32],
            AsymmetricJwtAlgorithm::ES384 => ['P-384', 48],
            AsymmetricJwtAlgorithm::ES512 => ['P-521', 66],
            default => throw new KeyResolutionException('Private EC key requires a matching EC algorithm.'),
        };
        $ec = $details['ec'] ?? null;
        if (!is_array($ec)) {
            throw new KeyResolutionException('Missing private EC key parameters.');
        }
        $jwk = ['kty' => 'EC', 'crv' => $curve];
        foreach (['x', 'y', 'd'] as $name) {
            $value = $ec[$name] ?? null;
            if (!is_string($value) || $value === '' || strlen($value) > $width) {
                throw new KeyResolutionException('Invalid private EC key parameter.');
            }
            $jwk[$name] = Base64Url::encode(str_pad($value, $width, "\x00", STR_PAD_LEFT));
        }

        return $jwk;
    }

    /**
     * @param array<mixed, mixed> $details
     * @return array<string, mixed>
     * @throws KeyResolutionException
     */
    private function exportRsa(#[\SensitiveParameter] array $details): array
    {
        $rsa = $details['rsa'] ?? null;
        if (!is_array($rsa)) {
            throw new KeyResolutionException('Missing private RSA key parameters.');
        }
        $jwk = ['kty' => 'RSA'];
        foreach (['n' => 'n', 'e' => 'e', 'd' => 'd', 'p' => 'p', 'q' => 'q', 'dp' => 'dmp1', 'dq' => 'dmq1', 'qi' => 'iqmp'] as $name => $parameter) {
            $value = $rsa[$parameter] ?? null;
            if (!is_string($value) || $value === '') {
                throw new KeyResolutionException('Missing private RSA key parameter.');
            }
            $jwk[$name] = Base64Url::encode($value);
        }

        return $jwk;
    }

    /** @param array<mixed, mixed> $details */
    private function matchesDetails(#[\SensitiveParameter] array $details, AsymmetricJwtAlgorithm $algorithm): bool
    {
        if (str_starts_with($algorithm->value, 'RS') || str_starts_with($algorithm->value, 'PS')) {
            return ($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA
                && is_int($details['bits'] ?? null) && $details['bits'] >= 2048;
        }
        $ec = $details['ec'] ?? null;
        $curve = is_array($ec) ? ($ec['curve_name'] ?? null) : null;

        return ($details['type'] ?? null) === OPENSSL_KEYTYPE_EC && $curve === match ($algorithm) {
            AsymmetricJwtAlgorithm::ES256 => 'prime256v1',
            AsymmetricJwtAlgorithm::ES384 => 'secp384r1',
            AsymmetricJwtAlgorithm::ES512 => 'secp521r1',
            default => null,
        };
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    private function validateRequiredMembers(#[\SensitiveParameter] array $jwk, bool $isRsa): void
    {
        $required = $isRsa ? ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'] : ['crv', 'x', 'y', 'd'];
        foreach ($required as $name) {
            if (!is_string($jwk[$name] ?? null) || $jwk[$name] === '') {
                throw new KeyResolutionException(sprintf('Private JWK requires non-empty %s.', $name));
            }
        }
        if ($isRsa && array_key_exists('oth', $jwk)) {
            throw new KeyResolutionException('Multi-prime RSA JWKs are not supported.');
        }
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    private function validateShape(#[\SensitiveParameter] array $jwk, AsymmetricJwtAlgorithm $algorithm): void
    {
        $isRsa = str_starts_with($algorithm->value, 'RS') || str_starts_with($algorithm->value, 'PS');
        if (($jwk['kty'] ?? null) !== ($isRsa ? 'RSA' : 'EC') || ($jwk['alg'] ?? null) !== $algorithm->value
            || (array_key_exists('use', $jwk) && $jwk['use'] !== 'sig') || ($jwk['key_ops'] ?? null) !== ['sign']) {
            throw new KeyResolutionException('Private JWK metadata does not match the signing operation.');
        }
        $this->validateRequiredMembers($jwk, $isRsa);
    }
}
