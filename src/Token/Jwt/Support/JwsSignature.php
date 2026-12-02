<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Internal\EcdsaSignatureConverter;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Enum\SymmetricJwtAlgorithm;
use OpenSSLAsymmetricKey;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\RSA\PrivateKey as RsaPrivateKey;
use phpseclib4\Crypt\RSA\PublicKey as RsaPublicKey;

/** @internal */
final readonly class JwsSignature
{
    /** @throws ConfigurationException */
    public function __construct(
        #[\SensitiveParameter]
        private string $key,
        private SymmetricJwtAlgorithm|AsymmetricJwtAlgorithm $algorithm,
        private bool $signing,
        #[\SensitiveParameter]
        private ?string $passphrase = null,
    ) {
        $this->validateKey();
    }

    /**
     * @throws ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Token\SignatureEncodingException
     * @throws \Infocyph\Epicrypt\Exception\Token\UnsupportedAlgorithmException
     */
    public function sign(#[\SensitiveParameter] string $input): string
    {
        if (!$this->signing) {
            throw new ConfigurationException('JWS signature backend is not configured for signing.');
        }
        if ($this->algorithm instanceof SymmetricJwtAlgorithm) {
            return hash_hmac($this->algorithm->hmacAlgorithm(), $input, $this->key, true);
        }
        if ($this->algorithm->isEdDsa()) {
            return sodium_crypto_sign_detached($input, $this->nonEmptyKey());
        }
        if ($this->algorithm->isRsaPss()) {
            $signature = $this->rsaPssPrivateKey()->sign($input);
            if (!is_string($signature)) {
                throw new ConfigurationException('RSA-PSS signing returned an unsupported signature representation.');
            }

            return $signature;
        }
        $key = $this->opensslKey();
        if (!openssl_sign($input, $signature, $key, $this->algorithm->opensslAlgorithm()) || $signature === '') {
            throw new ConfigurationException('JWS signing failed.');
        }
        /** @var string $signature Native output on successful signing. */
        $length = $this->algorithm->ecdsaSignatureLength();

        return $length === null ? $signature : new EcdsaSignatureConverter()->fromAsn1($signature, $length);
    }

    /**
     * @throws ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Token\SignatureEncodingException
     * @throws \Infocyph\Epicrypt\Exception\Token\UnsupportedAlgorithmException
     */
    public function verify(#[\SensitiveParameter] string $input, string $signature): bool
    {
        if ($this->signing) {
            throw new ConfigurationException('JWS signature backend is not configured for verification.');
        }
        if ($this->algorithm instanceof SymmetricJwtAlgorithm) {
            return hash_equals(hash_hmac($this->algorithm->hmacAlgorithm(), $input, $this->key, true), $signature);
        }
        if ($this->algorithm->isEdDsa()) {
            return strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
                && sodium_crypto_sign_verify_detached($signature, $input, $this->nonEmptyKey());
        }
        if ($this->algorithm->isRsaPss()) {
            return $this->rsaPssPublicKey()->verify($input, $signature);
        }
        $length = $this->algorithm->ecdsaSignatureLength();
        if ($length !== null) {
            $signature = new EcdsaSignatureConverter()->toAsn1($signature, $length);
        }

        return openssl_verify($input, $signature, $this->opensslKey(), $this->algorithm->opensslAlgorithm()) === 1;
    }

    /** @throws ConfigurationException */
    public function verificationIdentity(): string
    {
        if ($this->signing) {
            throw new ConfigurationException('General JWS requires verification keys.');
        }
        if ($this->algorithm instanceof SymmetricJwtAlgorithm) {
            return hash('sha256', "symmetric\0" . $this->key);
        }
        if ($this->algorithm->isEdDsa()) {
            return hash('sha256', "ed25519\0" . $this->key);
        }
        $details = openssl_pkey_get_details($this->opensslKey());
        if ($details === false || !is_string($details['key'] ?? null)) {
            throw new ConfigurationException('Unable to identify the JWS public key.');
        }

        return hash('sha256', "public\0" . $details['key']);
    }

    /**
     * @param array<array-key, mixed> $details
     * @throws ConfigurationException
     */
    private function assertEcAlgorithmDetails(AsymmetricJwtAlgorithm $algorithm, array $details): void
    {
        $expectedCurves = match ($algorithm) {
            AsymmetricJwtAlgorithm::ES256 => ['prime256v1', 'secp256r1'],
            AsymmetricJwtAlgorithm::ES384 => ['secp384r1'],
            AsymmetricJwtAlgorithm::ES512 => ['secp521r1'],
            default => [],
        };
        $ec = $details['ec'] ?? null;
        $curve = is_array($ec) ? ($ec['curve_name'] ?? null) : null;
        if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC || !is_string($curve) || !in_array($curve, $expectedCurves, true)) {
            throw new ConfigurationException('EC JWS key curve does not match the configured algorithm.');
        }
    }

    /**
     * @param array<array-key, mixed> $details
     * @throws ConfigurationException
     */
    private function assertOpenSslAlgorithmDetails(AsymmetricJwtAlgorithm $algorithm, array $details): void
    {
        if ($algorithm->isRsa()) {
            if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || !is_int($details['bits'] ?? null) || $details['bits'] < 2048) {
                throw new ConfigurationException('RSA JWS keys must contain at least 2048 bits.');
            }
        } elseif ($algorithm->isEc()) {
            $this->assertEcAlgorithmDetails($algorithm, $details);
        } else {
            throw new ConfigurationException('Unsupported JWS key family.');
        }
    }

    /** @throws ConfigurationException */
    private function configuredPss(
        #[\SensitiveParameter]
        RsaPrivateKey|RsaPublicKey $key,
    ): RsaPrivateKey|RsaPublicKey {
        if (!$this->algorithm instanceof AsymmetricJwtAlgorithm) {
            throw new ConfigurationException('RSA-PSS requires an asymmetric algorithm.');
        }
        $hash = $this->algorithm->hashAlgorithm();

        return $key
            ->withPadding(RSA::SIGNATURE_PSS)
            ->withHash($hash)
            ->withMGFHash($hash)
            ->withSaltLength(strlen(hash($hash, '', true)));
    }

    /**
     * @return non-empty-string
     * @throws ConfigurationException
     */
    private function nonEmptyKey(): string
    {
        return $this->key !== '' ? $this->key : throw new ConfigurationException('JWS key must not be empty.');
    }

    /** @throws ConfigurationException */
    private function opensslKey(): OpenSSLAsymmetricKey
    {
        if (!$this->algorithm instanceof AsymmetricJwtAlgorithm || $this->algorithm->isEdDsa()) {
            throw new ConfigurationException('The selected JWS algorithm does not use an OpenSSL key.');
        }

        $key = $this->signing
            ? openssl_pkey_get_private($this->key, $this->passphrase ?? '')
            : openssl_pkey_get_public($this->key);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new ConfigurationException('Unable to load JWS key material.');
        }
        $details = openssl_pkey_get_details($key);
        if (!is_array($details)) {
            throw new ConfigurationException('Unable to inspect JWS key material.');
        }
        $this->assertOpenSslAlgorithmDetails($this->algorithm, $details);

        return $key;
    }

    /** @throws ConfigurationException */
    private function rsaPssPrivateKey(): RsaPrivateKey
    {
        try {
            $loaded = PublicKeyLoader::loadPrivateKey($this->key, $this->passphrase);
        } catch (\Throwable $exception) {
            throw new ConfigurationException('Unable to load RSA-PSS private key material.', 0, $exception);
        }
        if (!$loaded instanceof RsaPrivateKey) {
            throw new ConfigurationException('RSA-PSS signing requires an RSA private key.');
        }
        $configured = $this->configuredPss($loaded);

        return $configured instanceof RsaPrivateKey
            ? $configured
            : throw new ConfigurationException('Invalid RSA-PSS private key.');
    }

    /** @throws ConfigurationException */
    private function rsaPssPublicKey(): RsaPublicKey
    {
        try {
            $loaded = PublicKeyLoader::loadPublicKey($this->key);
        } catch (\Throwable $exception) {
            throw new ConfigurationException('Unable to load RSA-PSS public key material.', 0, $exception);
        }
        if (!$loaded instanceof RsaPublicKey) {
            throw new ConfigurationException('RSA-PSS verification requires an RSA public key.');
        }
        $configured = $this->configuredPss($loaded);

        return $configured instanceof RsaPublicKey
            ? $configured
            : throw new ConfigurationException('Invalid RSA-PSS public key.');
    }

    /** @throws ConfigurationException */
    private function validateKey(): void
    {
        if ($this->algorithm instanceof SymmetricJwtAlgorithm) {
            $minimum = $this->algorithm->minimumKeyBytes();
            if (strlen($this->key) < $minimum) {
                throw new ConfigurationException(sprintf('%s JWS keys must contain at least %d raw bytes.', $this->algorithm->value, $minimum));
            }

            return;
        }
        if ($this->algorithm->isEdDsa()) {
            $expected = $this->signing ? SODIUM_CRYPTO_SIGN_SECRETKEYBYTES : SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;
            if (strlen($this->key) !== $expected) {
                throw new ConfigurationException(sprintf('EdDSA JWS keys must contain exactly %d raw bytes.', $expected));
            }

            return;
        }
        $this->opensslKey();
        if ($this->algorithm->isRsaPss()) {
            $this->signing ? $this->rsaPssPrivateKey() : $this->rsaPssPublicKey();
        }
    }
}
