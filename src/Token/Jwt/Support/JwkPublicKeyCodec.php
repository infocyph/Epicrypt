<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use phpseclib4\Math\BigInteger;

/** @internal Stateless DER/SPKI encoder for JWK public-key imports. */
final class JwkPublicKeyCodec
{
    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    public static function importEc(#[\SensitiveParameter] array $jwk, AsymmetricJwtAlgorithm $algorithm): string
    {
        $x = $jwk['x'] ?? null;
        $y = $jwk['y'] ?? null;
        $crv = $jwk['crv'] ?? null;
        if (!is_string($x) || !is_string($y) || !is_string($crv) || $x === '' || $y === '' || $crv === '') {
            throw new KeyResolutionException('EC JWK must contain non-empty "crv", "x", and "y" values.');
        }

        $expected = match ($algorithm) {
            AsymmetricJwtAlgorithm::ES256 => ['P-256', 32, "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"],
            AsymmetricJwtAlgorithm::ES384 => ['P-384', 48, "\x06\x05\x2b\x81\x04\x00\x22"],
            AsymmetricJwtAlgorithm::ES512 => ['P-521', 66, "\x06\x05\x2b\x81\x04\x00\x23"],
            default => throw new KeyResolutionException('EC JWK requires an EC JWT algorithm.'),
        };
        $encodedWidth = intdiv(($expected[1] * 4) + 2, 3);
        if ($crv !== $expected[0] || strlen($x) !== $encodedWidth || strlen($y) !== $encodedWidth) {
            throw new KeyResolutionException('EC JWK curve or coordinate size does not match the intended algorithm.');
        }

        try {
            $xBin = Base64Url::decode($x);
            $yBin = Base64Url::decode($y);
        } catch (\Throwable $e) {
            throw new KeyResolutionException('Invalid EC JWK coordinate encoding.', 0, $e);
        }

        if (strlen($xBin) !== $expected[1] || strlen($yBin) !== $expected[1]) {
            throw new KeyResolutionException('EC JWK curve or coordinate size does not match the intended algorithm.');
        }

        $point = "\x04" . $xBin . $yBin;
        // DER id-ecPublicKey (1.2.840.10045.2.1) and the named curve OID.
        $algorithmIdentifier = self::derSequence(
            "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" . $expected[2],
        );

        $spki = self::derSequence(
            $algorithmIdentifier . self::derBitString($point),
        );

        return self::validateImportedKey(self::pemEncode('PUBLIC KEY', $spki), OPENSSL_KEYTYPE_EC);
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws KeyResolutionException
     */
    public static function importRsa(#[\SensitiveParameter] array $jwk, AsymmetricJwtAlgorithm $algorithm): string
    {
        $n = $jwk['n'] ?? null;
        $e = $jwk['e'] ?? null;
        if (!is_string($n) || !is_string($e) || $n === '' || $e === '') {
            throw new KeyResolutionException('RSA JWK must contain non-empty "n" and "e" values.');
        }

        if (strlen($n) > JosePolicy::MAX_RSA_ENCODED_BYTES || strlen($e) > JosePolicy::MAX_RSA_ENCODED_BYTES) {
            throw new KeyResolutionException('RSA JWK parameters exceed the supported size bound.');
        }

        try {
            $modulus = Base64Url::decode($n);
            $exponent = Base64Url::decode($e);
        } catch (\Throwable $exception) {
            throw new KeyResolutionException('Invalid RSA JWK numeric encoding.', 0, $exception);
        }
        if ((!str_starts_with($algorithm->value, 'RS') && !str_starts_with($algorithm->value, 'PS'))
            || self::bitLength($modulus) < 2048
            || $modulus[0] === "\x00"
            || $exponent[0] === "\x00") {
            throw new KeyResolutionException('RSA JWK requires a matching RSA algorithm and a modulus of at least 2048 bits.');
        }
        $publicExponent = new BigInteger($exponent, 256);
        if ($publicExponent->compare(new BigInteger(3)) < 0 || !$publicExponent->isOdd()) {
            throw new KeyResolutionException('RSA JWK exponent must be an odd integer of at least three.');
        }

        $rsaPublicKey = self::derSequence(
            self::derInteger($modulus) . self::derInteger($exponent),
        );

        $algorithmIdentifier = self::derSequence(
            "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00",
        );

        $spki = self::derSequence(
            $algorithmIdentifier . self::derBitString($rsaPublicKey),
        );

        return self::validateImportedKey(self::pemEncode('PUBLIC KEY', $spki), OPENSSL_KEYTYPE_RSA);
    }

    private static function bitLength(string $unsignedInteger): int
    {
        $normalized = ltrim($unsignedInteger, "\x00");
        if ($normalized === '') {
            return 0;
        }

        return ((strlen($normalized) - 1) * 8) + strlen(decbin(ord($normalized[0])));
    }

    /** @throws KeyResolutionException */
    private static function byte(int $value): string
    {
        if ($value < 0 || $value > 255) {
            throw new KeyResolutionException('Invalid ASN.1 byte value.');
        }

        return chr($value);
    }

    /** @throws KeyResolutionException */
    private static function derBitString(string $value): string
    {
        return "\x03" . self::derLength(strlen($value) + 1) . "\x00" . $value;
    }

    /** @throws KeyResolutionException */
    private static function derInteger(string $value): string
    {
        $normalized = ltrim($value, "\x00");
        if ($normalized === '') {
            $normalized = "\x00";
        }

        if ((ord($normalized[0]) & 0x80) !== 0) {
            $normalized = "\x00" . $normalized;
        }

        return "\x02" . self::derLength(strlen($normalized)) . $normalized;
    }

    /** @throws KeyResolutionException */
    private static function derLength(int $length): string
    {
        if ($length < 128) {
            return self::byte($length);
        }

        $result = '';
        while ($length > 0) {
            $result = self::byte($length & 0xFF) . $result;
            $length >>= 8;
        }

        return self::byte(0x80 | strlen($result)) . $result;
    }

    /** @throws KeyResolutionException */
    private static function derSequence(string $value): string
    {
        return "\x30" . self::derLength(strlen($value)) . $value;
    }

    private static function pemEncode(string $label, string $binary): string
    {
        $body = chunk_split(base64_encode($binary), 64, "\n");

        return sprintf("-----BEGIN %s-----\n%s-----END %s-----\n", $label, $body, $label);
    }

    /** @throws KeyResolutionException */
    private static function validateImportedKey(string $pem, int $expectedType): string
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if (!is_array($details) || ($details['type'] ?? null) !== $expectedType) {
            throw new KeyResolutionException('JWK public key material is not a valid point or key.');
        }

        return $pem;
    }
}
