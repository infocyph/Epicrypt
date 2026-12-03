<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate\Support;

use Infocyph\Epicrypt\Certificate\PemNormalizer;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Internal\Base64Url;

/**
 * @internal
 */
final class Pem
{
    /** @throws ConfigurationException */
    public static function decodeIfEncoded(#[\SensitiveParameter] string $value, bool $isBase64Url): string
    {
        return $isBase64Url ? Base64Url::decode($value) : $value;
    }

    /** @throws ConfigurationException */
    public static function requireCertificateResource(string $certificatePem): \OpenSSLCertificate
    {
        if ($certificatePem === '' || strlen($certificatePem) > 1_048_576
            || preg_match('/\A-----BEGIN CERTIFICATE-----\R([A-Za-z0-9+\/=\r\n \t]+)-----END CERTIFICATE-----\z/D', trim($certificatePem, " \t\r\n"), $matches) !== 1) {
            throw new ConfigurationException('Expected exactly one bounded PEM certificate.');
        }
        $body = str_replace(["\r", "\n", ' ', "\t"], '', $matches[1]);
        $der = base64_decode($body, true);
        if ($der === false || $der === '' || base64_encode($der) !== $body) {
            throw new ConfigurationException('Certificate PEM encoding is invalid.');
        }

        $normalized = new PemNormalizer()->normalize("-----BEGIN CERTIFICATE-----\n" . chunk_split($body, 64, "\n") . '-----END CERTIFICATE-----');
        $certificate = openssl_x509_read($normalized);
        $exported = '';
        if ($certificate === false || !openssl_x509_export($certificate, $exported)) {
            throw new ConfigurationException('Unable to load certificate.');
        }
        if (self::certificateBody($exported) !== $body) {
            throw new ConfigurationException('PEM must contain exactly one DER certificate.');
        }

        return $certificate;
    }

    /** @throws ConfigurationException */
    public static function requirePrivateKeyResource(
        #[\SensitiveParameter]
        string $privateKey,
        #[\SensitiveParameter]
        ?string $passphrase = null,
    ): \OpenSSLAsymmetricKey {
        $resource = openssl_pkey_get_private($privateKey, $passphrase ?? '');
        if ($resource === false) {
            throw new ConfigurationException('Unable to load private key.');
        }

        return $resource;
    }

    /** @throws ConfigurationException */
    public static function requirePublicKeyResource(string $publicKey): \OpenSSLAsymmetricKey
    {
        $resource = openssl_pkey_get_public($publicKey);
        if ($resource === false) {
            throw new ConfigurationException('Unable to load public key.');
        }

        return $resource;
    }

    /** @param mixed $exported Native OpenSSL output validated at runtime. */
    private static function certificateBody(mixed $exported): string
    {
        return is_string($exported)
            ? str_replace(["\r", "\n", '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'], '', $exported)
            : '';
    }
}
