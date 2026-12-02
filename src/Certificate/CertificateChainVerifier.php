<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate;

use Infocyph\Epicrypt\Certificate\Enum\CertificatePurpose;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use phpseclib4\File\X509;
use Throwable;

final class CertificateChainVerifier
{
    private const int MAX_CERTIFICATE_BYTES = 1_048_576;

    private const int MAX_INTERMEDIATES = 16;

    private const int MAX_TRUST_ANCHORS = 32;

    /**
     * @param list<string> $trustedCaCertificatesPem
     * @param list<string> $intermediateCertificatesPem
     * @throws ConfigurationException If inputs, staging or native verification are invalid.
     * @throws \Throwable
     */
    public function verify(
        string $certificatePem,
        array $trustedCaCertificatesPem,
        CertificatePurpose $purpose = CertificatePurpose::SSL_SERVER,
        array $intermediateCertificatesPem = [],
    ): bool {
        if ($trustedCaCertificatesPem === [] || count($trustedCaCertificatesPem) > self::MAX_TRUST_ANCHORS) {
            throw new ConfigurationException('Certificate chain requires between 1 and 32 trust anchors.');
        }
        if (count($intermediateCertificatesPem) > self::MAX_INTERMEDIATES) {
            throw new ConfigurationException('Certificate chain exceeds the intermediate certificate bound.');
        }

        $certificatePem = $this->normalizeCertificate($certificatePem, 'leaf certificate');
        $seen = [];
        $trustBundle = $this->bundle($trustedCaCertificatesPem, 'trust anchor', $seen);
        $intermediateBundle = $this->bundle($intermediateCertificatesPem, 'intermediate certificate', $seen);
        $trustPath = $this->writeBundle($trustBundle, 'epicrypt-ca-');
        $intermediatePath = null;

        try {
            $intermediatePath = $intermediateBundle === '' ? null : $this->writeBundle($intermediateBundle, 'epicrypt-chain-');
            $result = openssl_x509_checkpurpose(
                $certificatePem,
                $purpose->value,
                [$trustPath],
                $intermediatePath,
            );

            // Native OpenSSL verification denial is false/0; execution failure is -1.

            return match ($result) {
                true, 1 => true,
                false, 0 => false,
                default => throw new ConfigurationException('Certificate chain verification failed to execute.'),
            };
        } finally {
            try {
                $this->removeTempFile($trustPath);
            } finally {
                if ($intermediatePath !== null) {
                    $this->removeTempFile($intermediatePath);
                }
            }
        }
    }

    /**
     * @param list<string> $certificates
     * @param array<string, true> $seen
     * @throws ConfigurationException
     */
    private function bundle(array $certificates, string $label, array &$seen): string
    {
        $bundle = '';
        foreach ($certificates as $certificate) {
            $normalized = $this->normalizeCertificate($certificate, $label);
            $fingerprint = hash('sha256', $normalized);
            if (isset($seen[$fingerprint])) {
                throw new ConfigurationException(sprintf('Certificate chain contains a duplicate %s.', $label));
            }
            $seen[$fingerprint] = true;
            $bundle .= $normalized;
        }

        return $bundle;
    }

    /** @throws ConfigurationException */
    private function normalizeCertificate(string $certificatePem, string $label): string
    {
        if ($certificatePem === '' || strlen($certificatePem) > self::MAX_CERTIFICATE_BYTES) {
            throw new ConfigurationException(sprintf('Certificate chain %s is empty or exceeds the size bound.', $label));
        }

        $pem = new PemNormalizer()->normalize($certificatePem);
        if (preg_match('/\A-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----\n\z/D', $pem, $matches) !== 1) {
            throw new ConfigurationException(sprintf('Certificate chain requires exactly one PEM %s.', $label));
        }
        $der = base64_decode($matches[1], true);
        if ($der === false || $der === '') {
            throw new ConfigurationException(sprintf('Certificate chain contains an invalid %s.', $label));
        }
        $normalized = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";

        try {
            X509::load($normalized);
        } catch (Throwable $exception) {
            throw new ConfigurationException(sprintf('Certificate chain contains an invalid %s.', $label), 0, $exception);
        }

        return $normalized;
    }

    /** @throws ConfigurationException */
    private function removeTempFile(string $path): void
    {
        if (is_file($path) && !unlink($path)) {
            clearstatcache(true, $path);
            if (is_file($path)) {
                throw new ConfigurationException('Unable to remove certificate chain staging file.');
            }
        }
    }

    /**
     * @throws ConfigurationException
     * @throws \Throwable
     */
    private function writeBundle(string $bundle, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        if ($path === false) {
            throw new ConfigurationException('Unable to allocate certificate chain staging file.');
        }

        try {
            if (!chmod($path, 0600) || file_put_contents($path, $bundle, LOCK_EX) !== strlen($bundle)) {
                throw new ConfigurationException('Unable to write certificate chain staging file.');
            }

            return $path;
        } catch (Throwable $exception) {
            $this->removeTempFile($path);

            throw $exception;
        }
    }
}
