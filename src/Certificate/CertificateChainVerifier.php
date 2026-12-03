<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate;

use Infocyph\Epicrypt\Certificate\Enum\CertificatePurpose;
use Infocyph\Epicrypt\Certificate\Support\Pem;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Throwable;

final class CertificateChainVerifier
{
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
        try {
            $certificate = Pem::requireCertificateResource($certificatePem);
        } catch (ConfigurationException $exception) {
            throw new ConfigurationException(sprintf('Certificate chain contains an invalid %s.', $label), 0, $exception);
        }
        $normalized = '';
        if (!openssl_x509_export($certificate, $normalized)) {
            throw new ConfigurationException(sprintf('Unable to normalize certificate chain %s.', $label));
        }

        return $this->requireNormalizedPem($normalized);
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
     * @param mixed $normalized Native OpenSSL output validated at runtime.
     * @throws ConfigurationException
     */
    private function requireNormalizedPem(mixed $normalized): string
    {
        if (!is_string($normalized) || $normalized === '') {
            throw new ConfigurationException('Unable to normalize certificate chain entry.');
        }

        return $normalized;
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
