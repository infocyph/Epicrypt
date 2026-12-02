<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate\OpenSSL;

use Infocyph\Epicrypt\Certificate\Support\Pem;
use Infocyph\Epicrypt\Exception\ConfigurationException;

final class CertificateParser
{
    /**
     * @return array<string, mixed>
     * @throws ConfigurationException
     */
    public function parse(string $certificatePem): array
    {
        $parsed = openssl_x509_parse(Pem::requireCertificateResource($certificatePem), false);
        if (!is_array($parsed)) {
            throw new ConfigurationException('Certificate parsing failed.');
        }

        $normalized = [];
        foreach ($parsed as $key => $value) {
            if (!is_string($key)) {
                continue;
            }
            $normalized[$key] = $value;
        }

        return $normalized;
    }
}
