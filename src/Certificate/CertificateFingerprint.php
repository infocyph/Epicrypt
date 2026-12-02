<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate;

use Infocyph\Epicrypt\Certificate\Enum\CertificateDigest;
use Infocyph\Epicrypt\Certificate\Support\Pem;
use Infocyph\Epicrypt\Exception\ConfigurationException;

final class CertificateFingerprint
{
    /** @throws ConfigurationException */
    public function fingerprint(
        string $certificatePem,
        CertificateDigest $algorithm = CertificateDigest::SHA256,
    ): string {
        $certificate = Pem::requireCertificateResource($certificatePem);
        $digest = openssl_x509_fingerprint($certificate, $algorithm->value);
        if ($digest === false) {
            throw new ConfigurationException('Unable to calculate certificate fingerprint.');
        }

        return $digest;
    }
}
