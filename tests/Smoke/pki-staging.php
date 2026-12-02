<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Smoke;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use Infocyph\Epicrypt\Certificate\CertificateChainVerifier;
use Infocyph\Epicrypt\Certificate\CertificateOptions;
use Infocyph\Epicrypt\Certificate\Enum\CertificatePurpose;
use Infocyph\Epicrypt\Certificate\OpenSSL\Support\OpenSslExtensionConfig;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use RuntimeException;

/** @throws RuntimeException */
function pkiReadFixture(string $name): string
{
    $pem = file_get_contents($name);
    if ($pem === false || $pem === '') {
        throw new RuntimeException('Unable to read PKI fixture.');
    }

    return $pem;
}

$root = pkiReadFixture('root.pem');
$leaf = pkiReadFixture('leaf.pem');
$verifier = new CertificateChainVerifier();
$mode = $argv[1] ?? '';
if ($mode === 'staging') {
    $intermediates = [pkiReadFixture('intermediate1.pem'), pkiReadFixture('intermediate2.pem'), pkiReadFixture('intermediate3.pem')];
    if (strlen($root) > 2048 || strlen(implode('', $intermediates)) <= 2048) {
        throw new RuntimeException('PKI file-size fault injection fixture is invalid.');
    }
    try {
        $verifier->verify($leaf, [$root], CertificatePurpose::SSL_SERVER, $intermediates);
        throw new RuntimeException('Partial intermediate bundle write was accepted.');
    } catch (ConfigurationException $exception) {
        if ($exception->getMessage() !== 'Unable to write certificate chain staging file.') {
            throw $exception;
        }
    }
    try {
        $config = OpenSslExtensionConfig::createTempConfig(new CertificateOptions(sanDns: array_fill(0, 128, 'large.example.test')));
        unlink($config);
        throw new RuntimeException('Partial OpenSSL extension config write was accepted.');
    } catch (ConfigurationException $exception) {
        if ($exception->getMessage() !== 'Unable to write OpenSSL extension config.') {
            throw $exception;
        }
    }
    fwrite(STDOUT, "Intermediate and extension-config staging failures rejected.\n");
} elseif ($mode === 'verify') {
    if (!$verifier->verify($leaf, [$root]) || $verifier->verify(pkiReadFixture('expired.pem'), [$root])) {
        throw new RuntimeException('PKI positive or expired chain control failed.');
    }
    if (preg_match('/-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----/', $leaf, $matches) !== 1) {
        throw new RuntimeException('Unable to decode leaf fixture.');
    }
    $der = base64_decode($matches[1], true);
    if ($der === false || $der === '') {
        throw new RuntimeException('Unable to decode leaf DER.');
    }
    $tampered = substr($der, 0, -1) . (substr($der, -1) ^ "\x01");
    $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($tampered), 64, "\n") . "-----END CERTIFICATE-----\n";
    if ($verifier->verify($pem, [$root])) {
        throw new RuntimeException('Tampered certificate signature was accepted.');
    }
    fwrite(STDOUT, "Valid, expired and tampered chain controls passed.\n");
} else {
    throw new RuntimeException('Unknown PKI fixture mode.');
}
