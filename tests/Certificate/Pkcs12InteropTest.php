<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Certificate\CertificateKeyMatcher;
use Infocyph\Epicrypt\Certificate\CertificateOptions;
use Infocyph\Epicrypt\Certificate\Enum\KeyUsage;
use Infocyph\Epicrypt\Certificate\Enum\OpenSslRsaBits;
use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Certificate\OpenSSL\CertificateBuilder;
use Infocyph\Epicrypt\Certificate\Pkcs12;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\File\ASN1\Types\OctetString;
use phpseclib4\File\PFX;

/**
 * @return array{array{private: string, public: string}, string}
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 */
function pfxFixture(string $commonName = 'pfx.example.test', ?CertificateOptions $options = null): array
{
    $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $certificate = new CertificateBuilder()->selfSign(
        ['commonName' => $commonName],
        $pair['private'],
        options: $options ?? new CertificateOptions(days: 30),
    );

    return [$pair, $certificate];
}

it('round trips phpseclib PFX and remains readable by OpenSSL', function () {
    [$pair, $certificate] = pfxFixture();
    [, $caCertificate] = pfxFixture(
        'pfx-ca.example.test',
        new CertificateOptions(
            days: 30,
            keyUsage: [KeyUsage::KEY_CERT_SIGN, KeyUsage::CRL_SIGN],
            isCa: true,
        ),
    );
    $pkcs12 = new Pkcs12();
    $bundle = $pkcs12->export(
        $certificate,
        $pair['private'],
        'pfx-password',
        friendlyName: 'epicrypt-pfx',
        caCertificatesPem: [$caCertificate],
    );
    $imported = $pkcs12->import($bundle, 'pfx-password');

    expect(new CertificateKeyMatcher()->privateKeyMatches($imported['certificate'], $imported['private_key']))
        ->toBeTrue()
        ->and($imported['ca_certificates'])->toHaveCount(1)
        ->and($imported['friendly_names'])->toContain('epicrypt-pfx');

    $openssl = [];
    expect(openssl_pkcs12_read($bundle, $openssl, 'pfx-password'))->toBeTrue()
        ->and($openssl)->toHaveKeys(['cert', 'pkey']);
});

it('imports OpenSSL generated PKCS12 containers', function (string $password) {
    [$pair, $certificate] = pfxFixture('openssl-pfx.example.test');
    $resource = openssl_x509_read($certificate);
    $private = openssl_pkey_get_private($pair['private']);
    if ($resource === false || $private === false) {
        throw new RuntimeException('Unable to load native PKCS12 fixture inputs.');
    }

    $bundle = '';
    expect(openssl_pkcs12_export(
        $resource,
        $bundle,
        $private,
        $password,
        ['friendly_name' => 'openssl-interoperability'],
    ))->toBeTrue();

    if ($bundle === '') {
        throw new RuntimeException('Native PKCS12 export did not produce a container.');
    }
    /** @var string $bundle Native output after successful export. */
    $imported = new Pkcs12()->import($bundle, $password);
    expect(new CertificateKeyMatcher()->privateKeyMatches($imported['certificate'], $imported['private_key']))
        ->toBeTrue();
})->with(['interop-password', '']);

it('rejects PKCS12 containers with tampered password integrity', function (string $field) {
    [$pair, $certificate] = pfxFixture('integrity-pfx.example.test');
    $pkcs12 = new Pkcs12();
    $bundle = $pkcs12->export($certificate, $pair['private'], 'integrity-password', friendlyName: 'original-name');
    $parsed = PFX::load($bundle, 'integrity-password');
    $macData = $parsed->pfx['macData'];
    if (!$macData instanceof Constructed) {
        throw new RuntimeException('PKCS12 integrity fixture has no MAC data.');
    }
    $mac = $macData['mac'];
    if (!$mac instanceof Constructed) {
        throw new RuntimeException('PKCS12 integrity fixture has no MAC.');
    }
    $digest = $mac['digest'];
    $salt = $macData['macSalt'];
    if (!$digest instanceof OctetString || !$salt instanceof OctetString) {
        throw new RuntimeException('PKCS12 integrity fixture has invalid MAC fields.');
    }
    $offset = match ($field) {
        'digest' => strpos($bundle, (string) $digest),
        'salt' => strpos($bundle, (string) $salt),
        'friendly name' => strpos($bundle, "\0o\0r\0i\0g\0i\0n\0a\0l"),
        // OpenSSL places the MAC iteration count last, outside the encrypted bags.
        'iterations' => strlen($bundle) - 1,
        default => throw new InvalidArgumentException('Unknown PKCS12 integrity fixture field.'),
    };
    if ($offset === false) {
        throw new RuntimeException('PKCS12 integrity fixture field was not found.');
    }

    $bundle[$offset] = chr(ord($bundle[$offset]) ^ 1);
    $native = [];
    expect(openssl_pkcs12_read($bundle, $native, 'integrity-password'))->toBeFalse()
        ->and(fn () => $pkcs12->import($bundle, 'integrity-password'))
        ->toThrow(ConfigurationException::class, 'PKCS#12 integrity verification failed.');
})->with(['digest', 'salt', 'iterations', 'friendly name']);

it('rejects PKCS12 containers whose password integrity protection was removed', function () {
    [$pair, $certificate] = pfxFixture('unsigned-pfx.example.test');
    $pkcs12 = new Pkcs12();
    $bundle = $pkcs12->export($certificate, $pair['private'], 'integrity-password');
    $document = ASN1::map(ASN1::decodeBER($bundle), Maps\PFX::MAP);
    if (!$document instanceof Constructed) {
        throw new RuntimeException('PKCS12 integrity fixture is not a sequence.');
    }
    unset($document['macData']);
    $unsigned = ASN1::encodeDER($document, Maps\PFX::MAP);
    $native = [];

    expect(openssl_pkcs12_read($unsigned, $native, 'integrity-password'))->toBeTrue()
        ->and(fn () => $pkcs12->import($unsigned, 'integrity-password'))
        ->toThrow(ConfigurationException::class, 'PKCS#12 requires password integrity protection.');
});

it('rejects wrong passwords mismatched keys and bounded inputs', function () {
    [$pair, $certificate] = pfxFixture();
    [$otherPair] = pfxFixture('other.example.test');
    $pkcs12 = new Pkcs12();
    $bundle = $pkcs12->export($certificate, $pair['private'], 'correct-password');

    expect(fn () => $pkcs12->import($bundle, 'wrong-password'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export($certificate, $otherPair['private'], 'password'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->import(str_repeat('x', 16_777_217), 'password'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export($certificate . $certificate, $pair['private'], 'password'))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export($certificate, $pair['private'], 'password', caCertificatesPem: [$certificate . $certificate]))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export($certificate, $pair['private'], str_repeat('p', 1025)))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export($certificate, $pair['private'], 'password', friendlyName: "bad\nname"))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $pkcs12->export(
            $certificate,
            $pair['private'],
            'password',
            caCertificatesPem: array_fill(0, 64, $certificate),
        ))->toThrow(ConfigurationException::class);
});
