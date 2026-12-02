<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Benchmarks;

use Infocyph\Epicrypt\Certificate\CertificateInspector;
use Infocyph\Epicrypt\Certificate\Enum\OpenSslRsaBits;
use Infocyph\Epicrypt\Certificate\KeyExchange;
use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Certificate\OpenSSL\CertificateBuilder;
use Infocyph\Epicrypt\Certificate\Pkcs12;
use PhpBench\Attributes as Bench;

/**
 * PHPBench discovers and invokes this fixture through its reflection-based runner.
 * @api
 */
#[Bench\Revs(5)]
#[Bench\Iterations(3)]
#[Bench\Warmup(1)]
final class CertificateBench
{
    private string $alicePrivate = '';

    private string $bobPublic = '';

    private string $certificate = '';

    private KeyExchange $exchange;

    private string $pfx = '';

    private Pkcs12 $pkcs12;

    public function __construct()
    {
        $this->exchange = KeyExchange::sodium();
        $this->pkcs12 = new Pkcs12();
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function setUp(): void
    {
        $this->alicePrivate = KeyPairGenerator::sodium()->generate(asBase64Url: true)['private'];
        $this->bobPublic = KeyPairGenerator::sodium()->generate(asBase64Url: true)['public'];
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchHkdfKeyExchange(): void
    {
        $this->exchange->deriveKey($this->alicePrivate, $this->bobPublic, 32, 'benchmark:v1');
    }

    /** @throws \RuntimeException */
    #[Bench\BeforeMethods('setUpPki')]
    public function benchOpenSslCertificateParse(): void
    {
        if (openssl_x509_parse($this->certificate, false) === false) {
            throw new \RuntimeException('OpenSSL benchmark certificate parsing failed.');
        }
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function benchOpenSslKeyGeneration(): void
    {
        KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    #[Bench\BeforeMethods('setUpPki')]
    public function benchPhpseclibCertificateInspect(): void
    {
        new CertificateInspector()->inspect($this->certificate);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    #[Bench\BeforeMethods('setUpPki')]
    public function benchPhpseclibPfxImport(): void
    {
        $this->pkcs12->import($this->pfx, 'benchmark-password');
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function setUpPki(): void
    {
        $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
        $this->certificate = new CertificateBuilder()->selfSign(
            ['commonName' => 'benchmark.example.test'],
            $pair['private'],
            days: 30,
        );
        $this->pfx = $this->pkcs12->export($this->certificate, $pair['private'], 'benchmark-password');
    }
}
