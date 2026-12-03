<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Benchmarks;

use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Crypto\AeadCipher;
use Infocyph\Epicrypt\Crypto\Enum\AeadAlgorithm;
use Infocyph\Epicrypt\Crypto\Mac;
use Infocyph\Epicrypt\Crypto\SecretBoxCipher;
use Infocyph\Epicrypt\Crypto\Signature;
use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
use PhpBench\Attributes as Bench;

/**
 * PHPBench discovers and invokes this fixture through its reflection-based runner.
 * @api
 */
#[Bench\Revs(100)]
#[Bench\Iterations(5)]
#[Bench\Warmup(1)]
final class CryptoBench
{
    /** @var array<string, AeadCipher> */
    private array $aeadCiphers = [];

    private Mac $mac;

    private SecretBoxCipher $secretBoxCipher;

    private Signature $signature;

    /**
     * @var array<string, string>
     */
    private array $state = [];

    public function __construct()
    {
        $this->secretBoxCipher = new SecretBoxCipher();
        $this->mac = new Mac();
        $this->signature = new Signature();
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\CryptoException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidNonceException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\SignatureException
     * @throws \InvalidArgumentException
     */
    public function setUp(): void
    {
        $keyGenerator = new KeyMaterialGenerator();
        $plaintext = str_repeat('epicrypt-benchmark-payload-', 4);
        $this->state['plaintext'] = $plaintext;

        foreach (AeadAlgorithm::cases() as $algorithm) {
            if (!$algorithm->isAvailable()) {
                continue;
            }
            $this->aeadCiphers[$algorithm->value] = new AeadCipher($algorithm);
            $this->state['aeadKey:' . $algorithm->value] = $keyGenerator->forAead($algorithm);
            $this->state['aeadCiphertext:' . $algorithm->value] = $this->aeadCiphers[$algorithm->value]->encrypt(
                $plaintext,
                $this->state['aeadKey:' . $algorithm->value],
                'bench-aad',
            );
        }

        $this->state['secretBoxKey'] = $keyGenerator->generate(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
        $this->state['secretBoxCiphertext'] = $this->secretBoxCipher->encrypt($plaintext, $this->state['secretBoxKey']);

        $this->state['macKey'] = $this->mac->generateKey();
        $this->state['macValue'] = $this->mac->generate($plaintext, $this->state['macKey']);

        $keyPair = KeyPairGenerator::sodiumSign()->generate(asBase64Url: true);
        $this->state['signPrivateKey'] = $keyPair['private'];
        $this->state['signPublicKey'] = $keyPair['public'];
        $this->state['detachedSignature'] = $this->signature->sign($plaintext, $this->state['signPrivateKey']);
    }

    /** @return iterable<string, array{algorithm: string}> */
    public function aeadAlgorithms(): iterable
    {
        foreach (AeadAlgorithm::cases() as $algorithm) {
            if ($algorithm->isAvailable()) {
                yield $algorithm->value => ['algorithm' => $algorithm->value];
            }
        }
    }

    /**
     * @param array{algorithm: string} $params
     * @throws \Infocyph\Epicrypt\Exception\Crypto\CryptoException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    #[Bench\BeforeMethods('setUp')]
    #[Bench\ParamProviders('aeadAlgorithms')]
    public function benchAeadDecrypt(array $params): void
    {
        $algorithm = $params['algorithm'];
        $this->aeadCiphers[$algorithm]->decrypt(
            $this->state['aeadCiphertext:' . $algorithm],
            $this->state['aeadKey:' . $algorithm],
            'bench-aad',
        );
    }

    /**
     * @param array{algorithm: string} $params
     * @throws \Infocyph\Epicrypt\Exception\Crypto\CryptoException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidNonceException
     * @throws \InvalidArgumentException
     */
    #[Bench\BeforeMethods('setUp')]
    #[Bench\ParamProviders('aeadAlgorithms')]
    public function benchAeadEncrypt(array $params): void
    {
        $algorithm = $params['algorithm'];
        $this->aeadCiphers[$algorithm]->encrypt(
            $this->state['plaintext'],
            $this->state['aeadKey:' . $algorithm],
            'bench-aad',
        );
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\SignatureException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchDetachedSignatureSign(): void
    {
        $this->signature->sign($this->state['plaintext'], $this->state['signPrivateKey']);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\SignatureException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchDetachedSignatureVerify(): void
    {
        $this->signature->verify($this->state['plaintext'], $this->state['detachedSignature'], $this->state['signPublicKey']);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchMacGenerate(): void
    {
        $this->mac->generate($this->state['plaintext'], $this->state['macKey']);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchMacVerify(): void
    {
        $this->mac->verify($this->state['plaintext'], $this->state['macValue'], $this->state['macKey']);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchSecretBoxDecrypt(): void
    {
        $this->secretBoxCipher->decrypt($this->state['secretBoxCiphertext'], $this->state['secretBoxKey']);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidNonceException
     * @throws \InvalidArgumentException
     */
    #[Bench\BeforeMethods('setUp')]
    public function benchSecretBoxEncrypt(): void
    {
        $this->secretBoxCipher->encrypt($this->state['plaintext'], $this->state['secretBoxKey']);
    }
}
