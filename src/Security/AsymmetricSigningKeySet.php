<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Security;

use Infocyph\Epicrypt\Exception\SigningKeyReadinessException;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Jwks;
use phpseclib4\Crypt\PublicKeyLoader;
use Throwable;

final readonly class AsymmetricSigningKeySet
{
    private const int MAX_ISSUER_BYTES = 2048;

    private KeyMetadata $activeMetadata;

    /** @var array{keys: list<array<string, mixed>>} */
    private array $jwks;

    /** @throws SigningKeyReadinessException */
    public function __construct(
        public string $issuer,
        public string $activeKeyId,
        #[\SensitiveParameter]
        private string $privateKey,
        #[\SensitiveParameter]
        private KeyRing $publicKeys,
        public AsymmetricJwtAlgorithm $algorithm,
        #[\SensitiveParameter]
        private ?string $privateKeyPassphrase = null,
        public KeyPurpose $purpose = KeyPurpose::JWT_SIGNING,
    ) {
        $issuerLength = strlen($this->issuer);
        if ($issuerLength < 1
            || $issuerLength > self::MAX_ISSUER_BYTES
            || preg_match('/[\x00-\x1F\x7F]/', $this->issuer) === 1) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::INVALID_ISSUER);
        }
        if (preg_match('/\A[A-Za-z0-9_-]{1,128}\z/D', $this->activeKeyId) !== 1) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::INVALID_KEY_ID);
        }

        $active = $this->eligibleActiveKey();

        if ($this->algorithm->isEdDsa()) {
            $this->assertEdDsaPair($active);
        } else {
            $this->assertPemPair($active);
        }

        $this->activeMetadata = $active->metadata();
        $this->jwks = $this->exportJwks();
    }

    public function activeMetadata(): KeyMetadata
    {
        return $this->activeMetadata;
    }

    /** @return array{keys: list<array<string, mixed>>} */
    public function jwks(): array
    {
        return $this->jwks;
    }

    /** @throws SigningKeyReadinessException */
    public function privateKey(): string
    {
        $this->eligibleActiveKey();

        return $this->privateKey;
    }

    public function privateKeyPassphrase(): ?string
    {
        return $this->privateKeyPassphrase;
    }

    public function publicKeys(): KeyRing
    {
        return $this->publicKeys;
    }

    /** @throws SigningKeyReadinessException */
    private function assertEdDsaPair(KeyRingEntry $active): void
    {
        if ($this->privateKeyPassphrase !== null && $this->privateKeyPassphrase !== '') {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PRIVATE_KEY_INVALID);
        }
        if (strlen($this->privateKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PRIVATE_KEY_INVALID);
        }

        try {
            new Jwks()->exportOkpPublicKey(
                $active->key,
                $active->id,
                $this->algorithm->value,
                'Ed25519',
            );
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PUBLIC_KEY_SET_INVALID);
        }

        $pair = sodium_crypto_sign_seed_keypair(substr($this->privateKey, 0, SODIUM_CRYPTO_SIGN_SEEDBYTES));
        if (!hash_equals($this->privateKey, sodium_crypto_sign_secretkey($pair))
            || !hash_equals($active->key, sodium_crypto_sign_publickey($pair))) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::KEY_PAIR_MISMATCH);
        }
    }

    /** @throws SigningKeyReadinessException */
    private function assertPemPair(KeyRingEntry $active): void
    {
        $jwks = new Jwks();

        try {
            $activeJwk = $jwks->exportPublicKeyToJwk($active->key, $active->id, $this->algorithm);
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PUBLIC_KEY_SET_INVALID);
        }

        try {
            $private = PublicKeyLoader::loadPrivateKey($this->privateKey, $this->privateKeyPassphrase);
            $derivedPublic = $private->getPublicKey()->toString('PKCS8');
            $derivedJwk = $jwks->exportPublicKeyToJwk($derivedPublic, $active->id, $this->algorithm);
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PRIVATE_KEY_INVALID);
        }

        try {
            $matches = hash_equals($jwks->thumbprint($activeJwk), $jwks->thumbprint($derivedJwk));
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PUBLIC_KEY_SET_INVALID);
        }
        if (!$matches) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::KEY_PAIR_MISMATCH);
        }
    }

    /** @throws SigningKeyReadinessException */
    private function eligibleActiveKey(): KeyRingEntry
    {
        try {
            $active = $this->publicKeys->activeForWrite(
                $this->purpose,
                $this->algorithm->value,
                $this->issuer,
            );
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::ACTIVE_KEY_NOT_ELIGIBLE);
        }
        if (!hash_equals($this->activeKeyId, $active->id)) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::ACTIVE_KEY_ID_MISMATCH);
        }

        return $active;
    }

    /**
     * @return array{keys: list<array<string, mixed>>}
     * @throws SigningKeyReadinessException
     */
    private function exportJwks(): array
    {
        $jwks = new Jwks();
        $keys = [];

        try {
            foreach ($this->publicKeys->readCandidates(
                $this->purpose,
                $this->algorithm->value,
                $this->issuer,
            ) as $entry) {
                $keys[] = $this->algorithm->isEdDsa()
                    ? $jwks->exportOkpPublicKey(
                        $entry->key,
                        $entry->id,
                        $this->algorithm->value,
                        'Ed25519',
                    )
                    : $jwks->exportPublicKeyToJwk($entry->key, $entry->id, $this->algorithm);
            }

            return ['keys' => $keys];
        } catch (SigningKeyReadinessException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new SigningKeyReadinessException(SigningKeyReadinessFailureReason::PUBLIC_KEY_SET_INVALID);
        }
    }
}
