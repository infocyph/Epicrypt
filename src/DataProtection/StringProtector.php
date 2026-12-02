<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\DataProtection;

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Crypto\DecryptionException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\Clock\SystemClock;
use Infocyph\Epicrypt\Security\KeyPurpose;
use Infocyph\Epicrypt\Security\KeyRing;
use Infocyph\Epicrypt\Security\KeyStatus;
use Psr\Clock\ClockInterface;

final readonly class StringProtector
{
    private const string DOMAIN = 'string';

    /** @throws ConfigurationException */
    public function __construct(
        private ClockInterface $clock = new SystemClock(),
        private ProtectionAlgorithm $algorithm = ProtectionAlgorithm::XCHACHA20_POLY1305,
    ) {
        if (!$this->algorithm->isAvailable()) {
            throw new ConfigurationException(sprintf(
                'Protection algorithm "%s" is not available on this platform.',
                $this->algorithm->value,
            ));
        }
    }

    /** @throws ConfigurationException */
    public static function create(
        ProtectionAlgorithm $algorithm = ProtectionAlgorithm::XCHACHA20_POLY1305,
    ): self {
        return new self(algorithm: $algorithm);
    }

    /**
     * @throws ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function protect(
        #[\SensitiveParameter]
        string $plaintext,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): string {
        return $this->protectResult($plaintext, $key, $options)->value;
    }

    /**
     * @throws ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function protectResult(
        #[\SensitiveParameter]
        string $plaintext,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): ProtectionResult {
        return $this->protectWithBinaryKeyResult($plaintext, Base64Url::decode($key), $options);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function protectWithBinaryKey(
        #[\SensitiveParameter]
        string $plaintext,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): string {
        return $this->protectWithBinaryKeyResult($plaintext, $key, $options)->value;
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function protectWithBinaryKeyResult(
        #[\SensitiveParameter]
        string $plaintext,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): ProtectionResult {
        return ProtectedPayload::encrypt(
            $plaintext,
            $key,
            self::DOMAIN,
            $options,
            $this->clock->now()->getTimestamp(),
            $this->algorithm,
        );
    }

    /**
     * @throws ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function protectWithKeyRing(
        #[\SensitiveParameter]
        string $plaintext,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
    ): string {
        $entry = $keyRing->activeForWrite(KeyPurpose::DATA_PROTECTION, $this->algorithm->value);

        return $this->protect(
            $plaintext,
            $entry->key,
            new ProtectionOptions(
                $options->purpose,
                $options->additionalAuthenticatedData,
                $entry->id,
            ),
        );
    }

    /**
     * @throws ConfigurationException
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function unprotect(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): string {
        return $this->unprotectResult($payload, $key, $options)->value;
    }

    /**
     * @throws ConfigurationException
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function unprotectResult(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): ProtectionResult {
        return $this->unprotectWithBinaryKeyResult($payload, Base64Url::decode($key), $options);
    }

    /**
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function unprotectWithBinaryKey(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): string {
        return $this->unprotectWithBinaryKeyResult($payload, $key, $options)->value;
    }

    /**
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function unprotectWithBinaryKeyResult(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
    ): ProtectionResult {
        return ProtectedPayload::decrypt($payload, $key, self::DOMAIN, $options, $this->algorithm);
    }

    /**
     * @throws ConfigurationException
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \JsonException
     */
    public function unprotectWithKeyRing(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
    ): ProtectionResult {
        $keyId = ProtectedPayload::keyId($payload, self::DOMAIN, $options, $this->algorithm);
        if ($keyId === null) {
            throw new DecryptionException('Protected payload key id is required for KeyRing decryption.');
        }

        $entry = $keyRing->resolveForRead(
            $keyId,
            KeyPurpose::DATA_PROTECTION,
            $this->algorithm->value,
        );
        if ($entry === null) {
            throw new DecryptionException('Protected payload key id is not eligible for decryption.');
        }
        $result = $this->unprotectResult($payload, $entry->key, $options);

        return new ProtectionResult(
            $result->value,
            $result->domain,
            $result->purpose,
            $result->createdAt,
            $entry->id,
            $entry->status === KeyStatus::FALLBACK,
        );
    }
}
