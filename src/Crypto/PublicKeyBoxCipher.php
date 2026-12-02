<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Crypto;

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Crypto\DecryptionException;
use Infocyph\Epicrypt\Exception\Crypto\EncryptionException;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\BinaryKey;
use Infocyph\Epicrypt\Internal\Enum\EncryptedPayloadVersion;
use Infocyph\Epicrypt\Internal\VersionedPayload;

final class PublicKeyBoxCipher
{
    /** @throws DecryptionException */
    public function decrypt(
        string $ciphertext,
        string $senderPublicKey,
        #[\SensitiveParameter]
        string $recipientPrivateKey,
    ): string {
        try {
            return $this->decryptWithBinaryKeys(
                $ciphertext,
                Base64Url::decode($senderPublicKey),
                Base64Url::decode($recipientPrivateKey),
            );
        } catch (DecryptionException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new DecryptionException('Public key-box decryption key material is invalid.', 0, $exception);
        }
    }

    /** @throws DecryptionException */
    public function decryptWithBinaryKeys(
        string $ciphertext,
        string $senderPublicKey,
        #[\SensitiveParameter]
        string $recipientPrivateKey,
    ): string {
        try {
            [$senderPublic, $recipientPrivate] = $this->resolveBoxKeyPair(
                $senderPublicKey,
                $recipientPrivateKey,
            );
        } catch (InvalidKeyException $e) {
            throw new DecryptionException('Public key-box decryption key material is invalid.', 0, $e);
        }

        $parsedPayload = VersionedPayload::parse($ciphertext, EncryptedPayloadVersion::V2->value, 2);
        if ($parsedPayload === null) {
            throw new DecryptionException('Invalid ciphertext format.');
        }

        try {
            $nonce = Base64Url::decode($parsedPayload->parts[0]);
            $encrypted = Base64Url::decode($parsedPayload->parts[1]);
            if (strlen($nonce) !== SODIUM_CRYPTO_BOX_NONCEBYTES
                || strlen($encrypted) < SODIUM_CRYPTO_BOX_MACBYTES) {
                throw new DecryptionException('Invalid public key-box payload lengths.');
            }
            $plaintext = sodium_crypto_box_open(
                $encrypted,
                $nonce,
                sodium_crypto_box_keypair_from_secretkey_and_publickey($recipientPrivate, $senderPublic),
            );
        } catch (ConfigurationException|\SodiumException $exception) {
            throw new DecryptionException('Invalid public key-box payload or key material.', 0, $exception);
        }

        if (!is_string($plaintext)) {
            throw new DecryptionException('Public key-box decryption failed.');
        }

        return $plaintext;
    }

    /** @throws EncryptionException */
    public function encrypt(
        #[\SensitiveParameter]
        string $plaintext,
        string $recipientPublicKey,
        #[\SensitiveParameter]
        string $senderPrivateKey,
    ): string {
        try {
            return $this->encryptWithBinaryKeys(
                $plaintext,
                Base64Url::decode($recipientPublicKey),
                Base64Url::decode($senderPrivateKey),
            );
        } catch (EncryptionException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new EncryptionException('Public key-box encryption key material is invalid.', 0, $exception);
        }
    }

    /** @throws EncryptionException */
    public function encryptWithBinaryKeys(
        #[\SensitiveParameter]
        string $plaintext,
        string $recipientPublicKey,
        #[\SensitiveParameter]
        string $senderPrivateKey,
    ): string {
        try {
            [$recipientPublic, $senderPrivate] = $this->resolveBoxKeyPair(
                $recipientPublicKey,
                $senderPrivateKey,
            );
        } catch (InvalidKeyException $e) {
            throw new EncryptionException('Public key-box encryption key material is invalid.', 0, $e);
        }
        $nonce = random_bytes(SODIUM_CRYPTO_BOX_NONCEBYTES);

        try {
            $ciphertext = sodium_crypto_box(
                $plaintext,
                $nonce,
                sodium_crypto_box_keypair_from_secretkey_and_publickey($senderPrivate, $recipientPublic),
            );
        } catch (\SodiumException $exception) {
            throw new EncryptionException('Public key-box encryption failed.', 0, $exception);
        }

        return VersionedPayload::encode(
            EncryptedPayloadVersion::V2->value,
            Base64Url::encode($nonce),
            Base64Url::encode($ciphertext),
        );
    }

    /**
     * @return array{string, string}
     * @throws InvalidKeyException
     */
    private function resolveBoxKeyPair(
        string $publicKey,
        #[\SensitiveParameter]
        string $secretKey,
    ): array {
        return [
            BinaryKey::fixedLength($publicKey, true, SODIUM_CRYPTO_BOX_PUBLICKEYBYTES, 'Public key'),
            BinaryKey::fixedLength($secretKey, true, SODIUM_CRYPTO_BOX_SECRETKEYBYTES, 'Private key'),
        ];
    }
}
