<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate\Sodium;

use Infocyph\Epicrypt\Certificate\Contract\KeyExchangeInterface;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Internal\BinaryKey;

final class SessionKeyExchange implements KeyExchangeInterface
{
    /** @throws InvalidKeyException */
    public function clientSessionKeys(
        #[\SensitiveParameter]
        string $clientKeyPair,
        string $serverPublicKey,
    ): DirectionalSessionKeys {
        $this->validateKxInputs($clientKeyPair, $serverPublicKey);

        try {
            [$receive, $transmit] = sodium_crypto_kx_client_session_keys($clientKeyPair, $serverPublicKey);
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Sodium client session key derivation failed.', 0, $exception);
        }

        return new DirectionalSessionKeys($receive, $transmit);
    }

    /** @throws InvalidKeyException */
    #[\Override]
    public function deriveSharedSecret(
        #[\SensitiveParameter]
        string $privateKey,
        string $publicKey,
    ): string {
        return $this->derive($privateKey, $publicKey, false);
    }

    /** @throws InvalidKeyException */
    #[\Override]
    public function deriveSharedSecretFromBinaryKeys(
        #[\SensitiveParameter]
        string $privateKey,
        string $publicKey,
    ): string {
        return $this->derive($privateKey, $publicKey, true);
    }

    public function generateKeyPair(): string
    {
        return sodium_crypto_kx_keypair();
    }

    /** @throws InvalidKeyException */
    public function serverSessionKeys(
        #[\SensitiveParameter]
        string $serverKeyPair,
        string $clientPublicKey,
    ): DirectionalSessionKeys {
        $this->validateKxInputs($serverKeyPair, $clientPublicKey);

        try {
            [$receive, $transmit] = sodium_crypto_kx_server_session_keys($serverKeyPair, $clientPublicKey);
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Sodium server session key derivation failed.', 0, $exception);
        }

        return new DirectionalSessionKeys($receive, $transmit);
    }

    /** @throws InvalidKeyException */
    private function derive(
        #[\SensitiveParameter]
        string $privateKey,
        string $publicKey,
        bool $keysAreBinary,
    ): string {
        try {
            $private = BinaryKey::fixedLength($privateKey, $keysAreBinary, SODIUM_CRYPTO_BOX_SECRETKEYBYTES, 'Private key');
            $public = BinaryKey::fixedLength($publicKey, $keysAreBinary, SODIUM_CRYPTO_BOX_PUBLICKEYBYTES, 'Public key');
        } catch (InvalidKeyException $e) {
            throw new InvalidKeyException('Sodium key exchange requires valid curve25519 private/public keys.', 0, $e);
        }

        try {
            return sodium_crypto_scalarmult($private, $public);
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Sodium shared-secret derivation failed.', 0, $exception);
        }
    }

    /** @throws InvalidKeyException */
    private function validateKxInputs(#[\SensitiveParameter] string $keyPair, string $peerPublicKey): void
    {
        if (strlen($keyPair) !== SODIUM_CRYPTO_KX_KEYPAIRBYTES || strlen($peerPublicKey) !== SODIUM_CRYPTO_KX_PUBLICKEYBYTES) {
            throw new InvalidKeyException('Sodium crypto_kx requires an exact keypair and peer public key.');
        }
    }
}
