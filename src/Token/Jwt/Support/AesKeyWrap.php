<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\InvalidTokenException;
use phpseclib4\Crypt\AES;
use Throwable;

/** @internal RFC 3394 AES-256 key wrap, using native wrap where supported. */
final class AesKeyWrap
{
    private const string IV = "\xA6\xA6\xA6\xA6\xA6\xA6\xA6\xA6";

    /** @throws InvalidTokenException */
    public function unwrap(#[\SensitiveParameter] string $keyEncryptionKey, #[\SensitiveParameter] string $wrapped): string
    {
        $this->validate($keyEncryptionKey, $wrapped, true);
        if (OPENSSL_VERSION_NUMBER >= 0x30000000) {
            $key = openssl_decrypt($wrapped, 'id-aes256-wrap', $keyEncryptionKey, OPENSSL_RAW_DATA, self::IV);
            if (!is_string($key) || strlen($key) !== strlen($wrapped) - 8) {
                throw new InvalidTokenException('JWE AES key unwrap integrity check failed.');
            }

            return $key;
        }

        // OpenSSL 1.1 requires a wrap-enable flag that PHP does not expose.
        $cipher = $this->blockCipher($keyEncryptionKey);
        $a = substr($wrapped, 0, 8);
        $blocks = str_split(substr($wrapped, 8), 8);
        $count = count($blocks);
        for ($round = 5; $round >= 0; $round--) {
            for ($index = $count - 1; $index >= 0; $index--) {
                $decrypted = $this->decryptBlock($cipher, ($a ^ $this->counter(($count * $round) + $index + 1)) . $blocks[$index]);
                $a = substr($decrypted, 0, 8);
                $blocks[$index] = substr($decrypted, 8, 8);
            }
        }
        if (!hash_equals(self::IV, $a)) {
            throw new InvalidTokenException('JWE AES key unwrap integrity check failed.');
        }

        return implode('', $blocks);
    }

    /** @throws InvalidTokenException */
    public function wrap(#[\SensitiveParameter] string $keyEncryptionKey, #[\SensitiveParameter] string $key): string
    {
        $this->validate($keyEncryptionKey, $key, false);
        if (OPENSSL_VERSION_NUMBER >= 0x30000000) {
            $wrapped = openssl_encrypt($key, 'id-aes256-wrap', $keyEncryptionKey, OPENSSL_RAW_DATA, self::IV);
            if (!is_string($wrapped) || strlen($wrapped) !== strlen($key) + 8) {
                throw new InvalidTokenException('JWE AES key wrap failed.');
            }

            return $wrapped;
        }

        $cipher = $this->blockCipher($keyEncryptionKey);
        $blocks = str_split($key, 8);
        $a = self::IV;
        $count = count($blocks);
        for ($round = 0; $round < 6; $round++) {
            for ($index = 0; $index < $count; $index++) {
                $encrypted = $this->encryptBlock($cipher, $a . $blocks[$index]);
                $a = substr($encrypted, 0, 8) ^ $this->counter(($count * $round) + $index + 1);
                $blocks[$index] = substr($encrypted, 8, 8);
            }
        }

        return $a . implode('', $blocks);
    }

    /** @throws InvalidTokenException */
    private function blockCipher(#[\SensitiveParameter] string $key): AES
    {
        try {
            // RFC 3394 uses AES on individual 128-bit blocks, not ECB message encryption.
            $cipher = new AES('ecb');
            $cipher->disablePadding();
            $cipher->setKey($key);

            return $cipher;
        } catch (Throwable $exception) {
            throw new InvalidTokenException('JWE AES key-wrap initialization failed.', 0, $exception);
        }
    }

    private function counter(int $value): string
    {
        return pack('N2', 0, $value);
    }

    /** @throws InvalidTokenException */
    private function decryptBlock(AES $cipher, #[\SensitiveParameter] string $block): string
    {
        try {
            $result = $cipher->decrypt($block);
        } catch (Throwable $exception) {
            throw new InvalidTokenException('JWE AES key unwrap failed.', 0, $exception);
        }
        if (strlen($result) !== 16) {
            throw new InvalidTokenException('JWE AES key unwrap failed.');
        }

        return $result;
    }

    /** @throws InvalidTokenException */
    private function encryptBlock(AES $cipher, #[\SensitiveParameter] string $block): string
    {
        try {
            $result = $cipher->encrypt($block);
        } catch (Throwable $exception) {
            throw new InvalidTokenException('JWE AES key wrap failed.', 0, $exception);
        }
        if (strlen($result) !== 16) {
            throw new InvalidTokenException('JWE AES key wrap failed.');
        }

        return $result;
    }

    /** @throws InvalidTokenException */
    private function validate(
        #[\SensitiveParameter]
        string $keyEncryptionKey,
        #[\SensitiveParameter]
        string $value,
        bool $wrapped,
    ): void {
        $minimum = $wrapped ? 24 : 16;
        if (strlen($keyEncryptionKey) !== 32 || strlen($value) < $minimum || strlen($value) % 8 !== 0) {
            throw new InvalidTokenException('JWE AES key-wrap input has an invalid size.');
        }
    }
}
