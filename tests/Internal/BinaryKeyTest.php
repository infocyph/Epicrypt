<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Internal;

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\BinaryKey;

it('decodes secret-box keys from base64url and binary forms', function () {
    $binary = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    $encoded = Base64Url::encode($binary);

    expect(BinaryKey::fixedLength($encoded, false, SODIUM_CRYPTO_SECRETBOX_KEYBYTES))->toBe($binary);
    expect(BinaryKey::fixedLength($binary, true, SODIUM_CRYPTO_SECRETBOX_KEYBYTES))->toBe($binary);
});

it('rejects invalid key lengths through typed helpers', function () {
    expect(fn () => BinaryKey::fixedLength('short', true, SODIUM_CRYPTO_AUTH_KEYBYTES, 'MAC key'))->toThrow(InvalidKeyException::class);
    expect(fn () => BinaryKey::fixedLength('short', true, SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, 'AEAD key'))
        ->toThrow(InvalidKeyException::class);
});

it('rejects oversized and noncanonical encoded fixed-length keys', function () {
    foreach ([16, 32, 64] as $length) {
        $key = random_bytes($length);
        $encoded = Base64Url::encode($key);
        expect(BinaryKey::fixedLength($encoded, false, $length))->toBe($key)
            ->and(fn () => BinaryKey::fixedLength($encoded . '=', false, $length))->toThrow(InvalidKeyException::class)
            ->and(fn () => BinaryKey::fixedLength(str_repeat('A', 1_048_576), false, $length))->toThrow(InvalidKeyException::class);
    }
});

it('enforces canonical unpadded Base64URL for every possible tail sextet', function () {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    for ($index = 0; $index < 64; $index++) {
        foreach ([2, 3, 4] as $width) {
            $encoded = str_repeat('A', $width - 1) . $alphabet[$index];
            $canonical = match ($width) {
                2 => ($index & 15) === 0,
                3 => ($index & 3) === 0,
                default => true,
            };
            if ($canonical) {
                expect(Base64Url::decode($encoded))->toBe(sodium_base642bin($encoded, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING));
            } else {
                expect(fn () => Base64Url::decode($encoded))->toThrow(ConfigurationException::class);
            }
        }
    }
    foreach (['', 'A', 'AAAAA', 'AA=', 'AA==', 'A+', 'A/', "AA\n", "AA\0", ' AA'] as $invalid) {
        expect(fn () => Base64Url::decode($invalid))->toThrow(ConfigurationException::class);
    }
});

it('roundtrips canonical Base64URL across binary and large payload boundaries', function () {
    foreach ([1, 2, 3, 31, 32, 33, 255, 256, 257, 65_537] as $length) {
        $binary = random_bytes($length);
        $encoded = sodium_bin2base64($binary, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        expect(Base64Url::encode($binary))->toBe($encoded)
            ->and(Base64Url::decode($encoded))->toBe($binary);
    }
    expect(Base64Url::encode(''))->toBe('');
});
