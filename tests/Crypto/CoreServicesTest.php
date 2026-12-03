<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Crypto\AeadCipher;
use Infocyph\Epicrypt\Crypto\Mac;
use Infocyph\Epicrypt\Crypto\Ristretto255;
use Infocyph\Epicrypt\Crypto\SecretBoxCipher;
use Infocyph\Epicrypt\Crypto\Signature;
use Infocyph\Epicrypt\Exception\Crypto\DecryptionException;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Exception\Crypto\SignatureException;
use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;

it('encrypts and decrypts with AEAD services', function () {
    $key = (new KeyMaterialGenerator)->generate(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);

    $cipher = new AeadCipher;

    $ciphertext = $cipher->encrypt('epicrypt-aead', $key, 'meta');
    $segments = explode('.', $ciphertext);
    $plaintext = $cipher->decrypt($ciphertext, $key, 'meta');

    expect($ciphertext)->toStartWith('epc2.');
    expect($segments)->toHaveCount(4);
    expect($segments[1])->toBe('xchacha20-poly1305-ietf');
    expect($plaintext)->toBe('epicrypt-aead');
});

it('rejects tampered aead payload algorithm identifiers', function () {
    $key = (new KeyMaterialGenerator)->generate(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
    $cipher = new AeadCipher;
    $ciphertext = $cipher->encrypt('epicrypt-aead', $key, 'meta');
    $segments = explode('.', $ciphertext);
    $segments[1] = 'unknown-algorithm';
    $tamperedCiphertext = implode('.', $segments);

    expect(fn () => $cipher->decrypt($tamperedCiphertext, $key, 'meta'))
        ->toThrow(DecryptionException::class);
});

it('rejects payload algorithms that do not match secretbox', function () {
    $key = (new KeyMaterialGenerator)->generate(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    $cipher = new SecretBoxCipher;
    $ciphertext = $cipher->encrypt('epicrypt-secretbox', $key);
    $segments = explode('.', $ciphertext);
    $segments[1] = 'xchacha20-poly1305-ietf';
    $tamperedCiphertext = implode('.', $segments);

    expect(fn () => $cipher->decrypt($tamperedCiphertext, $key))
        ->toThrow(DecryptionException::class);
});

it('signs and verifies detached signatures', function () {
    $keys = KeyPairGenerator::sodiumSign()->generate(asBase64Url: true);

    $signatureService = new Signature;
    $signature = $signatureService->sign('epicrypt-signature', $keys['private']);

    expect($signatureService->verify('epicrypt-signature', $signature, $keys['public']))->toBeTrue();
    expect($signatureService->verify('tampered', $signature, $keys['public']))->toBeFalse();
    expect($signatureService->verify('epicrypt-signature', 'invalid***', $keys['public']))->toBeFalse();
});

it('rejects invalid signature key material', function () {
    $signatureService = new Signature;

    expect(fn () => $signatureService->sign('epicrypt-signature', 'short-key'))
        ->toThrow(SignatureException::class);
    expect(fn () => $signatureService->verify('epicrypt-signature', 'invalid-sig', 'short-key'))
        ->toThrow(SignatureException::class);
});

it('generates and verifies mac tags', function () {
    $macService = new Mac;
    $key = $macService->generateKey();
    $mac = $macService->generate('epicrypt-mac', $key);

    expect($macService->verify('epicrypt-mac', $mac, $key))->toBeTrue();
    expect($macService->verify('wrong', $mac, $key))->toBeFalse();
    expect($macService->verify('epicrypt-mac', 'invalid***', $key))->toBeFalse();
});

it('rejects malformed encoded and binary MAC keys with stable error taxonomy', function () {
    $macService = new Mac;

    expect(fn () => $macService->generateWithBinaryKey('message', 'short'))
        ->toThrow(InvalidKeyException::class, 'MAC key must be 32 bytes.')
        ->and(fn () => $macService->verifyWithBinaryKey('message', 'invalid', 'short'))
        ->toThrow(InvalidKeyException::class, 'MAC key must be 32 bytes.');

    try {
        $macService->generate('message', 'short');
        \PHPUnit\Framework\Assert::fail('Malformed encoded MAC key was accepted.');
    } catch (InvalidKeyException $exception) {
        expect($exception->getCode())->toBe(0)
            ->and($exception->getPrevious())->toBeInstanceOf(InvalidKeyException::class);
    }
});

it('matches the RFC 8032 Ed25519 empty-message vector and rejects tampering', function () {
    $seed = sodium_hex2bin('9d61b19deffd5a60ba844af492ec2cc4' . '4449c5697b326919703bac031cae7f60');
    if ($seed === '' || strlen($seed) !== SODIUM_CRYPTO_SIGN_SEEDBYTES) {
        throw new RuntimeException('Invalid RFC 8032 fixture seed.');
    }
    $pair = sodium_crypto_sign_seed_keypair($seed);
    $secret = sodium_crypto_sign_secretkey($pair);
    $public = sodium_crypto_sign_publickey($pair);
    $expected = sodium_hex2bin('e5564300c360ac729086e2cc806e828a' . '84877f1eb8e5d974d873e06522490155' . '5fb8821590a33bacc61e39701cf9b46b' . 'd25bf5f0595bbe24655141438e7a100b');
    $encoded = rtrim(strtr(base64_encode($expected), '+/', '-_'), '=');
    $signer = new Signature();

    expect(bin2hex($public))->toBe('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        ->and($signer->signWithBinaryKey('', $secret))->toBe($encoded)
        ->and($signer->verifyWithBinaryKey('', $encoded, $public))->toBeTrue()
        ->and($signer->verifyWithBinaryKey('x', $encoded, $public))->toBeFalse();
});

it('rejects excess primitive payload segments without unbounded delimiter allocation', function () {
    $key = random_bytes(32);
    $cipher = new SecretBoxCipher();
    $valid = $cipher->encryptWithBinaryKey('message', $key);

    expect($cipher->decryptWithBinaryKey($valid, $key))->toBe('message')
        ->and(fn () => $cipher->decryptWithBinaryKey($valid . '.extra', $key))->toThrow(DecryptionException::class)
        ->and(fn () => $cipher->decryptWithBinaryKey($valid . str_repeat('.', 100_000), $key))->toThrow(DecryptionException::class);
});

it('rejects oversized encoded authentication tags and signing keys', function () {
    $mac = new Mac();
    $key = $mac->generateKey();
    $oversized = str_repeat('A', 1_048_576);
    $signature = new Signature();
    $pair = sodium_crypto_sign_keypair();
    $public = sodium_crypto_sign_publickey($pair);

    expect($mac->verify('message', $oversized, $key))->toBeFalse()
        ->and($signature->verifyWithBinaryKey('message', $oversized, $public))->toBeFalse()
        ->and(fn () => $signature->sign('message', $oversized))->toThrow(SignatureException::class);
});

it('maps rejected Ristretto255 scalar operations to the capability exception', function () {
    $ristretto = new Ristretto255();
    $zero = str_repeat("\0", SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES);
    $one = "\x01" . str_repeat("\0", SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES - 1);
    $point = $ristretto->multiplyBase($one);

    expect($ristretto->isValidPoint($point))->toBeTrue()
        ->and($ristretto->multiply($one, $point))->toBe($point)
        ->and($ristretto->scalarInvert($one))->toBe($one)
        ->and(fn () => $ristretto->multiplyBase($zero))->toThrow(InvalidKeyException::class)
        ->and(fn () => $ristretto->multiply($zero, $point))->toThrow(InvalidKeyException::class)
        ->and(fn () => $ristretto->scalarInvert($zero))->toThrow(InvalidKeyException::class);
});
