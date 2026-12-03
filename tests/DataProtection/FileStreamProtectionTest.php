<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Crypto\SecretStream;
use Infocyph\Epicrypt\DataProtection\FileProtector;
use Infocyph\Epicrypt\DataProtection\ProtectionOptions;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Exception\FileAccessException;

const EPICRYPT_V2_FILE_FIXTURE_KEY = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';
const EPICRYPT_V2_FILE_FIXTURE = 'ZXAyLmV5SjJJam95TENKa2IyMWhhVzRpT2lKbWFXeGxJaXdpWVd4bklqb2llR05vWVdOb1lUSXdMWEJ2YkhreE16QTFMWE5sWTNKbGRITjBjbVZoYlNJc0ltdHBaQ0k2SW1acGVIUjFjbVV0YTJWNUlpd2ljSFZ5Y0c5elpTSTZJbkJvWVhObExXRWlMQ0pqY21WaGRHVmtYMkYwSWpveE56QXdNREF3TURBd0xDSmhZV1FpT2lKa1IxWjFXVmMxTUZCWVFtOVpXRTVzVEZkRkluMAq/HXnKRHjCTA4LHHdXH6IrMQOwbm6mhfgvSNSYuXPeBQIWok2KjSBJL0etPhjxf2teu+Q+rmaHprL98mD6CdROpGo4jkzU+8EPb0I+O+24QEsnJYytVTE0K1fLUQCvFK+T5xt8BHg56B9YWW4WN/g=';

/**
 * @throws \RuntimeException
 */
function decodeFrozenFileFixture(string $encoded): string
{
    $fixture = base64_decode($encoded, true);
    if ($fixture === false) {
        throw new RuntimeException('Invalid frozen-file fixture encoding.');
    }

    return $fixture;
}

it('roundtrips SecretStream directly through caller-owned PHP streams', function () {
    $key = random_bytes(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES);
    $plaintext = random_bytes(150_000);
    $input = fopen('php://temp', 'w+b');
    $encrypted = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($input === false || $encrypted === false || $output === false) {
        throw new RuntimeException('Unable to allocate stream protection fixtures.');
    }

    fwrite($input, $plaintext);
    rewind($input);
    $stream = new SecretStream($key, 'stream-aad');
    $written = $stream->encryptStream($input, $encrypted, 16 * 1024);
    expect($written)->toBeGreaterThan(strlen($plaintext));

    rewind($encrypted);
    $stream->decryptStream($encrypted, $output, 16 * 1024);
    rewind($output);

    expect(stream_get_contents($output))->toBe($plaintext);
});

it('roundtrips FileProtector through caller-owned streams without Pathwise state', function () {
    $key = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    $options = new ProtectionOptions('stream-backup', 'tenant=stream', 'current');
    $plaintext = str_repeat('stream-protection-', 10_000);
    $input = fopen('php://temp', 'w+b');
    $encrypted = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($input === false || $encrypted === false || $output === false) {
        throw new RuntimeException('Unable to allocate stream protection fixtures.');
    }
    fwrite($input, $plaintext);
    rewind($input);

    $protector = new FileProtector();
    $protected = $protector->protectStream($input, $encrypted, $key, $options, 32 * 1024);
    expect($protected->domain)->toBe('file')
        ->and($protected->purpose)->toBe('stream-backup')
        ->and($protected->keyId)->toBe('current');

    rewind($encrypted);
    $unprotected = $protector->unprotectStream($encrypted, $output, $key, $options, 32 * 1024);
    rewind($output);

    expect(stream_get_contents($output))->toBe($plaintext)
        ->and($unprotected->keyId)->toBe('current');
});

it('decrypts the frozen Epicrypt 2.x protected-file fixture', function () {
    $fixture = decodeFrozenFileFixture(EPICRYPT_V2_FILE_FIXTURE);

    expect(hash('sha256', $fixture))->toBe('92e26afe6c140fc4c605022a59e67a8328e894219afddd91091a80e2b942e275');

    $input = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($input === false || $output === false) {
        throw new RuntimeException('Unable to allocate frozen-file fixture streams.');
    }
    fwrite($input, $fixture);
    rewind($input);

    $result = new FileProtector()->unprotectStream(
        $input,
        $output,
        EPICRYPT_V2_FILE_FIXTURE_KEY,
        new ProtectionOptions('phase-a', 'tenant=phase-a', 'fixture-key'),
        16,
    );
    rewind($output);

    expect(stream_get_contents($output))->toBe("Epicrypt 2.x protected file fixture\n")
        ->and($result->createdAt)->toBe(1_700_000_000)
        ->and($result->keyId)->toBe('fixture-key');
});

it('rejects aliased input and output streams before modifying content or position', function () {
    $key = random_bytes(32);
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate stream alias fixture.');
    }
    $plaintext = 'preserve-original-content';
    fwrite($stream, $plaintext);
    rewind($stream);
    $secretStream = new SecretStream($key);
    $protector = new FileProtector();
    $options = new ProtectionOptions('stream-alias');

    try {
        expect(fn () => $secretStream->encryptStream($stream, $stream))->toThrow(FileAccessException::class)
            ->and(fn () => $secretStream->decryptStream($stream, $stream))->toThrow(FileAccessException::class)
            ->and(fn () => $protector->protectStreamWithBinaryKey($stream, $stream, $key, $options))->toThrow(FileAccessException::class)
            ->and(fn () => $protector->unprotectStreamWithBinaryKey($stream, $stream, $key, $options))->toThrow(FileAccessException::class)
            ->and(ftell($stream))->toBe(0)
            ->and(stream_get_contents($stream))->toBe($plaintext);
    } finally {
        fclose($stream);
    }
});

it('validates file encryption configuration before writing its stream prefix', function () {
    $source = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($source === false || $output === false) {
        throw new RuntimeException('Unable to allocate file protection configuration fixtures.');
    }
    fwrite($source, 'source-content');
    rewind($source);
    fwrite($output, 'existing-output');
    rewind($output);
    $protector = new FileProtector();
    $options = new ProtectionOptions('configuration-boundary');

    try {
        expect(fn () => $protector->protectStreamWithBinaryKey($source, $output, str_repeat('k', 31), $options))->toThrow(InvalidKeyException::class)
            ->and(fn () => $protector->protectStreamWithBinaryKey($source, $output, str_repeat('k', 32), $options, 0))->toThrow(ConfigurationException::class)
            ->and(ftell($source))->toBe(0)
            ->and(ftell($output))->toBe(0)
            ->and(stream_get_contents($output))->toBe('existing-output');
    } finally {
        fclose($source);
        fclose($output);
    }
});

it('admits stream modes before any SecretStream or file protection I/O', function () {
    $key = random_bytes(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES);
    $path = tempnam(sys_get_temp_dir(), 'epicrypt-mode-');
    if ($path === false) {
        throw new RuntimeException('Unable to allocate stream mode fixture file.');
    }
    $readOnly = fopen($path, 'rb');
    $writeOnly = fopen($path, 'wb');
    $valid = fopen('php://memory', 'w+b');
    if ($readOnly === false || $writeOnly === false || $valid === false) {
        throw new RuntimeException('Unable to allocate stream mode fixtures.');
    }

    try {
        $secret = new SecretStream($key);
        $protector = new FileProtector();
        $options = new ProtectionOptions('stream-mode');
        expect(fn () => $secret->encryptStream($writeOnly, $valid))->toThrow(FileAccessException::class)
            ->and(fn () => $secret->encryptStream($valid, $readOnly))->toThrow(FileAccessException::class)
            ->and(fn () => $secret->decryptStream($writeOnly, $valid))->toThrow(FileAccessException::class)
            ->and(fn () => $secret->decryptStream($valid, $readOnly))->toThrow(FileAccessException::class)
            ->and(fn () => $protector->protectStreamWithBinaryKey($writeOnly, $valid, $key, $options))->toThrow(FileAccessException::class)
            ->and(fn () => $protector->unprotectStreamWithBinaryKey($valid, $readOnly, $key, $options))->toThrow(FileAccessException::class)
            ->and(ftell($valid))->toBe(0);
    } finally {
        fclose($readOnly);
        fclose($writeOnly);
        fclose($valid);
        unlink($path);
    }
});

it('rejects data after the final SecretStream frame for every framing boundary', function (int $width, bool $trailing) {
    $input = fopen('php://temp', 'w+b');
    $encrypted = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($input === false || $encrypted === false || $output === false) {
        throw new RuntimeException('Unable to allocate final-frame fixtures.');
    }
    $plaintext = str_repeat('x', $width);
    $secret = new SecretStream(random_bytes(32), 'boundary-aad');
    try {
        fwrite($input, $plaintext);
        rewind($input);
        $secret->encryptStream($input, $encrypted, 65_536);
        if ($trailing) {
            fwrite($encrypted, 'extra');
        }
        rewind($encrypted);
        if ($trailing) {
            expect(fn () => $secret->decryptStream($encrypted, $output, 65_536))
                ->toThrow(\Infocyph\Epicrypt\Exception\Crypto\DecryptionException::class);
        } else {
            $secret->decryptStream($encrypted, $output, 65_536);
            rewind($output);
            expect(stream_get_contents($output))->toBe($plaintext);
        }
    } finally {
        fclose($input);
        fclose($encrypted);
        fclose($output);
    }
})->with([
    [0, false], [0, true],
    [65_536, false], [65_536, true],
    [65_537, false], [65_537, true],
]);

it('validates the exact protected-file metadata member set independent of order', function (string $variant) {
    $key = random_bytes(32);
    $options = new ProtectionOptions('metadata-order', "binary\0aad");
    $metadata = [
        'purpose' => $options->purpose,
        'kid' => null,
        'aad' => sodium_bin2base64($options->additionalAuthenticatedData, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
        'created_at' => 1000,
        'alg' => 'xchacha20-poly1305-secretstream',
        'domain' => 'file',
        'v' => 2,
    ];
    if ($variant === 'missing') {
        unset($metadata['kid']);
    } elseif ($variant === 'extra') {
        $metadata['extra'] = true;
    } elseif ($variant === 'replaced') {
        unset($metadata['kid']);
        $metadata['extra'] = true;
    }
    $prefix = 'ep2.' . sodium_bin2base64(json_encode($metadata, JSON_THROW_ON_ERROR), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    $input = fopen('php://temp', 'w+b');
    $encrypted = fopen('php://temp', 'w+b');
    $output = fopen('php://temp', 'w+b');
    if ($input === false || $encrypted === false || $output === false) {
        throw new RuntimeException('Unable to allocate metadata fixtures.');
    }
    try {
        fwrite($input, 'metadata payload');
        rewind($input);
        new SecretStream($key, $prefix, $prefix . "\n")->encryptStream($input, $encrypted);
        rewind($encrypted);
        $protector = new FileProtector();
        if ($variant === 'valid') {
            $result = $protector->unprotectStreamWithBinaryKey($encrypted, $output, $key, $options);
            rewind($output);
            expect(stream_get_contents($output))->toBe('metadata payload')
                ->and($result->keyId)->toBeNull()
                ->and($result->createdAt)->toBe(1000);
        } else {
            expect(fn () => $protector->unprotectStreamWithBinaryKey($encrypted, $output, $key, $options))
                ->toThrow(\Infocyph\Epicrypt\Exception\Crypto\DecryptionException::class)
                ->and(ftell($output))->toBe(0);
        }
    } finally {
        fclose($input);
        fclose($encrypted);
        fclose($output);
    }
})->with(['valid', 'missing', 'extra', 'replaced']);
