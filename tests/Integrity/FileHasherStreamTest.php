<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Exception\Integrity\HashingException;
use Infocyph\Epicrypt\Integrity\FileHasher;
use Infocyph\Epicrypt\Integrity\IntegrityAlgorithm;
use Infocyph\Epicrypt\Integrity\StringHasher;

it('hashes and verifies caller-owned streams from their current position', function () {
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate hashing fixture stream.');
    }
    fwrite($stream, 'skip|payload-to-hash');
    fseek($stream, 5);

    $hasher = new FileHasher(IntegrityAlgorithm::SHA256);
    $digest = $hasher->hashStream($stream);
    expect($digest)->toBe(hash('sha256', 'payload-to-hash'));

    rewind($stream);
    fseek($stream, 5);
    expect($hasher->verifyStream($stream, $digest))->toBeTrue();
});

it('supports bounded BLAKE2b digest lengths over streams', function () {
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate hashing fixture stream.');
    }
    fwrite($stream, str_repeat('blake2b-stream', 1000));
    rewind($stream);

    $hasher = new FileHasher(IntegrityAlgorithm::BLAKE2B);
    $digest = $hasher->hashStream($stream, false, 32);

    expect(strlen($digest))->toBe(64);
    rewind($stream);
    expect($hasher->verifyStream($stream, $digest, false, 32))->toBeTrue();
});

it('rejects invalid fixed digest length configuration before digest admission or stream reads', function () {
    $stream = fopen('php://temp', 'w+b');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate hashing configuration fixture.');
    }
    fwrite($stream, 'payload');
    rewind($stream);
    $files = new FileHasher(IntegrityAlgorithm::SHA256);
    $strings = new StringHasher(IntegrityAlgorithm::SHA256);

    try {
        foreach (['invalid', hash('sha256', 'payload')] as $digest) {
            expect(fn () => $strings->verify('payload', $digest, length: 32))->toThrow(HashingException::class)
                ->and(fn () => $files->verify('unused-path', $digest, length: 32))->toThrow(HashingException::class)
                ->and(fn () => $files->verifyStream($stream, $digest, length: 32))->toThrow(HashingException::class)
                ->and(ftell($stream))->toBe(0);
        }
        expect($files->verifyStream($stream, 'invalid'))->toBeFalse()
            ->and(ftell($stream))->toBe(0)
            ->and($files->verifyStream($stream, hash('sha256', 'payload')))->toBeTrue();
    } finally {
        fclose($stream);
    }
});

it('rejects write-only streams before hashing or verification', function () {
    $path = tempnam(sys_get_temp_dir(), 'epicrypt-hash-');
    if ($path === false) {
        throw new RuntimeException('Unable to allocate write-only hash fixture file.');
    }
    $stream = fopen($path, 'wb');
    if ($stream === false) {
        throw new RuntimeException('Unable to allocate write-only hash fixture.');
    }

    try {
        $hasher = new FileHasher();
        expect(fn () => $hasher->hashStream($stream))->toThrow(\Infocyph\Epicrypt\Exception\FileAccessException::class)
            ->and(fn () => $hasher->verifyStream($stream, hash('sha256', '')))->toThrow(\Infocyph\Epicrypt\Exception\FileAccessException::class)
            ->and(ftell($stream))->toBe(0);
    } finally {
        fclose($stream);
        unlink($path);
    }
});
