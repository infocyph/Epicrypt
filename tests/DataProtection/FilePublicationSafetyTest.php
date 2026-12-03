<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\DataProtection;

use Infocyph\Epicrypt\DataProtection\FileProtector;
use Infocyph\Epicrypt\DataProtection\ProtectionOptions;
use Infocyph\Epicrypt\Exception\Crypto\DecryptionException;
use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;
use Infocyph\Epicrypt\Exception\FileAccessException;
use Infocyph\Epicrypt\Internal\StreamIO;
use RuntimeException;

/**
 * @return string
 * @throws \RuntimeException
 */
function filePublicationSafetyDirectory(): string
{
    $directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'epicrypt-file-publication-' . bin2hex(random_bytes(8));
    if (!mkdir($directory, 0700, true) && !is_dir($directory)) {
        throw new RuntimeException('Unable to create file-publication test directory.');
    }

    return $directory;
}

/**
 * @throws \RuntimeException
 */
function removeFilePublicationSafetyDirectory(string $directory): void
{
    $paths = glob($directory . DIRECTORY_SEPARATOR . '*');
    if ($paths === false) {
        throw new RuntimeException('Unable to enumerate file-publication test directory.');
    }
    foreach ($paths as $path) {
        if (is_file($path) || is_link($path)) {
            unlink($path);
        }
    }

    if (is_dir($directory)) {
        rmdir($directory);
    }
}

it('publishes local outputs safely with restrictive POSIX permissions', function () {
    $directory = filePublicationSafetyDirectory();

    try {
        $plaintext = $directory . DIRECTORY_SEPARATOR . 'application.env';
        $protected = $directory . DIRECTORY_SEPARATOR . 'application.env.encrypted';
        $restored = $directory . DIRECTORY_SEPARATOR . 'application.env.restored';
        file_put_contents($plaintext, "APP_ENV=production\nSECRET=value\n");

        $key = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $options = new ProtectionOptions('environment-file', 'environment-file/v1');
        $protector = new FileProtector();

        $protector->protect($plaintext, $protected, $key, $options);
        $protector->unprotect($protected, $restored, $key, $options);

        clearstatcache(true, $protected);
        clearstatcache(true, $restored);

        if (PHP_OS_FAMILY !== 'Windows') {
            $protectedPermissions = fileperms($protected);
            $restoredPermissions = fileperms($restored);
            if ($protectedPermissions === false || $restoredPermissions === false) {
                throw new RuntimeException('Unable to read published file permissions.');
            }
            expect($protectedPermissions & 0777)->toBe(0600)
                ->and($restoredPermissions & 0777)->toBe(0600);
        }

        expect(file_get_contents($restored))->toBe("APP_ENV=production\nSECRET=value\n")
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});

it('atomically replaces an existing destination after successful publication', function () {
    $directory = filePublicationSafetyDirectory();

    try {
        $plaintext = $directory . DIRECTORY_SEPARATOR . 'source.env';
        $protected = $directory . DIRECTORY_SEPARATOR . 'target.env.encrypted';
        $restored = $directory . DIRECTORY_SEPARATOR . 'target.env';
        file_put_contents($plaintext, "SECRET=current-value\n");
        file_put_contents($protected, 'previous-protected-value');
        file_put_contents($restored, "SECRET=previous-value\n");

        $key = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $options = new ProtectionOptions('environment-file', 'environment-file/v1');
        $protector = new FileProtector();

        $protector->protect($plaintext, $protected, $key, $options);
        $protector->unprotect($protected, $restored, $key, $options);

        expect(file_get_contents($restored))->toBe("SECRET=current-value\n")
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});

it('preserves an existing destination and removes staging files after failed decryption', function () {
    $directory = filePublicationSafetyDirectory();

    try {
        $plaintext = $directory . DIRECTORY_SEPARATOR . 'source.env';
        $protected = $directory . DIRECTORY_SEPARATOR . 'source.env.encrypted';
        $target = $directory . DIRECTORY_SEPARATOR . 'target.env';
        file_put_contents($plaintext, "SECRET=new-value\n");
        file_put_contents($target, "SECRET=previous-value\n");

        $key = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $wrongKey = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $options = new ProtectionOptions('environment-file', 'environment-file/v1');
        $protector = new FileProtector();
        $protector->protect($plaintext, $protected, $key, $options);

        expect(fn () => $protector->unprotect($protected, $target, $wrongKey, $options))
            ->toThrow(DecryptionException::class)
            ->and(file_get_contents($target))->toBe("SECRET=previous-value\n")
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});

it('preserves an existing destination and removes staging files after failed protection', function () {
    $directory = filePublicationSafetyDirectory();

    try {
        $plaintext = $directory . DIRECTORY_SEPARATOR . 'source.env';
        $target = $directory . DIRECTORY_SEPARATOR . 'target.env.encrypted';
        file_put_contents($plaintext, "SECRET=new-value\n");
        file_put_contents($target, 'previous-protected-value');

        $options = new ProtectionOptions('environment-file', 'environment-file/v1');
        $protector = new FileProtector();
        $invalidKey = sodium_bin2base64(random_bytes(31), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

        expect(fn () => $protector->protect($plaintext, $target, $invalidKey, $options))
            ->toThrow(InvalidKeyException::class)
            ->and(file_get_contents($target))->toBe('previous-protected-value')
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});

it('stages output in the canonical destination directory and cleans up after callback failure', function () {
    $directory = filePublicationSafetyDirectory();
    $target = $directory . DIRECTORY_SEPARATOR . '.' . DIRECTORY_SEPARATOR . 'target.env';
    file_put_contents($target, 'existing');

    try {
        expect(fn () => StreamIO::withAtomicLocalOutput(
            $target,
            static function ($stream) use ($directory): never {
                $metadata = stream_get_meta_data($stream);
                $uri = $metadata['uri'] ?? null;
                if ($uri === null) {
                    throw new RuntimeException('Staging stream does not expose its path.');
                }
                expect(realpath(dirname($uri)))->toBe(realpath($directory));
                fwrite($stream, 'unpublished');

                throw new RuntimeException('Abort publication.');
            },
        ))->toThrow(RuntimeException::class, 'Abort publication.')
            ->and(file_get_contents($target))->toBe('existing')
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});

it('preserves local path admission when avoiding redundant scheme matching', function () {
    foreach (['', "bad\0path", 'php://memory', 'file:///tmp/file', 'https://example.test/file', 'custom+storage://object'] as $invalid) {
        expect(fn () => StreamIO::assertLocalPath($invalid))->toThrow(FileAccessException::class);
    }
    foreach (['relative.txt', '/tmp/local-file', 'C:\\local\\file', 'directory/name://suffix'] as $valid) {
        StreamIO::assertLocalPath($valid);
        expect($valid)->not->toBeEmpty();
    }
});

it('rejects a directory publication target before invoking the writer', function () {
    $directory = filePublicationSafetyDirectory();
    try {
        expect(fn () => StreamIO::withAtomicLocalOutput(
            $directory,
            static function ($stream): never {
                throw new RuntimeException('Writer must not be called for a directory target.');
            },
        ))->toThrow(FileAccessException::class)
            ->and(glob($directory . DIRECTORY_SEPARATOR . '.epicrypt-*'))->toBe([]);
    } finally {
        removeFilePublicationSafetyDirectory($directory);
    }
});
