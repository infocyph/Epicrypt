<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\DataProtection;

use Infocyph\Epicrypt\Crypto\SecretStream;
use Infocyph\Epicrypt\Exception\Crypto\DecryptionException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\Clock\SystemClock;
use Infocyph\Epicrypt\Internal\Json;
use Infocyph\Epicrypt\Internal\StreamIO;
use Infocyph\Epicrypt\Security\KeyPurpose;
use Infocyph\Epicrypt\Security\KeyRing;
use Infocyph\Epicrypt\Security\KeyStatus;
use Infocyph\Runwire\Exception\CancelledException;
use LogicException;
use Psr\Clock\ClockInterface;

final readonly class FileProtector
{
    private const string ALGORITHM = 'xchacha20-poly1305-secretstream';

    private const string DOMAIN = 'file';

    private const int MAX_PREFIX_SIZE = 32 * 1024;

    private const array METADATA_FIELDS = [
        'aad' => true,
        'alg' => true,
        'created_at' => true,
        'domain' => true,
        'kid' => true,
        'purpose' => true,
        'v' => true,
    ];

    public function __construct(private ClockInterface $clock = new SystemClock()) {}

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function protect(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();

        return $this->protectWithBinaryKey(
            $inputPath,
            $outputPath,
            Base64Url::decode($key),
            $options,
            $chunkSize,
            $context,
        );
    }

    /**
     * Protect from the current input position into the current output position.
     * The caller owns stream lifetime and publication/rollback semantics.
     *
     * @param resource $input
     * @param resource $output
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     * @throws \JsonException
     */
    public function protectStream(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();

        return $this->protectStreamWithBinaryKey(
            $input,
            $output,
            Base64Url::decode($key),
            $options,
            $chunkSize,
            $context,
        );
    }

    /**
     * @param resource $input
     * @param resource $output
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     * @throws \JsonException
     */
    public function protectStreamWithBinaryKey(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();
        $input = StreamIO::readable($input);
        $output = StreamIO::writable($output);
        StreamIO::assertDistinctStreams($input, $output);

        $createdAt = $this->clock->now()->getTimestamp();
        $prefix = $this->encodePrefix($options, $createdAt);
        new SecretStream($key, $prefix, $prefix . "\n")->encryptStream($input, $output, $chunkSize, $context);

        return new ProtectionMetadata(
            self::DOMAIN,
            $options->purpose,
            $createdAt,
            $options->keyId,
        );
    }

    /**
     * @param resource $input
     * @param resource $output
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\EncryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     * @throws \JsonException
     */
    public function protectStreamWithKeyRing(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();
        $input = StreamIO::readable($input);
        $output = StreamIO::writable($output);
        StreamIO::assertDistinctStreams($input, $output);
        $entry = $keyRing->activeForWrite(KeyPurpose::FILE_PROTECTION, self::ALGORITHM);

        return $this->protectStream(
            $input,
            $output,
            $entry->key,
            new ProtectionOptions(
                $options->purpose,
                $options->additionalAuthenticatedData,
                $entry->id,
            ),
            $chunkSize,
            $context,
        );
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function protectWithBinaryKey(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();
        StreamIO::assertDistinctLocalPaths($inputPath, $outputPath);
        $metadata = StreamIO::withReadableLocalFile(
            $inputPath,
            fn($input): ProtectionMetadata => StreamIO::withAtomicLocalOutput(
                $outputPath,
                fn($output): ProtectionMetadata => $this->protectStreamWithBinaryKey(
                    $input,
                    $output,
                    $key,
                    $options,
                    $chunkSize,
                    $context,
                ),
                $context === null ? null : static function () use ($context): void {
                    $context->assertActive();
                },
            ),
        );

        return $this->pathResult($outputPath, $metadata);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function protectWithKeyRing(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();
        StreamIO::assertDistinctLocalPaths($inputPath, $outputPath);
        $metadata = StreamIO::withReadableLocalFile(
            $inputPath,
            fn($input): ProtectionMetadata => StreamIO::withAtomicLocalOutput(
                $outputPath,
                fn($output): ProtectionMetadata => $this->protectStreamWithKeyRing(
                    $input,
                    $output,
                    $keyRing,
                    $options,
                    $chunkSize,
                    $context,
                ),
                $context === null ? null : static function () use ($context): void {
                    $context->assertActive();
                },
            ),
        );

        return $this->pathResult($outputPath, $metadata);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function unprotect(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();

        return $this->unprotectWithBinaryKey(
            $inputPath,
            $outputPath,
            Base64Url::decode($key),
            $options,
            $chunkSize,
            $context,
        );
    }

    /**
     * Unprotect from the current input position into the current output position.
     * For non-seekable outputs, callers should stage output until this method succeeds.
     *
     * @param resource $input
     * @param resource $output
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     */
    public function unprotectStream(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();

        return $this->unprotectStreamWithBinaryKey(
            $input,
            $output,
            Base64Url::decode($key),
            $options,
            $chunkSize,
            $context,
        );
    }

    /**
     * @param resource $input
     * @param resource $output
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     */
    public function unprotectStreamWithBinaryKey(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();
        $input = StreamIO::readable($input);
        $output = StreamIO::writable($output);
        StreamIO::assertDistinctStreams($input, $output);

        [$prefix, $metadata] = $this->readAndValidatePrefixFromStream($input, $options, $context);
        new SecretStream($key, $prefix)->decryptStream($input, $output, $chunkSize, $context);

        return new ProtectionMetadata(
            self::DOMAIN,
            $metadata['purpose'],
            $metadata['created_at'],
            $metadata['kid'],
        );
    }

    /**
     * @param resource $input
     * @param resource $output
     * @throws DecryptionException
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     */
    public function unprotectStreamWithKeyRing(
        mixed $input,
        mixed $output,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionMetadata {
        $context?->assertActive();
        $input = StreamIO::readable($input);
        $output = StreamIO::writable($output);
        StreamIO::assertDistinctStreams($input, $output);

        [$prefix, $metadata] = $this->readAndValidatePrefixFromStream($input, $options, $context);
        if ($metadata['kid'] === null) {
            throw new DecryptionException('Protected-file key id is required for KeyRing decryption.');
        }

        $entry = $keyRing->resolveForRead($metadata['kid'], KeyPurpose::FILE_PROTECTION, self::ALGORITHM);
        if ($entry === null) {
            throw new DecryptionException('Protected-file key id is not eligible for decryption.');
        }

        new SecretStream(Base64Url::decode($entry->key), $prefix)->decryptStream($input, $output, $chunkSize, $context);

        return new ProtectionMetadata(
            self::DOMAIN,
            $metadata['purpose'],
            $metadata['created_at'],
            $entry->id,
            $entry->status === KeyStatus::FALLBACK,
        );
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function unprotectWithBinaryKey(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        string $key,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();
        StreamIO::assertDistinctLocalPaths($inputPath, $outputPath);
        $metadata = StreamIO::withReadableLocalFile(
            $inputPath,
            fn($input): ProtectionMetadata => StreamIO::withAtomicLocalOutput(
                $outputPath,
                fn($output): ProtectionMetadata => $this->unprotectStreamWithBinaryKey(
                    $input,
                    $output,
                    $key,
                    $options,
                    $chunkSize,
                    $context,
                ),
                $context === null ? null : static function () use ($context): void {
                    $context->assertActive();
                },
            ),
        );

        return $this->pathResult($outputPath, $metadata);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\FileAccessException
     * @throws \Throwable
     */
    public function unprotectWithKeyRing(
        string $inputPath,
        string $outputPath,
        #[\SensitiveParameter]
        KeyRing $keyRing,
        ProtectionOptions $options,
        int $chunkSize = SecretStream::DEFAULT_CHUNK_SIZE,
        ?RunwireExecutionContext $context = null,
    ): ProtectionResult {
        $context?->assertActive();
        StreamIO::assertDistinctLocalPaths($inputPath, $outputPath);
        $metadata = StreamIO::withReadableLocalFile(
            $inputPath,
            fn($input): ProtectionMetadata => StreamIO::withAtomicLocalOutput(
                $outputPath,
                fn($output): ProtectionMetadata => $this->unprotectStreamWithKeyRing(
                    $input,
                    $output,
                    $keyRing,
                    $options,
                    $chunkSize,
                    $context,
                ),
                $context === null ? null : static function () use ($context): void {
                    $context->assertActive();
                },
            ),
        );

        return $this->pathResult($outputPath, $metadata);
    }

    /** @throws \JsonException */
    private function encodePrefix(ProtectionOptions $options, int $createdAt): string
    {
        return ProtectedPayload::PREFIX . '.' . Base64Url::encode(Json::encode([
            'v' => 2,
            'domain' => self::DOMAIN,
            'alg' => self::ALGORITHM,
            'kid' => $options->keyId,
            'purpose' => $options->purpose,
            'created_at' => $createdAt,
            'aad' => Base64Url::encode($options->additionalAuthenticatedData),
        ]));
    }

    private function pathResult(string $outputPath, ProtectionMetadata $metadata): ProtectionResult
    {
        return new ProtectionResult(
            $outputPath,
            $metadata->domain,
            $metadata->purpose,
            $metadata->createdAt,
            $metadata->keyId,
            $metadata->usedFallbackKey,
        );
    }

    /**
     * @param resource $input
     * @return array{string, array{v: int, domain: string, alg: string, kid: ?string, purpose: string, created_at: int, aad: string}}
     * @throws DecryptionException
     * @throws CancelledException
     * @throws LogicException
     */
    private function readAndValidatePrefixFromStream(mixed $input, ProtectionOptions $options, ?RunwireExecutionContext $context): array
    {
        try {
            $prefix = StreamIO::readLine($input, self::MAX_PREFIX_SIZE, $context);
        } catch (CancelledException|LogicException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new DecryptionException('Invalid or truncated protected-file header.', 0, $exception);
        }

        if ($prefix === '') {
            throw new DecryptionException('Invalid or truncated protected-file header.');
        }

        $parts = explode('.', $prefix, 3);
        if (count($parts) !== 2 || $parts[0] !== ProtectedPayload::PREFIX) {
            throw new DecryptionException('Invalid protected-file framing.');
        }

        try {
            $metadata = Json::decodeToArray(Base64Url::decode($parts[1]));
        } catch (\Throwable $exception) {
            throw new DecryptionException('Invalid protected-file metadata.', 0, $exception);
        }

        $aad = Base64Url::encode($options->additionalAuthenticatedData);
        if (count($metadata) !== count(self::METADATA_FIELDS)
            || array_diff_key(self::METADATA_FIELDS, $metadata) !== []
            || $metadata['v'] !== 2
            || $metadata['domain'] !== self::DOMAIN
            || $metadata['alg'] !== self::ALGORITHM
            || $metadata['purpose'] !== $options->purpose
            || $metadata['aad'] !== $aad
            || !is_int($metadata['created_at'])
            || ($metadata['kid'] !== null
                && (!is_string($metadata['kid'])
                    || preg_match('/\A[A-Za-z0-9_-]{1,128}\z/D', $metadata['kid']) !== 1))
            || ($options->keyId !== null && $metadata['kid'] !== $options->keyId)) {
            throw new DecryptionException('Invalid or mismatched protected-file metadata.');
        }

        return [$prefix, [
            'v' => 2,
            'domain' => self::DOMAIN,
            'alg' => self::ALGORITHM,
            'kid' => $metadata['kid'],
            'purpose' => $options->purpose,
            'created_at' => $metadata['created_at'],
            'aad' => $aad,
        ]];
    }
}
