<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Integrity;

use Infocyph\Epicrypt\Exception\FileAccessException;
use Infocyph\Epicrypt\Exception\Integrity\HashingException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Internal\StreamIO;
use Infocyph\Runwire\Exception\CancelledException;
use LogicException;

final readonly class FileHasher
{
    private const int STREAM_CHUNK_SIZE = 64 * 1024;

    public function __construct(private IntegrityAlgorithm $algorithm = IntegrityAlgorithm::SHA256) {}

    /**
     * @throws CancelledException
     * @throws LogicException
     * @throws HashingException
     * @throws FileAccessException
     */
    public function hash(string $path, bool $binary = false, ?int $length = null, ?RunwireExecutionContext $context = null): string
    {
        $context?->assertActive();

        try {
            return StreamIO::withReadableLocalFile(
                $path,
                fn($stream): string => $this->hashStream($stream, $binary, $length, $context),
            );
        } catch (CancelledException|LogicException|HashingException|FileAccessException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new FileAccessException('Unable to hash file: ' . $path, 0, $exception);
        }
    }

    /**
     * Hash from the current stream position through EOF. The caller owns the stream lifecycle.
     *
     * @param resource $stream
     * @throws FileAccessException
     * @throws HashingException
     * @throws CancelledException
     * @throws LogicException
     * @throws \InvalidArgumentException
     */
    public function hashStream(mixed $stream, bool $binary = false, ?int $length = null, ?RunwireExecutionContext $context = null): string
    {
        $context?->assertActive();
        $stream = StreamIO::readable($stream);

        return $this->algorithm === IntegrityAlgorithm::BLAKE2B
            ? $this->hashBlake2b($stream, $binary, $length, $context)
            : $this->hashPhp($stream, $binary, $length, $context);
    }

    /**
     * @throws FileAccessException
     * @throws HashingException
     * @throws CancelledException
     * @throws LogicException
     */
    public function verify(
        string $path,
        #[\SensitiveParameter]
        string $digest,
        bool $binary = false,
        ?int $length = null,
        ?RunwireExecutionContext $context = null,
    ): bool {
        $context?->assertActive();
        if (!$this->digestIsWellFormed($digest, $binary, $length)) {
            return false;
        }

        return hash_equals($this->hash($path, $binary, $length, $context), $digest);
    }

    /**
     * Verify from the current stream position through EOF. The caller owns the stream lifecycle.
     *
     * @param resource $stream
     * @throws FileAccessException
     * @throws HashingException
     * @throws CancelledException
     * @throws LogicException
     * @throws \InvalidArgumentException
     */
    public function verifyStream(
        mixed $stream,
        #[\SensitiveParameter]
        string $digest,
        bool $binary = false,
        ?int $length = null,
        ?RunwireExecutionContext $context = null,
    ): bool {
        $context?->assertActive();
        if (!$this->digestIsWellFormed($digest, $binary, $length)) {
            return false;
        }

        return hash_equals($this->hashStream($stream, $binary, $length, $context), $digest);
    }

    /**
     * @throws HashingException
     */
    private function blake2bLength(?int $length): int
    {
        $length ??= SODIUM_CRYPTO_GENERICHASH_BYTES;
        if ($length < SODIUM_CRYPTO_GENERICHASH_BYTES_MIN || $length > SODIUM_CRYPTO_GENERICHASH_BYTES_MAX) {
            throw new HashingException(sprintf(
                'BLAKE2b length must be between %d and %d bytes.',
                SODIUM_CRYPTO_GENERICHASH_BYTES_MIN,
                SODIUM_CRYPTO_GENERICHASH_BYTES_MAX,
            ));
        }

        return $length;
    }

    /** @throws HashingException */
    private function digestIsWellFormed(string $digest, bool $binary, ?int $length): bool
    {
        if ($length !== null && $this->algorithm !== IntegrityAlgorithm::BLAKE2B) {
            throw new HashingException('Digest length is configurable only for BLAKE2b.');
        }
        $expectedBytes = $this->algorithm === IntegrityAlgorithm::BLAKE2B
            ? $this->blake2bLength($length)
            : strlen(hash($this->algorithm->value, '', true));

        return $binary
            ? strlen($digest) === $expectedBytes
            : strlen($digest) === $expectedBytes * 2 && strspn($digest, '0123456789abcdefABCDEF') === strlen($digest);
    }

    /**
     * @param resource $stream
     * @throws FileAccessException
     * @throws HashingException
     * @throws CancelledException
     * @throws LogicException
     * @throws \InvalidArgumentException
     */
    private function hashBlake2b(mixed $stream, bool $binary, ?int $length, ?RunwireExecutionContext $context): string
    {
        $outputLength = $this->blake2bLength($length);
        $state = sodium_crypto_generichash_init('', $outputLength);
        $finalized = false;

        try {
            while (($chunk = StreamIO::readChunk($stream, self::STREAM_CHUNK_SIZE, $context)) !== null) {
                $context?->checkpoint();
                sodium_crypto_generichash_update($state, $chunk);
            }
            $context?->assertActive();
            $digest = sodium_crypto_generichash_final($state, $outputLength);
            $finalized = true;

            return $binary ? $digest : sodium_bin2hex($digest);
        } finally {
            if (!$finalized) {
                sodium_memzero($state);
            }
        }
    }

    /**
     * @param resource $stream
     * @throws HashingException
     * @throws FileAccessException
     * @throws CancelledException
     * @throws LogicException
     * @throws \InvalidArgumentException
     */
    private function hashPhp(mixed $stream, bool $binary, ?int $length, ?RunwireExecutionContext $context): string
    {
        if ($length !== null) {
            throw new HashingException('Digest length is configurable only for BLAKE2b.');
        }

        $hashContext = hash_init($this->algorithm->value);
        while (($chunk = StreamIO::readChunk($stream, self::STREAM_CHUNK_SIZE, $context)) !== null) {
            $context?->checkpoint();
            hash_update($hashContext, $chunk);
        }
        $context?->assertActive();

        return hash_final($hashContext, $binary);
    }
}
