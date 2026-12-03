<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Internal;

use Infocyph\Epicrypt\Exception\FileAccessException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Runwire\Exception\CancelledException;
use LogicException;

/** @internal */
final class StreamIO
{
    private const int IO_RETRY_BYTES = 64 * 1024;

    /**
     * @throws FileAccessException
     */
    public static function assertDistinctLocalPaths(string $inputPath, string $outputPath): void
    {
        LocalFileIO::assertDistinctLocalPaths($inputPath, $outputPath);
    }

    /**
     * @param resource $input
     * @param resource $output
     * @throws FileAccessException
     */
    public static function assertDistinctStreams(mixed $input, mixed $output): void
    {
        if ($input === $output) {
            throw new FileAccessException('Input and output must be distinct stream resources.');
        }
    }

    /**
     * @throws FileAccessException
     */
    public static function assertLocalPath(string $path): void
    {
        LocalFileIO::assertLocalPath($path);
    }

    /**
     * @param mixed $stream Untrusted stream input validated at runtime.
     * @return resource
     * @throws FileAccessException
     */
    public static function readable(mixed $stream, string $label = 'Input stream'): mixed
    {
        if (!is_resource($stream) || get_resource_type($stream) !== 'stream') {
            throw new FileAccessException($label . ' must be an open PHP stream resource.');
        }

        $metadata = stream_get_meta_data($stream);
        $mode = $metadata['mode'];
        if ($mode === '' || ($mode[0] !== 'r' && !str_contains($mode, '+'))) {
            throw new FileAccessException($label . ' is not readable.');
        }

        return $stream;
    }

    /**
     * Read from a stream admitted by readable() at the operation boundary.
     *
     * @param resource $stream
     * @throws FileAccessException
     * @throws \InvalidArgumentException
     * @throws CancelledException
     * @throws LogicException
     */
    public static function readChunk(mixed $stream, int $maximumBytes, ?RunwireExecutionContext $context = null): ?string
    {
        $context?->assertActive();
        if (get_resource_type($stream) !== 'stream') {
            throw new FileAccessException('Input stream must remain open.');
        }
        if ($maximumBytes < 1) {
            throw new \InvalidArgumentException('Maximum read size must be positive.');
        }

        $buffer = '';
        while (strlen($buffer) < $maximumBytes && !feof($stream)) {
            $remaining = max(1, $maximumBytes - strlen($buffer));
            $context?->checkpoint();
            $chunk = self::readNative($stream, $context === null ? $remaining : min($remaining, self::IO_RETRY_BYTES), $context);
            if ($chunk === '') {
                self::requireReadEof($stream);

                break;
            }
            $buffer .= $chunk;
        }

        $context?->assertActive();

        // An empty buffer can reach here only after confirmed EOF.
        return $buffer === '' ? null : $buffer;
    }

    /**
     * @param resource $stream
     * @throws FileAccessException
     * @throws \InvalidArgumentException
     * @throws CancelledException
     * @throws LogicException
     */
    public static function readLine(mixed $stream, int $maximumBytes, ?RunwireExecutionContext $context = null): string
    {
        $context?->assertActive();
        $stream = self::readable($stream);
        if ($maximumBytes < 1) {
            throw new \InvalidArgumentException('Maximum line size must be positive.');
        }

        $line = '';
        while (strlen($line) <= $maximumBytes) {
            // fgets includes the terminator and leaves the following frame unread.
            // Admit at most 256 bytes, including one sentinel beyond the limit.
            $length = min(255, max(0, $maximumBytes - strlen($line))) + 2;
            $chunk = fgets($stream, $length);
            $context?->assertActive();
            if ($chunk === false) {
                self::requireReadEof($stream);

                throw new FileAccessException('Input stream ended before the required line terminator.');
            }

            if (str_ends_with($chunk, "\n")) {
                return $line . substr($chunk, 0, -1);
            }
            $line .= $chunk;
            $context?->checkpoint();
        }

        $context?->assertActive();

        throw new FileAccessException('Input stream line exceeds the configured size bound.');
    }

    /**
     * @template TResult
     * @param \Closure(resource): TResult $operation
     * @param null|\Closure(): void $beforePublish
     * @return TResult
     * @throws FileAccessException
     */
    public static function withAtomicLocalOutput(string $outputPath, \Closure $operation, ?\Closure $beforePublish = null): mixed
    {
        return LocalFileIO::withAtomicLocalOutput($outputPath, $operation, $beforePublish);
    }

    /**
     * @template TResult
     * @param \Closure(resource): TResult $operation
     * @return TResult
     * @throws \Throwable File access failures or exceptions propagated by the caller's operation.
     */
    public static function withReadableLocalFile(string $path, \Closure $operation): mixed
    {
        return LocalFileIO::withReadableLocalFile($path, $operation);
    }

    /**
     * @param mixed $stream Untrusted stream input validated at runtime.
     * @return resource
     * @throws FileAccessException
     */
    public static function writable(mixed $stream, string $label = 'Output stream'): mixed
    {
        if (!is_resource($stream) || get_resource_type($stream) !== 'stream') {
            throw new FileAccessException($label . ' must be an open PHP stream resource.');
        }

        $metadata = stream_get_meta_data($stream);
        $mode = $metadata['mode'];
        if ($mode === '' || (!in_array($mode[0], ['w', 'a', 'x', 'c'], true) && !str_contains($mode, '+'))) {
            throw new FileAccessException($label . ' is not writable.');
        }

        return $stream;
    }

    /**
     * Write to a stream admitted by writable() at the operation boundary.
     *
     * @param resource $stream
     * @throws FileAccessException
     * @throws CancelledException
     * @throws LogicException
     */
    public static function writeAll(mixed $stream, #[\SensitiveParameter] string $data, ?RunwireExecutionContext $context = null): int
    {
        $context?->assertActive();
        if (get_resource_type($stream) !== 'stream') {
            throw new FileAccessException('Output stream must remain open.');
        }
        $length = strlen($data);
        $offset = 0;

        while ($offset < $length) {
            $chunk = $offset === 0 && ($context === null || $length <= self::IO_RETRY_BYTES)
                ? $data
                : substr($data, $offset, self::IO_RETRY_BYTES);
            $written = fwrite($stream, $chunk);
            $context?->assertActive();
            if ($written === false || $written < 1 || $written > strlen($chunk)) {
                throw new FileAccessException('Unable to write the complete output stream.');
            }
            $offset += $written;
            if ($offset < $length) {
                $context?->checkpoint();
            }
        }

        return $length;
    }

    /**
     * @param resource $stream
     * @param int<1, max> $length
     * @throws FileAccessException
     * @throws CancelledException
     * @throws LogicException
     */
    private static function readNative(mixed $stream, int $length, ?RunwireExecutionContext $context): string
    {
        $data = fread($stream, $length);
        $context?->assertActive();
        if ($data === false) {
            throw new FileAccessException('Unable to read from input stream.');
        }

        return $data;
    }

    /**
     * @param resource $stream
     * @throws FileAccessException
     */
    private static function requireReadEof(mixed $stream): void
    {
        if (!feof($stream)) {
            throw new FileAccessException('Input stream made no progress before EOF.');
        }
    }
}
