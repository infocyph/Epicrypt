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
        self::assertLocalPath($inputPath);
        self::assertLocalPath($outputPath);

        if (!is_file($inputPath) || !is_readable($inputPath)) {
            throw new FileAccessException('Input file is not readable: ' . $inputPath);
        }

        $inputRealPath = realpath($inputPath);
        $outputRealPath = realpath($outputPath);
        if ($inputRealPath !== false && $outputRealPath !== false && $inputRealPath === $outputRealPath) {
            throw new FileAccessException('Input and output must identify different files.');
        }

        if ($inputRealPath !== false && $outputRealPath === false) {
            $outputDirectory = realpath(dirname($outputPath));
            if ($outputDirectory !== false
                && $outputDirectory . DIRECTORY_SEPARATOR . basename($outputPath) === $inputRealPath) {
                throw new FileAccessException('Input and output must identify different files.');
            }
        }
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
        if ($path === '' || str_contains($path, "\0")) {
            throw new FileAccessException('Local file path must be non-empty and NUL-free.');
        }

        if (preg_match('/\A[A-Za-z][A-Za-z0-9+.-]*:\/\//D', $path) === 1) {
            throw new FileAccessException('Epicrypt local path APIs do not accept stream-wrapper or storage schemes.');
        }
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
     * @param resource $stream
     * @throws FileAccessException
     * @throws \InvalidArgumentException
     * @throws CancelledException
     * @throws LogicException
     */
    public static function readChunk(mixed $stream, int $maximumBytes, ?RunwireExecutionContext $context = null): ?string
    {
        $context?->assertActive();
        $stream = self::readable($stream);
        if ($maximumBytes < 1) {
            throw new \InvalidArgumentException('Maximum read size must be positive.');
        }

        if (feof($stream)) {
            return null;
        }

        $buffer = '';
        while (strlen($buffer) < $maximumBytes && !feof($stream)) {
            $remaining = $maximumBytes - strlen($buffer);
            $chunk = fread($stream, $context === null ? $remaining : min($remaining, self::IO_RETRY_BYTES));
            $context?->assertActive();
            if ($chunk === false) {
                throw new FileAccessException('Unable to read from input stream.');
            }

            if ($chunk === '') {
                self::requireReadEof($stream);

                break;
            }
            $buffer .= $chunk;
            if (strlen($buffer) < $maximumBytes && !feof($stream)) {
                $context?->checkpoint();
            }
        }

        $context?->assertActive();

        return $buffer === '' && feof($stream) ? null : $buffer;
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
            $byte = fread($stream, 1);
            if ($byte === false || $byte === '' || $byte === "\n") {
                $context?->assertActive();
            }
            if ($byte === false) {
                throw new FileAccessException('Unable to read from input stream.');
            }

            if ($byte === '') {
                if (feof($stream)) {
                    throw new FileAccessException('Input stream ended before the required line terminator.');
                }

                throw new FileAccessException('Input stream made no progress before EOF.');
            }

            if ($byte === "\n") {
                return $line;
            }
            $line .= $byte;
            if (strlen($line) % 256 === 0) {
                $context?->checkpoint();
            }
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
        self::assertLocalPath($outputPath);
        $directory = realpath(dirname($outputPath));
        if ($directory === false || !is_dir($directory) || !is_writable($directory)) {
            throw new FileAccessException('Output directory is not writable: ' . dirname($outputPath));
        }

        if (file_exists($outputPath) && !is_file($outputPath) && !is_link($outputPath)) {
            throw new FileAccessException('Output path is not a regular file target: ' . $outputPath);
        }

        $temporaryPath = tempnam($directory, '.epicrypt-');
        if ($temporaryPath === false) {
            throw new FileAccessException('Unable to create a temporary output file.');
        }

        $stream = null;
        $committed = false;

        try {
            if (realpath(dirname($temporaryPath)) !== $directory) {
                throw new FileAccessException('Temporary output file must be created in the destination directory.');
            }
            if (!chmod($temporaryPath, 0600)) {
                throw new FileAccessException('Unable to secure the temporary output file.');
            }

            $stream = fopen($temporaryPath, 'wb');
            if (!is_resource($stream)) {
                throw new FileAccessException('Unable to open the temporary output file.');
            }

            $result = $operation($stream);
            if (!fflush($stream)) {
                throw new FileAccessException('Unable to flush the complete output file.');
            }
            fclose($stream);
            $stream = null;
            $beforePublish?->__invoke();
            self::replaceLocalOutput($temporaryPath, $outputPath);
            $committed = true;

            return $result;
        } finally {
            try {
                if (is_resource($stream)) {
                    fclose($stream);
                }
            } finally {
                if (!$committed) {
                    self::removeTemporaryFile($temporaryPath);
                }
            }
        }
    }

    /**
     * @template TResult
     * @param \Closure(resource): TResult $operation
     * @return TResult
     * @throws \Throwable File access failures or exceptions propagated by the caller's operation.
     */
    public static function withReadableLocalFile(string $path, \Closure $operation): mixed
    {
        self::assertLocalPath($path);
        if (!is_file($path) || !is_readable($path)) {
            throw new FileAccessException('Input file is not readable: ' . $path);
        }

        $stream = fopen($path, 'rb');
        if (!is_resource($stream)) {
            throw new FileAccessException('Unable to open input file: ' . $path);
        }

        $locked = false;

        try {
            $locked = flock($stream, LOCK_SH);
            if (!$locked) {
                throw new FileAccessException('Unable to acquire a shared input lock: ' . $path);
            }

            return $operation($stream);
        } finally {
            if ($locked) {
                flock($stream, LOCK_UN);
            }
            fclose($stream);
        }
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
     * @param resource $stream
     * @throws FileAccessException
     * @throws CancelledException
     * @throws LogicException
     */
    public static function writeAll(mixed $stream, #[\SensitiveParameter] string $data, ?RunwireExecutionContext $context = null): int
    {
        $context?->assertActive();
        $stream = self::writable($stream);
        $length = strlen($data);
        $offset = 0;

        while ($offset < $length) {
            $chunk = $offset === 0 && $context === null ? $data : substr($data, $offset, self::IO_RETRY_BYTES);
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
     * @throws FileAccessException
     */
    private static function removeTemporaryFile(string $path): void
    {
        if (is_file($path) && !unlink($path) && is_file($path)) {
            throw new FileAccessException('Unable to remove temporary output file.');
        }
    }

    /**
     * @throws FileAccessException
     */
    private static function replaceLocalOutput(string $temporaryPath, string $outputPath): void
    {
        if (!file_exists($outputPath) || PHP_OS_FAMILY !== 'Windows') {
            if (!rename($temporaryPath, $outputPath)) {
                throw new FileAccessException('Unable to finalize output file: ' . $outputPath);
            }

            return;
        }

        if (!is_file($outputPath)) {
            throw new FileAccessException('Output path is not a file: ' . $outputPath);
        }

        $backupPath = $temporaryPath . '.backup';
        if (!rename($outputPath, $backupPath)) {
            throw new FileAccessException('Unable to preserve the existing output file.');
        }

        if (rename($temporaryPath, $outputPath)) {
            if (!unlink($backupPath) && is_file($backupPath)) {
                throw new FileAccessException('Unable to remove the replaced output backup.');
            }

            return;
        }

        if (!rename($backupPath, $outputPath)) {
            throw new FileAccessException('Unable to restore the existing output file.');
        }

        throw new FileAccessException('Unable to finalize output file: ' . $outputPath);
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
