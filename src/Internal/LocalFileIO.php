<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Internal;

use Infocyph\Epicrypt\Exception\FileAccessException;

/** @internal */
final class LocalFileIO
{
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
     * @throws FileAccessException
     */
    public static function assertLocalPath(string $path): void
    {
        if ($path === '' || str_contains($path, "\0")) {
            throw new FileAccessException('Local file path must be non-empty and NUL-free.');
        }

        if (str_contains($path, '://') && preg_match('/\A[A-Za-z][A-Za-z0-9+.-]*:\/\//D', $path) === 1) {
            throw new FileAccessException('Epicrypt local path APIs do not accept stream-wrapper or storage schemes.');
        }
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
        $outputDirectory = dirname($outputPath);
        $directory = realpath($outputDirectory);
        if ($directory === false || !is_dir($directory) || !is_writable($directory)) {
            throw new FileAccessException('Output directory is not writable: ' . $outputDirectory);
        }

        if (!is_file($outputPath) && file_exists($outputPath) && !is_link($outputPath)) {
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
        if (PHP_OS_FAMILY !== 'Windows' || !file_exists($outputPath)) {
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
}
