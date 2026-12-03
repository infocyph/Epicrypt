<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Crypto;

use Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException;

final class Ristretto255
{
    /** @throws InvalidKeyException */
    public function add(string $left, string $right): string
    {
        return sodium_crypto_core_ristretto255_add($this->point($left), $this->point($right));
    }

    /** @throws InvalidKeyException */
    public function fromHash(string $uniformHash): string
    {
        if (strlen($uniformHash) !== SODIUM_CRYPTO_CORE_RISTRETTO255_HASHBYTES) {
            throw new InvalidKeyException('Ristretto255 uniform hash input must contain exactly 64 bytes.');
        }

        return sodium_crypto_core_ristretto255_from_hash($uniformHash);
    }

    public function isValidPoint(string $point): bool
    {
        return strlen($point) === SODIUM_CRYPTO_CORE_RISTRETTO255_BYTES
            && sodium_crypto_core_ristretto255_is_valid_point($point);
    }

    /** @throws InvalidKeyException */
    public function multiply(#[\SensitiveParameter] string $scalar, string $point): string
    {
        try {
            return sodium_crypto_scalarmult_ristretto255($this->scalar($scalar), $this->point($point));
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Ristretto255 scalar multiplication failed.', 0, $exception);
        }
    }

    /** @throws InvalidKeyException */
    public function multiplyBase(#[\SensitiveParameter] string $scalar): string
    {
        try {
            return sodium_crypto_scalarmult_ristretto255_base($this->scalar($scalar));
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Ristretto255 scalar multiplication failed.', 0, $exception);
        }
    }

    public function randomPoint(): string
    {
        return sodium_crypto_core_ristretto255_random();
    }

    public function randomScalar(): string
    {
        return sodium_crypto_core_ristretto255_scalar_random();
    }

    /** @throws InvalidKeyException */
    public function reduceScalar(#[\SensitiveParameter] string $nonReducedScalar): string
    {
        if (strlen($nonReducedScalar) !== SODIUM_CRYPTO_CORE_RISTRETTO255_NONREDUCEDSCALARBYTES) {
            throw new InvalidKeyException('Non-reduced Ristretto255 scalar must contain exactly 64 bytes.');
        }

        return sodium_crypto_core_ristretto255_scalar_reduce($nonReducedScalar);
    }

    /** @throws InvalidKeyException */
    public function scalarAdd(#[\SensitiveParameter] string $left, #[\SensitiveParameter] string $right): string
    {
        return sodium_crypto_core_ristretto255_scalar_add($this->scalar($left), $this->scalar($right));
    }

    /** @throws InvalidKeyException */
    public function scalarComplement(#[\SensitiveParameter] string $scalar): string
    {
        return sodium_crypto_core_ristretto255_scalar_complement($this->scalar($scalar));
    }

    /** @throws InvalidKeyException */
    public function scalarInvert(#[\SensitiveParameter] string $scalar): string
    {
        try {
            return sodium_crypto_core_ristretto255_scalar_invert($this->scalar($scalar));
        } catch (\SodiumException $exception) {
            throw new InvalidKeyException('Ristretto255 scalar inversion failed.', 0, $exception);
        }
    }

    /** @throws InvalidKeyException */
    public function scalarMultiply(#[\SensitiveParameter] string $left, #[\SensitiveParameter] string $right): string
    {
        return sodium_crypto_core_ristretto255_scalar_mul($this->scalar($left), $this->scalar($right));
    }

    /** @throws InvalidKeyException */
    public function scalarNegate(#[\SensitiveParameter] string $scalar): string
    {
        return sodium_crypto_core_ristretto255_scalar_negate($this->scalar($scalar));
    }

    /** @throws InvalidKeyException */
    public function scalarSubtract(#[\SensitiveParameter] string $left, #[\SensitiveParameter] string $right): string
    {
        return sodium_crypto_core_ristretto255_scalar_sub($this->scalar($left), $this->scalar($right));
    }

    /** @throws InvalidKeyException */
    public function subtract(string $left, string $right): string
    {
        return sodium_crypto_core_ristretto255_sub($this->point($left), $this->point($right));
    }

    /** @throws InvalidKeyException */
    private function point(string $point): string
    {
        if (!$this->isValidPoint($point)) {
            throw new InvalidKeyException('Ristretto255 point is invalid.');
        }

        return $point;
    }

    /** @throws InvalidKeyException */
    private function scalar(#[\SensitiveParameter] string $scalar): string
    {
        if (strlen($scalar) !== SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES) {
            throw new InvalidKeyException('Ristretto255 scalar must contain exactly 32 bytes.');
        }

        return $scalar;
    }
}
