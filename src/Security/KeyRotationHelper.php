<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Security;

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\KeyCandidates;
use Infocyph\Epicrypt\Internal\SecureCompare;
use Infocyph\Epicrypt\Internal\SecurityPolicy;

/** @api */
final class KeyRotationHelper
{
    /**
     * @param array<string, string>|KeyRing $keySet
     * @throws KeyResolutionException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function resolve(string $kid, #[\SensitiveParameter] array|KeyRing $keySet): string
    {
        if ($keySet instanceof KeyRing) {
            $entry = $this->resolveRingEntry($kid, $keySet);

            SecurityPolicy::assertHmacSecret($entry->key, 'Key-rotation secret');

            return $entry->key;
        }

        if (!isset($keySet[$kid]) || $keySet[$kid] === '') {
            throw new KeyResolutionException('Unknown key identifier: ' . $kid);
        }

        SecurityPolicy::assertHmacSecret($keySet[$kid], 'Key-rotation secret');

        return $keySet[$kid];
    }

    /**
     * @param array<string, string>|KeyRing $keySet
     * @throws KeyResolutionException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function sign(string $payload, string $kid, #[\SensitiveParameter] array|KeyRing $keySet): string
    {
        if ($keySet instanceof KeyRing) {
            $entry = $keySet->activeForWrite(KeyPurpose::KEY_ROTATION, SecurityPolicy::DEFAULT_KEY_ROTATION_HMAC_ALGORITHM);
            if (!hash_equals($entry->id, $kid)) {
                throw new KeyResolutionException('Requested key is not the active signing key.');
            }

            return $this->signWithKey($payload, $entry->key);
        }

        return $this->signWithKey($payload, $this->resolve($kid, $keySet));
    }

    /** @throws \Infocyph\Epicrypt\Exception\ConfigurationException */
    public function signWithKeyRing(string $payload, #[\SensitiveParameter] KeyRing $keyRing): string
    {
        $entry = $keyRing->activeForWrite(
            KeyPurpose::KEY_ROTATION,
            SecurityPolicy::DEFAULT_KEY_ROTATION_HMAC_ALGORITHM,
        );

        return $this->signWithKey($payload, $entry->key);
    }

    /**
     * @param array<string, string>|KeyRing $keySet
     * @throws KeyResolutionException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \InvalidArgumentException
     */
    public function verify(
        string $payload,
        string $signature,
        #[\SensitiveParameter]
        array|KeyRing $keySet,
        ?string $kid = null,
    ): bool {
        return $this->verifyResult($payload, $signature, $keySet, $kid)->verified;
    }

    /**
     * @param array<string, string>|KeyRing $keySet
     * @throws KeyResolutionException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \InvalidArgumentException
     */
    public function verifyResult(
        string $payload,
        string $signature,
        #[\SensitiveParameter]
        array|KeyRing $keySet,
        ?string $kid = null,
    ): KeyVerificationResult {
        if ($kid !== null) {
            $entry = $keySet instanceof KeyRing ? $this->resolveRingEntry($kid, $keySet) : null;
            $computed = $this->signWithKey($payload, $entry?->key ?? $this->resolve($kid, $keySet));

            return new KeyVerificationResult(
                SecureCompare::equals($computed, $signature),
                $kid,
                $entry?->status === KeyStatus::FALLBACK,
            );
        }

        foreach (KeyCandidates::orderedEntries(
            $keySet,
            'All rotation keys must be non-empty strings.',
            'At least one rotation key is required.',
            KeyPurpose::KEY_ROTATION,
            SecurityPolicy::DEFAULT_KEY_ROTATION_HMAC_ALGORITHM,
        ) as $entry) {
            $computed = $this->signWithKey($payload, $entry['key']);
            if (SecureCompare::equals($computed, $signature)) {
                return new KeyVerificationResult(true, $entry['id'], !$entry['active']);
            }
        }

        return new KeyVerificationResult(false);
    }

    /** @throws KeyResolutionException */
    private function resolveRingEntry(string $kid, #[\SensitiveParameter] KeyRing $keyRing): KeyRingEntry
    {
        $entry = $keyRing->resolveForVerification(
            $kid,
            KeyPurpose::KEY_ROTATION,
            SecurityPolicy::DEFAULT_KEY_ROTATION_HMAC_ALGORITHM,
        );
        if ($entry === null) {
            throw new KeyResolutionException('Unknown or ineligible key identifier: ' . $kid);
        }

        return $entry;
    }

    /** @throws \Infocyph\Epicrypt\Exception\ConfigurationException */
    private function signWithKey(string $payload, #[\SensitiveParameter] string $key): string
    {
        SecurityPolicy::assertHmacSecret($key, 'Key-rotation secret');

        return Base64Url::encode(hash_hmac(SecurityPolicy::DEFAULT_KEY_ROTATION_HMAC_ALGORITHM, $payload, $key, true));
    }
}
