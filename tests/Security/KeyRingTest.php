<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Security\KeyPurpose;
use Infocyph\Epicrypt\Security\KeyRing;
use Infocyph\Epicrypt\Security\KeyRingEntry;
use Infocyph\Epicrypt\Security\KeyRotationHelper;
use Infocyph\Epicrypt\Security\KeyStatus;
use Psr\Clock\ClockInterface;

it('enforces status, time, purpose, algorithm, and issuer for every resolution', function () {
    $clock = new class implements ClockInterface {
        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@2000');
        }
    };
    $ring = new KeyRing([
        new KeyRingEntry('active', 'key-a', KeyStatus::ACTIVE, KeyPurpose::JWT_SIGNING, 'HS512', 1900, 2100, 'issuer'),
        new KeyRingEntry('fallback', 'key-b', KeyStatus::FALLBACK, KeyPurpose::JWT_SIGNING, 'HS512', 1900, 2100, 'issuer'),
        new KeyRingEntry('future', 'key-c', KeyStatus::ACTIVE, KeyPurpose::JWT_SIGNING, 'HS512', 2100, null, 'issuer'),
        new KeyRingEntry('expired', 'key-d', KeyStatus::FALLBACK, KeyPurpose::JWT_SIGNING, 'HS512', null, 2000, 'issuer'),
        new KeyRingEntry('retired', 'key-e', KeyStatus::RETIRED, KeyPurpose::JWT_SIGNING, 'HS512', issuer: 'issuer'),
        new KeyRingEntry('disabled', 'key-f', KeyStatus::DISABLED, KeyPurpose::JWT_SIGNING, 'HS512', issuer: 'issuer'),
    ], $clock);

    expect($ring->activeForWrite(KeyPurpose::JWT_SIGNING, 'HS512', 'issuer')->id)->toBe('active')
        ->and(array_map(static fn(KeyRingEntry $entry): string => $entry->id, $ring->readCandidates(KeyPurpose::JWT_SIGNING, 'HS512', 'issuer')))
        ->toBe(['active', 'fallback'])
        ->and($ring->resolveForVerification('active', KeyPurpose::JWT_SIGNING, 'HS256', 'issuer'))->toBeNull()
        ->and($ring->resolveForVerification('active', KeyPurpose::JWT_SIGNING, 'HS512', 'other'))->toBeNull()
        ->and($ring->resolveForVerification('retired', KeyPurpose::JWT_SIGNING, 'HS512', 'issuer'))->toBeNull()
        ->and($ring->resolveForVerification('disabled', KeyPurpose::JWT_SIGNING, 'HS512', 'issuer'))->toBeNull()
        ->and($ring->resolveForVerification('active', KeyPurpose::DATA_PROTECTION, 'HS512', 'issuer'))->toBeNull();
});

it('exposes public-safe metadata without key material', function () {
    $ring = new KeyRing([
        new KeyRingEntry(
            'active',
            'super-secret-key-material',
            KeyStatus::ACTIVE,
            KeyPurpose::JWT_SIGNING,
            'PS256',
            100,
            200,
            'issuer',
        ),
    ]);

    $metadata = $ring->metadataFor('active');
    if ($metadata === null) {
        throw new RuntimeException('Missing active metadata.');
    }

    $properties = get_object_vars($metadata);
    expect($metadata->id)->toBe('active')
        ->and($metadata->status)->toBe(KeyStatus::ACTIVE)
        ->and($metadata->purpose)->toBe(KeyPurpose::JWT_SIGNING)
        ->and($metadata->algorithm)->toBe('PS256')
        ->and($metadata->notBefore)->toBe(100)
        ->and($metadata->notAfter)->toBe(200)
        ->and($metadata->issuer)->toBe('issuer')
        ->and(array_values($properties))->not->toContain('super-secret-key-material')
        ->and(array_keys($properties))->toBe(['id', 'status', 'purpose', 'algorithm', 'notBefore', 'notAfter', 'issuer'])
        ->and($ring->metadataFor('missing'))->toBeNull()
        ->and($ring->metadata())->toHaveCount(1);
});

it('rejects ambiguous active write keys and duplicate ids', function () {
    $entry = new KeyRingEntry('same', 'key', KeyStatus::ACTIVE, KeyPurpose::DATA_PROTECTION, 'alg');
    expect(fn() => new KeyRing([$entry, $entry]))->toThrow(ConfigurationException::class);
});

it('evaluates all key candidates at one operation timestamp', function () {
    $clock = new class implements ClockInterface {
        private int $timestamp = 1999;

        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@' . $this->timestamp++);
        }
    };
    $ring = new KeyRing([
        new KeyRingEntry('old', 'old-key', KeyStatus::ACTIVE, KeyPurpose::KEY_ROTATION, 'sha256', notAfter: 2000),
        new KeyRingEntry('new', 'new-key', KeyStatus::ACTIVE, KeyPurpose::KEY_ROTATION, 'sha256', notBefore: 2000),
    ], $clock);

    expect($ring->activeForWrite(KeyPurpose::KEY_ROTATION, 'sha256')->id)->toBe('old')
        ->and($ring->activeForWrite(KeyPurpose::KEY_ROTATION, 'sha256')->id)->toBe('new');
});

it('permits fallback keys for verification but not new rotation signatures', function () {
    $active = random_bytes(32);
    $fallback = random_bytes(32);
    $ring = new KeyRing([
        new KeyRingEntry('current', $active, KeyStatus::ACTIVE, KeyPurpose::KEY_ROTATION, 'sha256'),
        new KeyRingEntry('previous', $fallback, KeyStatus::FALLBACK, KeyPurpose::KEY_ROTATION, 'sha256'),
    ]);
    $rotation = new KeyRotationHelper();
    $oldSignature = $rotation->sign('manifest', 'previous', ['previous' => $fallback]);
    $newSignature = $rotation->signWithKeyRing('manifest', $ring);

    expect($rotation->verifyResult('manifest', $oldSignature, $ring, 'previous')->usedFallbackKey)->toBeTrue()
        ->and($rotation->verify('manifest', $oldSignature, $ring, 'previous'))->toBeTrue()
        ->and($rotation->sign('manifest', 'current', $ring))->toBe($newSignature)
        ->and(fn () => $rotation->sign('manifest', 'previous', $ring))->toThrow(KeyResolutionException::class);
});

it('uses one eligibility snapshot for named rotation verification', function () {
    $clock = new class implements ClockInterface {
        private int $timestamp = 1999;

        #[\Override]
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable('@' . $this->timestamp++);
        }
    };
    $key = random_bytes(32);
    $ring = new KeyRing([
        new KeyRingEntry('previous', $key, KeyStatus::FALLBACK, KeyPurpose::KEY_ROTATION, 'sha256', notAfter: 2000),
    ], $clock);
    $rotation = new KeyRotationHelper();
    $signature = $rotation->sign('manifest', 'previous', ['previous' => $key]);
    $result = $rotation->verifyResult('manifest', $signature, $ring, 'previous');

    expect($result->verified)->toBeTrue()
        ->and($result->matchedKeyId)->toBe('previous')
        ->and($result->usedFallbackKey)->toBeTrue()
        ->and(fn () => $rotation->verify('manifest', $signature, $ring, 'previous'))->toThrow(KeyResolutionException::class);
});
