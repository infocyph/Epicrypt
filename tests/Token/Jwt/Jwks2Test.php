<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Certificate\Enum\OpenSslRsaBits;
use Infocyph\Epicrypt\Certificate\Enum\OpenSslCurveName;
use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Certificate\OpenSSL\CertificateBuilder;
use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Security\KeyPurpose;
use Infocyph\Epicrypt\Security\KeyRing;
use Infocyph\Epicrypt\Security\KeyRingEntry;
use Infocyph\Epicrypt\Security\KeyStatus;
use Infocyph\Epicrypt\Token\Jwt\AsymmetricJwt;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Jwks;
use Infocyph\Epicrypt\Token\Jwt\JwtClaims;
use Infocyph\Epicrypt\Token\Jwt\JwtPolicy;

it('exports algorithm-bound eligible JWKS keys and verifies imported keys', function () {
    $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $ring = new KeyRing([
        new KeyRingEntry('rsa1', $pair['public'], KeyStatus::ACTIVE, KeyPurpose::JWT_SIGNING, 'RS256', issuer: 'issuer'),
        new KeyRingEntry('old', $pair['public'], KeyStatus::RETIRED, KeyPurpose::JWT_SIGNING, 'RS256', issuer: 'issuer'),
    ]);
    $jwks = new Jwks();
    $set = $jwks->exportFromKeyRing($ring, AsymmetricJwtAlgorithm::RS256, 'issuer');
    expect($set['keys'])->toHaveCount(1)->and($set['keys'][0]['alg'])->toBe('RS256');

    $publicKey = $jwks->resolvePublicKeyByKid($set, 'rsa1', AsymmetricJwtAlgorithm::RS256);
    $claims = JwtClaims::issue('issuer', 'subject', ['api'], 300);
    $token = AsymmetricJwt::issuer($pair['private'], 'at+jwt', 'rsa1', AsymmetricJwtAlgorithm::RS256)->issue($claims);
    expect(AsymmetricJwt::verifier($publicKey, JwtPolicy::accessToken('issuer', 'api'), AsymmetricJwtAlgorithm::RS256)->verify($token))
        ->toBeTrue();
});

it('canonicalizes shortened OpenSSL EC coordinates to the JOSE curve width', function () {
    $publicKey = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAIdDyzcInokZyDBqjBpBctKCo2bp
L4Bl760o/+mUptRaQ6DaSVxuGeo5OXMda8UYziueQnxCXDFnK0K5ZFcrbA==
-----END PUBLIC KEY-----
PEM;
    $resource = openssl_pkey_get_public($publicKey);
    if ($resource === false) {
        throw new RuntimeException('Unable to read EC fixture public key.');
    }
    $details = openssl_pkey_get_details($resource);
    if ($details === false || !is_array($details['ec'] ?? null) || !is_string($details['ec']['x'] ?? null) || !is_string($details['ec']['y'] ?? null)) {
        throw new RuntimeException('Missing EC fixture coordinates.');
    }
    expect(strlen($details['ec']['x']))->toBe(31)
        ->and(strlen($details['ec']['y']))->toBe(32);

    $jwks = new Jwks();
    $jwk = $jwks->exportPublicKeyToJwk($publicKey, 'short-x', AsymmetricJwtAlgorithm::ES256);
    if (!is_string($jwk['x'] ?? null) || !is_string($jwk['y'] ?? null)) {
        throw new RuntimeException('Missing JWK fixture coordinates.');
    }
    $x = sodium_base642bin($jwk['x'], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    $y = sodium_base642bin($jwk['y'], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

    expect(strlen($x))->toBe(32)
        ->and($x[0])->toBe("\x00")
        ->and(strlen($y))->toBe(32)
        ->and($jwks->importPublicKeyFromJwk($jwk, AsymmetricJwtAlgorithm::ES256))->toContain('BEGIN PUBLIC KEY');
});

it('supports OKP, oct, thumbprints and mixed algorithm sets', function () {
    $jwks = new Jwks();
    $ed = KeyPairGenerator::sodiumSign()->generate();
    $okp = $jwks->exportOkpPublicKey($ed['public'], 'ed-1');
    $secret = random_bytes(64);
    $oct = $jwks->exportSymmetricSecretJwk($secret, 'shared-1', 'HS512');

    expect($jwks->importOkpPublicKey($okp, 'EdDSA', 'Ed25519'))->toBe($ed['public'])
        ->and($jwks->importSymmetricKey($oct, 'HS512'))->toBe($secret)
        ->and(fn () => $jwks->importOkpPublicKey(array_replace($okp, ['alg' => null]), 'EdDSA', 'Ed25519'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importOkpPublicKey(array_replace($okp, ['key_ops' => null]), 'EdDSA', 'Ed25519'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importSymmetricKey(array_replace($oct, ['use' => null]), 'HS512'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importSymmetricKey(array_replace($oct, ['key_ops' => null]), 'HS512'))->toThrow(KeyResolutionException::class)
        ->and($jwks->thumbprint($okp))->toHaveLength(43)
        ->and($jwks->thumbprintUri($okp))->toStartWith('urn:ietf:params:oauth:jwk-thumbprint:sha-256:');

    $rsa = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $ring = new KeyRing([
        new KeyRingEntry('rs', $rsa['public'], KeyStatus::ACTIVE, KeyPurpose::JWT_SIGNING, 'RS256', issuer: 'issuer'),
        new KeyRingEntry('ps', $rsa['public'], KeyStatus::ACTIVE, KeyPurpose::JWT_SIGNING, 'PS256', issuer: 'issuer'),
    ]);
    expect($jwks->exportMixedFromKeyRing(
        $ring,
        [AsymmetricJwtAlgorithm::RS256, AsymmetricJwtAlgorithm::PS256],
        'issuer',
    )['keys'])->toHaveCount(2);
});

it('rejects duplicate kid and incompatible JWK metadata', function () {
    $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $jwk = new Jwks()->exportPublicKeyToJwk($pair['public'], 'same', AsymmetricJwtAlgorithm::RS256);
    $jwks = new Jwks();

    expect(fn() => $jwks->resolveByKid(['keys' => [$jwk, $jwk]], 'same'))
        ->toThrow(KeyResolutionException::class);

    foreach ([
        ['use' => 'enc'],
        ['use' => null],
        ['key_ops' => null],
        ['alg' => 'RS512'],
        ['kty' => 'EC'],
        ['key_ops' => ['sign']],
        ['key_ops' => ['verify', 'sign']],
        ['key_ops' => ['verify', 'verify']],
    ] as $changes) {
        expect(fn() => $jwks->importPublicKeyFromJwk(
            array_replace($jwk, $changes),
            AsymmetricJwtAlgorithm::RS256,
        ))->toThrow(KeyResolutionException::class);
    }

    $weakRsa = $jwk;
    $weakRsa['n'] = sodium_bin2base64("\x80" . str_repeat("\0", 127), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    expect(fn() => $jwks->importPublicKeyFromJwk($weakRsa, AsymmetricJwtAlgorithm::RS256))
        ->toThrow(KeyResolutionException::class);

    expect(fn() => $jwks->importPublicKeyFromJwk(
        array_replace($jwk, ['e' => 'Ag']),
        AsymmetricJwtAlgorithm::RS256,
    ))->toThrow(KeyResolutionException::class);

    $ecPair = KeyPairGenerator::ec(OpenSslCurveName::PRIME256V1)->generate();
    $ec = $jwks->exportPublicKeyToJwk($ecPair['public'], 'ec', AsymmetricJwtAlgorithm::ES256);
    expect(fn() => $jwks->importPublicKeyFromJwk(
        array_replace($ec, ['crv' => 'P-384']),
        AsymmetricJwtAlgorithm::ES256,
    ))->toThrow(KeyResolutionException::class)
        ->and(fn() => $jwks->importPublicKeyFromJwk(
            array_replace($ec, ['x' => 'AA']),
            AsymmetricJwtAlgorithm::ES256,
        ))->toThrow(KeyResolutionException::class)
        ->and(fn() => $jwks->importPublicKeyFromJwk(
            array_replace($ec, [
                'x' => sodium_bin2base64(str_repeat("\x01", 32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
                'y' => sodium_bin2base64(str_repeat("\x01", 32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
            ]),
            AsymmetricJwtAlgorithm::ES256,
        ))->toThrow(KeyResolutionException::class);
});

it('round trips explicitly requested private JWK material', function () {
    $jwks = new Jwks();
    $rsa = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $private = $jwks->exportPrivateKeyToJwk($rsa['private'], 'private-rsa', AsymmetricJwtAlgorithm::PS256);
    expect($private)->toHaveKeys(['d', 'p', 'q', 'dp', 'dq', 'qi'])
        ->and($jwks->importPrivateKeyFromJwk($private, AsymmetricJwtAlgorithm::PS256))->toContain('PRIVATE KEY');

    $ed = KeyPairGenerator::sodiumSign()->generate();
    $okp = $jwks->exportOkpPrivateKey($ed['private'], 'private-ed');
    expect($okp)->toHaveKey('d')
        ->and($jwks->importOkpPrivateKey($okp, 'EdDSA', 'Ed25519'))->toBe($ed['private']);

    $incomplete = $private;
    unset($incomplete['qi']);
    expect(fn() => $jwks->importPrivateKeyFromJwk($incomplete, AsymmetricJwtAlgorithm::PS256))
        ->toThrow(KeyResolutionException::class);
});

it('uses interoperable X25519 JWK operations', function () {
    $jwks = new Jwks();
    $pair = KeyPairGenerator::sodium()->generate();
    $public = $jwks->exportOkpPublicKey($pair['public'], 'x25519-public', 'ECDH-ES', 'X25519');
    $private = $jwks->exportOkpPrivateKey($pair['private'], 'x25519-private', 'ECDH-ES', 'X25519');

    expect($public)->not->toHaveKey('key_ops')
        ->and($private['key_ops'])->toBe(['deriveBits'])
        ->and($jwks->importOkpPublicKey($public, 'ECDH-ES', 'X25519'))->toBe($pair['public'])
        ->and($jwks->importOkpPrivateKey($private, 'ECDH-ES', 'X25519'))->toBe($pair['private']);
});

it('binds a JWK to the matching leaf certificate', function () {
    $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $certificate = new CertificateBuilder()->selfSign(['commonName' => 'jwk.example'], $pair['private']);
    $jwks = new Jwks();
    $jwk = $jwks->exportPublicKeyToJwk($pair['public'], 'cert-key', AsymmetricJwtAlgorithm::RS256);
    $bound = $jwks->bindCertificateChain($jwk, [$certificate]);

    $chain = $bound['x5c'] ?? null;
    if (!is_array($chain) || !is_string($chain[0] ?? null)) {
        throw new RuntimeException('Invalid certificate chain fixture.');
    }
    $der = base64_decode($chain[0], true);
    if ($der === false) {
        throw new RuntimeException('Invalid certificate chain fixture.');
    }
    expect($bound)->toHaveKeys(['x5c', 'x5t', 'x5t#S256'])
        ->and($bound['x5t'])->toHaveLength(27)
        ->and($bound['x5t#S256'])->toBe(rtrim(strtr(base64_encode(hash('sha256', $der, true)), '+/', '-_'), '='));
    $jwks->validateCertificateBinding($bound);
    expect(fn () => $jwks->bindCertificateChain($jwk, array_fill(0, 17, $certificate)))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->bindCertificateChain($jwk, [str_repeat('A', 1_048_577)]))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5c' => array_fill(0, 17, base64_encode($der))])))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5c' => [str_repeat('A', 1_048_580)]])))->toThrow(KeyResolutionException::class);

    $other = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $mismatched = $jwks->exportPublicKeyToJwk($other['public'], 'other', AsymmetricJwtAlgorithm::RS256);
    expect(fn() => $jwks->bindCertificateChain($mismatched, [$certificate]))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5t' => str_repeat('A', 27)])))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5t#S256' => str_repeat('A', 43)])))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5t#S256' => null])))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5c' => [base64_encode($der . $der)]])))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->validateCertificateBinding(array_replace($bound, ['x5c' => [base64_encode($der . "\0")]])))
        ->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->bindCertificateChain($jwk, [$certificate, 'not-a-certificate']))
        ->toThrow(KeyResolutionException::class);
});

it('exports native RSA and EC private keys with matching public parameters', function () {
    $jwks = new Jwks();
    foreach ([
        [KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048), AsymmetricJwtAlgorithm::PS256],
        [KeyPairGenerator::ec(OpenSslCurveName::PRIME256V1), AsymmetricJwtAlgorithm::ES256],
    ] as [$generator, $algorithm]) {
        $pair = $generator->generate('fixture-passphrase');
        $private = $jwks->exportPrivateKeyToJwk($pair['private'], 'private', $algorithm, 'fixture-passphrase');
        $public = $jwks->exportPublicKeyToJwk($pair['public'], 'public', $algorithm);

        expect($jwks->thumbprint($private))->toBe($jwks->thumbprint($public))
            ->and($private)->toHaveKey('d')
            ->and(fn () => $jwks->exportPrivateKeyToJwk($pair['private'], 'private', $algorithm, 'incorrect'))->toThrow(KeyResolutionException::class);
    }
});

it('rejects inconsistent Ed25519 private key seed and public suffix in JWK conversion', function () {
    $jwks = new Jwks();
    $pair = KeyPairGenerator::sodiumSign()->generate();
    $jwk = $jwks->exportOkpPrivateKey($pair['private'], 'private-ed');
    $invalid = $pair['private'];
    $invalid[0] = chr(ord($invalid[0]) ^ 1);
    $malformed = array_replace($jwk, [
        'd' => sodium_bin2base64($invalid, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
    ]);
    $expanded = array_replace($jwk, [
        'd' => sodium_bin2base64($pair['private'], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
    ]);

    expect($jwks->importOkpPrivateKey($expanded, 'EdDSA', 'Ed25519'))->toBe($pair['private'])
        ->and(fn () => $jwks->exportOkpPrivateKey($invalid, 'private-ed'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importOkpPrivateKey($malformed, 'EdDSA', 'Ed25519'))->toThrow(KeyResolutionException::class);
});

it('bounds encoded OKP key fields before decoding and preserves valid seed imports', function () {
    $jwks = new Jwks();
    $ed = KeyPairGenerator::sodiumSign()->generate();
    $edJwk = $jwks->exportOkpPrivateKey($ed['private'], 'ed');
    $x = KeyPairGenerator::sodium()->generate();
    $xJwk = $jwks->exportOkpPrivateKey($x['private'], 'x', 'ECDH-ES', 'X25519');
    $public = $jwks->exportOkpPublicKey($ed['public'], 'ed');
    $oversized = str_repeat('A', 1_048_576);

    expect($jwks->importOkpPrivateKey($edJwk, 'EdDSA', 'Ed25519'))->toBe($ed['private'])
        ->and($jwks->importOkpPrivateKey($xJwk, 'ECDH-ES', 'X25519'))->toBe($x['private'])
        ->and(fn () => $jwks->importOkpPublicKey(array_replace($public, ['x' => $oversized]), 'EdDSA', 'Ed25519'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importOkpPrivateKey(array_replace($edJwk, ['d' => $oversized]), 'EdDSA', 'Ed25519'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importOkpPrivateKey(array_replace($xJwk, ['d' => str_repeat('A', 86)]), 'ECDH-ES', 'X25519'))->toThrow(KeyResolutionException::class);
});

it('bounds encoded EC public coordinates for every supported JOSE curve', function () {
    $jwks = new Jwks();
    $oversized = str_repeat('A', 1_048_576);
    foreach ([
        [OpenSslCurveName::PRIME256V1, AsymmetricJwtAlgorithm::ES256, 43],
        [OpenSslCurveName::SECP384R1, AsymmetricJwtAlgorithm::ES384, 64],
        [OpenSslCurveName::SECP521R1, AsymmetricJwtAlgorithm::ES512, 88],
    ] as [$curve, $algorithm, $width]) {
        $pair = KeyPairGenerator::ec($curve)->generate();
        $jwk = $jwks->exportPublicKeyToJwk($pair['public'], 'ec', $algorithm);
        expect($jwk['x'])->toHaveLength($width)
            ->and($jwk['y'])->toHaveLength($width)
            ->and($jwks->importPublicKeyFromJwk($jwk, $algorithm))->toContain('BEGIN PUBLIC KEY')
            ->and(fn () => $jwks->importPublicKeyFromJwk(array_replace($jwk, ['x' => $oversized]), $algorithm))->toThrow(KeyResolutionException::class)
            ->and(fn () => $jwks->importPublicKeyFromJwk(array_replace($jwk, ['y' => $oversized]), $algorithm))->toThrow(KeyResolutionException::class)
            ->and(fn () => $jwks->importPublicKeyFromJwk(array_replace($jwk, ['x' => str_repeat('A', $width - 1)]), $algorithm))->toThrow(KeyResolutionException::class);
    }
});

it('bounds RSA and private JWK parameters before key loading', function () {
    $jwks = new Jwks();
    $pair = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $public = $jwks->exportPublicKeyToJwk($pair['public'], 'rsa', AsymmetricJwtAlgorithm::RS256);
    $private = $jwks->exportPrivateKeyToJwk($pair['private'], 'rsa', AsymmetricJwtAlgorithm::RS256);
    $oversized = str_repeat('A', 1367);

    expect($jwks->importPublicKeyFromJwk($public, AsymmetricJwtAlgorithm::RS256))->toContain('BEGIN PUBLIC KEY')
        ->and($jwks->importPrivateKeyFromJwk($private, AsymmetricJwtAlgorithm::RS256))->toContain('PRIVATE KEY');
    foreach (['n', 'e'] as $name) {
        expect(fn () => $jwks->importPublicKeyFromJwk(array_replace($public, [$name => $oversized]), AsymmetricJwtAlgorithm::RS256))->toThrow(KeyResolutionException::class);
    }
    foreach (['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'] as $name) {
        expect(fn () => $jwks->importPrivateKeyFromJwk(array_replace($private, [$name => $oversized]), AsymmetricJwtAlgorithm::RS256))->toThrow(KeyResolutionException::class);
    }

    $ec = KeyPairGenerator::ec(OpenSslCurveName::PRIME256V1)->generate();
    $ecPrivate = $jwks->exportPrivateKeyToJwk($ec['private'], 'ec', AsymmetricJwtAlgorithm::ES256);
    expect($jwks->importPrivateKeyFromJwk($ecPrivate, AsymmetricJwtAlgorithm::ES256))->toContain('PRIVATE KEY');
    foreach (['x', 'y', 'd'] as $name) {
        expect(fn () => $jwks->importPrivateKeyFromJwk(array_replace($ecPrivate, [$name => $oversized]), AsymmetricJwtAlgorithm::ES256))->toThrow(KeyResolutionException::class);
    }
    expect(fn () => $jwks->importPrivateKeyFromJwk(array_replace($ecPrivate, ['crv' => 'P-384']), AsymmetricJwtAlgorithm::ES256))->toThrow(KeyResolutionException::class);
});

it('enforces symmetric JWK algorithm purpose and key size on import and export', function () {
    $jwks = new Jwks();
    foreach ([
        ['HS256', 32],
        ['HS384', 48],
        ['HS512', 64],
    ] as [$algorithm, $width]) {
        $key = random_bytes($width);
        $jwk = $jwks->exportSymmetricSecretJwk($key, 'hmac', $algorithm);
        $short = random_bytes($width - 1);
        $shortEncoded = sodium_bin2base64($short, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        expect($jwks->importSymmetricKey($jwk, $algorithm))->toBe($key)
            ->and(fn () => $jwks->exportSymmetricSecretJwk($short, 'hmac', $algorithm))->toThrow(KeyResolutionException::class)
            ->and(fn () => $jwks->importSymmetricKey(array_replace($jwk, ['k' => $shortEncoded]), $algorithm))->toThrow(KeyResolutionException::class);
    }

    foreach (['dir', 'A256GCM', 'A256KW', 'A256GCMKW'] as $algorithm) {
        $key = random_bytes(32);
        $jwk = $jwks->exportSymmetricSecretJwk($key, 'aes', $algorithm, 'enc');
        $long = random_bytes(33);
        $longEncoded = sodium_bin2base64($long, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        expect($jwks->importSymmetricKey($jwk, $algorithm, 'enc'))->toBe($key)
            ->and(fn () => $jwks->exportSymmetricSecretJwk($long, 'aes', $algorithm, 'enc'))->toThrow(KeyResolutionException::class)
            ->and(fn () => $jwks->importSymmetricKey(array_replace($jwk, ['k' => $longEncoded]), $algorithm, 'enc'))->toThrow(KeyResolutionException::class)
            ->and(fn () => $jwks->exportSymmetricSecretJwk($key, 'aes', $algorithm))->toThrow(KeyResolutionException::class);
    }

    $maximum = random_bytes(1024);
    $maximumJwk = $jwks->exportSymmetricSecretJwk($maximum, 'max', 'HS512');
    $oversized = random_bytes(1025);
    $oversizedEncoded = sodium_bin2base64($oversized, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    expect($jwks->importSymmetricKey($maximumJwk, 'HS512'))->toBe($maximum)
        ->and(fn () => $jwks->exportSymmetricSecretJwk($oversized, 'max', 'HS512'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importSymmetricKey(array_replace($maximumJwk, ['k' => $oversizedEncoded]), 'HS512'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->exportSymmetricSecretJwk($maximum, 'max', 'unknown'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importSymmetricKey(array_replace($maximumJwk, ['alg' => 'unknown']), 'unknown'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->exportSymmetricSecretJwk($maximum, 'max', 'HS512', 'enc'))->toThrow(KeyResolutionException::class)
        ->and(fn () => $jwks->importSymmetricKey(array_replace($maximumJwk, ['use' => 'other', 'key_ops' => ['decrypt']]), 'HS512', 'other'))->toThrow(KeyResolutionException::class);
});
