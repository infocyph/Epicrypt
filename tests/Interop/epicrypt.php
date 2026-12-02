<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Certificate\Enum\OpenSslCurveName;
use Infocyph\Epicrypt\Certificate\Enum\OpenSslRsaBits;
use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Enum\JweKeyManagementAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Enum\SymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Jwe;
use Infocyph\Epicrypt\Token\Jwt\Jwks;
use Infocyph\Epicrypt\Token\Jwt\Jws;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

const INTEROP_PAYLOAD = 'Epicrypt JOSE interoperability payload v1';

/**
 * @param array<string, mixed> $document
 * @throws \RuntimeException
 */
function writeDocument(string $path, array $document): void
{
    $json = json_encode($document, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    if (file_put_contents($path, $json . "\n") === false || !chmod($path, 0600)) {
        throw new RuntimeException('Unable to write interoperability document.');
    }
}

/**
 * @return array<string, mixed>
 * @throws \RuntimeException
 */
function readDocument(string $path): array
{
    $json = file_get_contents($path);
    if ($json === false) {
        throw new RuntimeException('Unable to read interoperability document.');
    }
    $document = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($document)) {
        throw new RuntimeException('Interoperability document must be an object.');
    }

    return interopObject($document);
}

/**
 * @return array{private: string, public: string}
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 */
function generateEcPair(OpenSslCurveName $curve): array
{
    return KeyPairGenerator::ec($curve)->generate();
}

/**
 * @return array<string, mixed>
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 * @throws \Infocyph\Epicrypt\Exception\Token\SignatureEncodingException
 * @throws \JsonException
 * @throws \Infocyph\Epicrypt\Exception\Token\InvalidTokenException
 * @throws \Infocyph\Epicrypt\Exception\Token\KeyResolutionException
 * @throws \Infocyph\Epicrypt\Exception\Token\UnsupportedAlgorithmException
 */
function produceFixtures(): array
{
    $jwks = new Jwks();
    $rsa = KeyPairGenerator::rsa(OpenSslRsaBits::BITS_2048)->generate();
    $ec = [
        'ES256' => generateEcPair(OpenSslCurveName::PRIME256V1),
        'ES384' => generateEcPair(OpenSslCurveName::SECP384R1),
        'ES512' => generateEcPair(OpenSslCurveName::SECP521R1),
    ];
    $ed = KeyPairGenerator::sodiumSign()->generate();
    $x25519 = KeyPairGenerator::sodium()->generate();
    $hmac = [
        'HS256' => random_bytes(32),
        'HS384' => random_bytes(48),
        'HS512' => random_bytes(64),
    ];
    $symmetricJwe = [
        'dir' => random_bytes(32),
        'A256KW' => random_bytes(32),
        'A256GCMKW' => random_bytes(32),
    ];

    $jws = [];
    foreach (SymmetricJwtAlgorithm::cases() as $algorithm) {
        $signer = Jws::signer($hmac[$algorithm->value], $algorithm, 'interop-' . strtolower($algorithm->value));
        $jws[$algorithm->value] = [
            'compact' => $signer->signCompact(INTEROP_PAYLOAD),
            'flattened' => $signer->signFlattened(INTEROP_PAYLOAD),
        ];
    }
    foreach (AsymmetricJwtAlgorithm::cases() as $algorithm) {
        $key = match (true) {
            $algorithm->isEdDsa() => $ed['private'],
            in_array($algorithm, [AsymmetricJwtAlgorithm::ES256, AsymmetricJwtAlgorithm::ES384, AsymmetricJwtAlgorithm::ES512], true) => $ec[$algorithm->value]['private'],
            default => $rsa['private'],
        };
        $signer = Jws::signer($key, $algorithm, 'interop-' . strtolower($algorithm->value));
        $jws[$algorithm->value] = [
            'compact' => $signer->signCompact(INTEROP_PAYLOAD),
            'flattened' => $signer->signFlattened(INTEROP_PAYLOAD),
        ];
    }

    $psSigner = Jws::signer($rsa['private'], AsymmetricJwtAlgorithm::PS256, 'interop-ps256');
    $edSigner = Jws::signer($ed['private'], AsymmetricJwtAlgorithm::EDDSA, 'interop-eddsa');
    $detachedSigner = Jws::signer($hmac['HS256'], SymmetricJwtAlgorithm::HS256, 'interop-rfc7797');

    $jwe = [];
    foreach (JweKeyManagementAlgorithm::cases() as $algorithm) {
        $key = match ($algorithm) {
            JweKeyManagementAlgorithm::DIRECT,
            JweKeyManagementAlgorithm::A256KW,
            JweKeyManagementAlgorithm::A256GCMKW => $symmetricJwe[$algorithm->value],
            JweKeyManagementAlgorithm::RSA_OAEP_256 => $rsa['public'],
            JweKeyManagementAlgorithm::ECDH_ES,
            JweKeyManagementAlgorithm::ECDH_ES_A256KW => $x25519['public'],
        };
        $service = new Jwe($key, $algorithm, keyId: 'interop-jwe');
        $jwe[$algorithm->value] = [
            'compact' => $service->encryptCompact(INTEROP_PAYLOAD),
            'flattened' => $service->encryptFlattened(INTEROP_PAYLOAD),
        ];
    }

    $generalJwe = [];
    foreach ([
        JweKeyManagementAlgorithm::A256KW,
        JweKeyManagementAlgorithm::A256GCMKW,
        JweKeyManagementAlgorithm::RSA_OAEP_256,
        JweKeyManagementAlgorithm::ECDH_ES_A256KW,
    ] as $algorithm) {
        $key = match ($algorithm) {
            JweKeyManagementAlgorithm::A256KW,
            JweKeyManagementAlgorithm::A256GCMKW => $symmetricJwe[$algorithm->value],
            JweKeyManagementAlgorithm::RSA_OAEP_256 => $rsa['public'],
            default => $x25519['public'],
        };
        $generalJwe[$algorithm->value] = new Jwe($key, $algorithm)->encryptGeneral(
            INTEROP_PAYLOAD,
            [['key' => $key, 'kid' => 'interop-recipient']],
        );
    }

    return [
        'payload' => INTEROP_PAYLOAD,
        'keys' => [
            'hmac' => array_map(Base64Url::encode(...), $hmac),
            'rsa' => $rsa,
            'ec' => $ec,
            'ed25519' => [
                'private' => Base64Url::encode($ed['private']),
                'public' => Base64Url::encode($ed['public']),
                'private_jwk' => $jwks->exportOkpPrivateKey($ed['private'], 'interop-eddsa'),
                'public_jwk' => $jwks->exportOkpPublicKey($ed['public'], 'interop-eddsa'),
            ],
            'x25519' => [
                'private' => Base64Url::encode($x25519['private']),
                'public' => Base64Url::encode($x25519['public']),
                'private_jwk' => $jwks->exportOkpPrivateKey(
                    $x25519['private'],
                    'interop-x25519',
                    JweKeyManagementAlgorithm::ECDH_ES->value,
                    'X25519',
                ),
                'public_jwk' => $jwks->exportOkpPublicKey(
                    $x25519['public'],
                    'interop-x25519',
                    JweKeyManagementAlgorithm::ECDH_ES->value,
                    'X25519',
                ),
            ],
            'jwe' => array_map(Base64Url::encode(...), $symmetricJwe),
        ],
        'epicrypt' => [
            'jws' => $jws,
            'jws_general' => Jws::signGeneral(INTEROP_PAYLOAD, [$psSigner, $edSigner]),
            'jws_rfc7797_detached' => $detachedSigner->signFlattened(
                INTEROP_PAYLOAD,
                detached: true,
                base64Payload: false,
            ),
            'jwe' => $jwe,
            'jwe_general' => $generalJwe,
        ],
    ];
}

/**
 * @param array<string, mixed> $fixtures
 * @param array<string, mixed> $candidate
 * @throws \RuntimeException
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 */
function assertInteroperable(array $fixtures, array $candidate): void
{
    $keys = interopObject($fixtures['keys'] ?? null);
    assertInteropJws($keys, $candidate);
    assertInteropJwe($keys, $candidate);
}

/**
 * @param array<string, mixed> $keys
 * @param array<string, mixed> $candidate
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 * @throws \RuntimeException
 */
function assertInteropJws(array $keys, array $candidate): void
{
    $jws = interopObject($candidate['jws'] ?? null);
    foreach (SymmetricJwtAlgorithm::cases() as $algorithm) {
        $key = Base64Url::decode(interopString(interopObject($keys['hmac'] ?? null), $algorithm->value));
        assertJwsValues($jws, $algorithm, $key);
    }
    foreach (AsymmetricJwtAlgorithm::cases() as $algorithm) {
        $key = match (true) {
            $algorithm->isEdDsa() => Base64Url::decode(interopString(interopObject($keys['ed25519'] ?? null), 'public')),
            str_starts_with($algorithm->value, 'ES') => interopString(interopObject(interopObject($keys['ec'] ?? null)[$algorithm->value] ?? null), 'public'),
            default => interopString(interopObject($keys['rsa'] ?? null), 'public'),
        };
        assertJwsValues($jws, $algorithm, $key);
    }

    $general = $candidate['jws_general'] ?? null;
    if (!is_string($general) || !Jws::verifyGeneral($general, [
        Jws::verifier(interopString(interopObject($keys['rsa'] ?? null), 'public'), AsymmetricJwtAlgorithm::PS256, 'interop-ps256'),
        Jws::verifier(Base64Url::decode(interopString(interopObject($keys['ed25519'] ?? null), 'public')), AsymmetricJwtAlgorithm::EDDSA, 'interop-eddsa'),
    ], 2)) {
        throw new RuntimeException('Independent general JWS was rejected.');
    }
    $detached = $candidate['jws_rfc7797_detached'] ?? null;
    if (!is_string($detached) || !Jws::verifier(
        Base64Url::decode(interopString(interopObject($keys['hmac'] ?? null), 'HS256')),
        SymmetricJwtAlgorithm::HS256,
        'interop-rfc7797',
    )->verifyFlattened($detached, INTEROP_PAYLOAD)) {
        throw new RuntimeException('Independent RFC 7797 JWS was rejected.');
    }

}

/**
 * @param array<string, mixed> $keys
 * @param array<string, mixed> $candidate
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 * @throws \RuntimeException
 */
function assertInteropJwe(array $keys, array $candidate): void
{
    $jwe = interopObject($candidate['jwe'] ?? null);
    foreach (JweKeyManagementAlgorithm::cases() as $algorithm) {
        $key = match ($algorithm) {
            JweKeyManagementAlgorithm::DIRECT,
            JweKeyManagementAlgorithm::A256KW,
            JweKeyManagementAlgorithm::A256GCMKW => Base64Url::decode(interopString(interopObject($keys['jwe'] ?? null), $algorithm->value)),
            JweKeyManagementAlgorithm::RSA_OAEP_256 => interopString(interopObject($keys['rsa'] ?? null), 'private'),
            JweKeyManagementAlgorithm::ECDH_ES,
            JweKeyManagementAlgorithm::ECDH_ES_A256KW => Base64Url::decode(interopString(interopObject($keys['x25519'] ?? null), 'private')),
        };
        $service = new Jwe($key, $algorithm, keyId: 'interop-jwe');
        foreach (['compact' => 'decryptCompact', 'flattened' => 'decryptFlattened'] as $serialization => $method) {
            $token = interopObject($jwe[$algorithm->value] ?? null)[$serialization] ?? null;
            if (!is_string($token) || $service->{$method}($token) !== INTEROP_PAYLOAD) {
                throw new RuntimeException(sprintf('Independent %s %s was rejected.', $algorithm->value, $serialization));
            }
        }
    }

    assertInteropGeneralJwe($keys, $candidate);
}

/**
 * @param array<string, mixed> $keys
 * @param array<string, mixed> $candidate
 * @throws \RuntimeException
 */
function assertInteropGeneralJwe(array $keys, array $candidate): void
{
    $generalJwe = interopObject($candidate['jwe_general'] ?? null);
    foreach ($generalJwe as $algorithmValue => $token) {
        $algorithm = JweKeyManagementAlgorithm::from($algorithmValue);
        $key = match ($algorithm) {
            JweKeyManagementAlgorithm::A256KW,
            JweKeyManagementAlgorithm::A256GCMKW => Base64Url::decode(interopString(interopObject($keys['jwe'] ?? null), $algorithm->value)),
            JweKeyManagementAlgorithm::RSA_OAEP_256 => interopString(interopObject($keys['rsa'] ?? null), 'private'),
            JweKeyManagementAlgorithm::ECDH_ES_A256KW => Base64Url::decode(interopString(interopObject($keys['x25519'] ?? null), 'private')),
            default => throw new RuntimeException('Unexpected independent general JWE algorithm.'),
        };
        if (!is_string($token) || new Jwe($key, $algorithm)->decryptGeneral($token, 'interop-recipient') !== INTEROP_PAYLOAD) {
            throw new RuntimeException(sprintf('Independent general %s JWE was rejected.', $algorithm->value));
        }
    }
}

/**
 * @param array<string, mixed> $values
 * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
 * @throws \RuntimeException
 */
function assertJwsValues(
    array $values,
    SymmetricJwtAlgorithm|AsymmetricJwtAlgorithm $algorithm,
    string $key,
): void {
    $verifier = Jws::verifier($key, $algorithm, 'interop-' . strtolower($algorithm->value));
    $entry = interopObject($values[$algorithm->value] ?? null);
    $compact = $entry['compact'] ?? null;
    $flattened = $entry['flattened'] ?? null;
    if (!is_string($compact) || !$verifier->verifyCompact($compact)) {
        throw new RuntimeException(sprintf('Independent %s compact JWS was rejected.', $algorithm->value));
    }
    if (!is_string($flattened) || !$verifier->verifyFlattened($flattened)) {
        throw new RuntimeException(sprintf('Independent %s flattened JWS was rejected.', $algorithm->value));
    }
}

/**
 * @return array<string, mixed>
 * @throws \RuntimeException
 */
function interopObject(mixed $value): array
{
    if (!is_array($value)) {
        throw new RuntimeException('Expected an interoperability object.');
    }
    $result = [];
    foreach ($value as $name => $entry) {
        if (!is_string($name)) {
            throw new RuntimeException('Invalid interoperability object key.');
        }
        $result[$name] = $entry;
    }

    return $result;
}

/**
 * @param array<string, mixed> $object
 * @throws \RuntimeException
 */
function interopString(array $object, string $name): string
{
    $value = $object[$name] ?? null;
    if (!is_string($value)) {
        throw new RuntimeException('Invalid interoperability string: ' . $name);
    }

    return $value;
}

$arguments = $argv ?? [];
$operation = $arguments[1] ?? '';
if ($operation === 'produce' && count($arguments) === 2) {
    writeDocument('epicrypt-jose.json', produceFixtures());
    fwrite(STDOUT, "Epicrypt JOSE fixtures generated.\n");
} elseif ($operation === 'consume' && count($arguments) === 2) {
    assertInteroperable(readDocument('epicrypt-jose.json'), readDocument('independent-jose.json'));
    fwrite(STDOUT, "Independent JOSE fixtures accepted by Epicrypt.\n");
} else {
    throw new InvalidArgumentException(
        'Usage: php tests/Interop/epicrypt.php produce | consume (in a private fixture directory)',
    );
}
