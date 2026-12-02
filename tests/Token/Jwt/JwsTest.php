<?php

declare(strict_types=1);

use Infocyph\Epicrypt\Certificate\KeyPairGenerator;
use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Token\Jwt\Enum\AsymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Enum\SymmetricJwtAlgorithm;
use Infocyph\Epicrypt\Token\Jwt\Jws;

it('supports compact detached and RFC 7797 JWS', function () {
    $key = random_bytes(64);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS512, 'webhook');
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS512, 'webhook');

    $compact = $signer->signCompact('invoice=42');
    $detached = $signer->signCompact('invoice=42', detached: true);
    $unencoded = $signer->signCompact('invoice=42', detached: true, base64Payload: false);

    expect($verifier->verifyCompact($compact))->toBeTrue()
        ->and($verifier->verifyCompact($detached, 'invoice=42'))->toBeTrue()
        ->and($verifier->verifyCompact($unencoded, 'invoice=42'))->toBeTrue()
        ->and($verifier->verifyCompact($unencoded, 'invoice=43'))->toBeFalse();
});

it('supports flattened and threshold general JWS across algorithms', function () {
    $rsa = KeyPairGenerator::rsa()->generate();
    $ed = KeyPairGenerator::sodiumSign()->generate();
    $rsaSigner = Jws::signer($rsa['private'], AsymmetricJwtAlgorithm::PS256, 'rsa');
    $rsaVerifier = Jws::verifier($rsa['public'], AsymmetricJwtAlgorithm::PS256, 'rsa');
    $edSigner = Jws::signer($ed['private'], AsymmetricJwtAlgorithm::EDDSA, 'ed');
    $edVerifier = Jws::verifier($ed['public'], AsymmetricJwtAlgorithm::EDDSA, 'ed');

    $flattened = $rsaSigner->signFlattened('release-manifest');
    $general = Jws::signGeneral('release-manifest', [$rsaSigner, $edSigner]);

    expect($rsaVerifier->verifyFlattened($flattened))->toBeTrue()
        ->and(Jws::verifyGeneral($general, [$rsaVerifier, $edVerifier], 2))->toBeTrue()
        ->and(Jws::verifyGeneral($general, [$rsaVerifier], 1))->toBeTrue();
});

it('rejects unknown critical headers and protected header confusion', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);
    $valid = json_decode($signer->signFlattened('payload'), true, 8, JSON_THROW_ON_ERROR);
    if (!is_array($valid)) {
        throw new RuntimeException('Invalid flattened JWS fixture.');
    }
    $valid['header'] = ['alg' => 'HS256'];

    expect($verifier->verifyFlattened(json_encode($valid, JSON_THROW_ON_ERROR)))->toBeFalse();
});

it('distinguishes embedded and detached empty payloads', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);
    $embedded = $signer->signCompact('');
    $detached = $signer->signCompact('', detached: true);
    $flattenedEmbedded = $signer->signFlattened('');
    $flattenedDetached = $signer->signFlattened('', detached: true);

    expect($verifier->verifyCompact($embedded))->toBeTrue()
        ->and($verifier->verifyCompact($detached, ''))->toBeTrue()
        ->and($verifier->verifyFlattened($flattenedEmbedded))->toBeTrue()
        ->and($verifier->verifyFlattened($flattenedDetached, ''))->toBeTrue();
});

it('bounds general JWS signers signatures verifiers and thresholds', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);

    expect(fn () => Jws::signGeneral('payload', []))->toThrow(ConfigurationException::class)
        ->and(fn () => Jws::signGeneral('payload', array_fill(0, 33, $signer)))
        ->toThrow(ConfigurationException::class);

    $general = Jws::signGeneral('payload', [$signer]);
    expect(fn () => Jws::verifyGeneral($general, [], 1))->toThrow(ConfigurationException::class)
        ->and(fn () => Jws::verifyGeneral($general, array_fill(0, 33, $verifier), 1))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => Jws::verifyGeneral($general, [$verifier], 0))
        ->toThrow(ConfigurationException::class);

    $document = json_decode($general, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($document) || !is_array($document['signatures'] ?? null) || !isset($document['signatures'][0])) {
        throw new RuntimeException('Invalid general JWS fixture.');
    }
    $document['signatures'] = array_fill(0, 33, $document['signatures'][0]);
    expect(Jws::verifyGeneral(json_encode($document, JSON_THROW_ON_ERROR), [$verifier], 1))->toBeFalse();
});

it('rejects invalid RFC 7797 header combinations and periods in embedded unencoded payloads', function () {
    $signer = Jws::signer(random_bytes(32), SymmetricJwtAlgorithm::HS256);

    expect(fn () => $signer->signCompact('a.b', base64Payload: false))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $signer->signCompact('payload', ['b64' => false]))
        ->toThrow(ConfigurationException::class)
        ->and(fn () => $signer->signCompact('payload', ['crit' => ['unknown']]))
        ->toThrow(ConfigurationException::class);
});

it('rejects JWS EC keys whose curve does not match the selected algorithm', function (string $curve, AsymmetricJwtAlgorithm $algorithm) {
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    if ($key === false || !openssl_pkey_export($key, $private) || $private === '') {
        throw new RuntimeException('Unable to export EC fixture private key.');
    }
    /** @var string $private Native output after successful export. */
    $details = openssl_pkey_get_details($key);
    if ($details === false || !is_string($details['key'] ?? null)) {
        throw new RuntimeException('Unable to export EC fixture public key.');
    }
    $public = $details['key'];

    expect(fn () => Jws::signer($private, $algorithm))->toThrow(ConfigurationException::class)
        ->and(fn () => Jws::verifier($public, $algorithm))->toThrow(ConfigurationException::class);
})->with([
    'P-256 with ES384' => ['prime256v1', AsymmetricJwtAlgorithm::ES384],
    'P-256 with ES512' => ['prime256v1', AsymmetricJwtAlgorithm::ES512],
    'P-384 with ES256' => ['secp384r1', AsymmetricJwtAlgorithm::ES256],
    'P-384 with ES512' => ['secp384r1', AsymmetricJwtAlgorithm::ES512],
    'P-521 with ES256' => ['secp521r1', AsymmetricJwtAlgorithm::ES256],
    'P-521 with ES384' => ['secp521r1', AsymmetricJwtAlgorithm::ES384],
    'secp256k1 with ES256' => ['secp256k1', AsymmetricJwtAlgorithm::ES256],
]);

it('round trips JWS with each matching JOSE EC curve', function (string $curve, AsymmetricJwtAlgorithm $algorithm) {
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    if ($key === false || !openssl_pkey_export($key, $private) || $private === '') {
        throw new RuntimeException('Unable to export EC fixture private key.');
    }
    /** @var string $private Native output after successful export. */
    $details = openssl_pkey_get_details($key);
    if ($details === false || !is_string($details['key'] ?? null)) {
        throw new RuntimeException('Unable to export EC fixture public key.');
    }
    $public = $details['key'];
    $signer = Jws::signer($private, $algorithm);
    $verifier = Jws::verifier($public, $algorithm);

    expect($verifier->verifyCompact($signer->signCompact('curve-bound payload')))->toBeTrue()
        ->and($verifier->verifyCompact($signer->signCompact('curve-bound payload', detached: true), 'altered payload'))->toBeFalse();
})->with([
    'P-256 with ES256' => ['prime256v1', AsymmetricJwtAlgorithm::ES256],
    'P-384 with ES384' => ['secp384r1', AsymmetricJwtAlgorithm::ES384],
    'P-521 with ES512' => ['secp521r1', AsymmetricJwtAlgorithm::ES512],
]);

it('counts distinct verification keys rather than duplicate verifier slots or kid aliases', function () {
    $key = random_bytes(64);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256, 'first');
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256, 'first');
    $alias = Jws::signer($key, SymmetricJwtAlgorithm::HS512, 'second');
    $aliasVerifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS512, 'second');
    $duplicate = Jws::signGeneral('payload', [$signer, $signer]);
    $aliased = Jws::signGeneral('payload', [$signer, $alias]);

    expect(Jws::verifyGeneral($duplicate, [$verifier, $verifier], 2))->toBeFalse()
        ->and(Jws::verifyGeneral($duplicate, [$verifier, Jws::verifier($key, SymmetricJwtAlgorithm::HS256, 'first')], 2))->toBeFalse()
        ->and(Jws::verifyGeneral($aliased, [$verifier, $aliasVerifier], 2))->toBeFalse()
        ->and(Jws::verifyGeneral($aliased, [$verifier, $aliasVerifier], 1))->toBeTrue();
});

it('does not count one asymmetric key under two algorithms or key identifiers', function () {
    $pair = KeyPairGenerator::rsa()->generate();
    $document = Jws::signGeneral('payload', [
        Jws::signer($pair['private'], AsymmetricJwtAlgorithm::RS256, 'one'),
        Jws::signer($pair['private'], AsymmetricJwtAlgorithm::PS256, 'two'),
    ]);
    $verifiers = [
        Jws::verifier($pair['public'], AsymmetricJwtAlgorithm::RS256, 'one'),
        Jws::verifier($pair['public'], AsymmetricJwtAlgorithm::PS256, 'two'),
    ];

    expect(Jws::verifyGeneral($document, $verifiers, 2))->toBeFalse()
        ->and(Jws::verifyGeneral($document, $verifiers, 1))->toBeTrue();
});

it('never substitutes embedded JSON JWS content for a caller-supplied detached payload', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);
    $flattened = $signer->signFlattened('approved');
    $general = Jws::signGeneral('approved', [$signer]);

    expect($verifier->verifyFlattened($flattened, 'different'))->toBeFalse()
        ->and($verifier->verifyFlattened($flattened, 'approved'))->toBeFalse()
        ->and($verifier->verifyFlattened($flattened))->toBeTrue()
        ->and(Jws::verifyGeneral($general, [$verifier], 1, 'different'))->toBeFalse()
        ->and(Jws::verifyGeneral($general, [$verifier], 1, 'approved'))->toBeFalse()
        ->and(Jws::verifyGeneral($general, [$verifier], 1))->toBeTrue()
        ->and(Jws::verifyGeneral(Jws::signGeneral('approved', [$signer], detached: true), [$verifier], 1, 'approved'))->toBeTrue();
});

it('rejects compact JWS inputs with surplus delimiter fields', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);
    $valid = $signer->signCompact('payload');

    expect($verifier->verifyCompact($valid))->toBeTrue()
        ->and($verifier->verifyCompact($valid . '.extra'))->toBeFalse()
        ->and($verifier->verifyCompact($valid . str_repeat('.', 100_000)))->toBeFalse();
});

it('rejects a present null JWS key identifier without requiring an identifier', function () {
    $key = random_bytes(32);
    $signer = Jws::signer($key, SymmetricJwtAlgorithm::HS256);
    $verifier = Jws::verifier($key, SymmetricJwtAlgorithm::HS256);
    $header = sodium_bin2base64('{"alg":"HS256","kid":null}', SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    $payload = sodium_bin2base64('payload', SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    $input = $header . '.' . $payload;
    $signature = sodium_bin2base64(hash_hmac('sha256', $input, $key, true), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

    expect($verifier->verifyCompact($input . '.' . $signature))->toBeFalse()
        ->and($verifier->verifyCompact($signer->signCompact('payload')))->toBeTrue()
        ->and(fn () => $signer->signCompact('payload', ['kid' => null]))->toThrow(ConfigurationException::class);
});
