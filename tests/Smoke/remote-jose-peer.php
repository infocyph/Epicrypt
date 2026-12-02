<?php

declare(strict_types=1);

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Token\Jwt\CurlRemoteJoseTransport;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwks;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwksConfiguration;
use Nyholm\Psr7\Factory\Psr17Factory;

if (gethostbyname('issuer.example') !== '127.0.0.2') {
    throw new RuntimeException('Independent DNS control does not point at the private listener.');
}

$factory = new Psr17Factory();
$transport = new CurlRemoteJoseTransport($factory, $factory, maximumResponseBytes: 1024, timeoutMilliseconds: 3000);
$resolver = new class implements RemoteJoseHostResolverInterface {
    /** @var list<string> */
    public array $answers = ['8.8.8.8'];

    #[\Override]
    public function resolve(string $hostname): array
    {
        unset($hostname);

        return $this->answers;
    }
};
$issuer = 'https://issuer.example:19443';
$remote = new RemoteJwks($transport, $factory, new RemoteJwksConfiguration($issuer, $issuer . '/jwks'), hostResolver: $resolver);

if ($remote->load() !== ['keys' => []]) {
    throw new RuntimeException('Approved IPv4 positive control failed.');
}

$resolver->answers = ['127.0.0.2'];
try {
    $remote->load(true);
    throw new RuntimeException('Private DNS rebinding was accepted.');
} catch (RemoteJosePolicyException) {
}

$resolver->answers = ['8.8.8.8', '127.0.0.2'];
try {
    $remote->load(true);
    throw new RuntimeException('Mixed public/private answers were accepted.');
} catch (RemoteJosePolicyException) {
}

$resolver->answers = ['8.8.8.8'];
$redirect = new RemoteJwks($transport, $factory, new RemoteJwksConfiguration($issuer, $issuer . '/redirect'), hostResolver: $resolver);
try {
    $redirect->load();
    throw new RuntimeException('Remote redirect was followed or accepted.');
} catch (RemoteJosePolicyException) {
}

$oversized = new RemoteJwks($transport, $factory, new RemoteJwksConfiguration($issuer, $issuer . '/oversized'), hostResolver: $resolver);
try {
    $oversized->load();
    throw new RuntimeException('Oversized remote response was accepted.');
} catch (KeyResolutionException) {
}

$wrongHost = 'https://other.example:19443';
$mismatch = new RemoteJwks($transport, $factory, new RemoteJwksConfiguration($wrongHost, $wrongHost . '/jwks'), hostResolver: $resolver);
try {
    $mismatch->load();
    throw new RuntimeException('TLS hostname mismatch was accepted.');
} catch (RemoteJosePolicyException) {
}

try {
    $transport->sendRequestToApprovedPeers($factory->createRequest('GET', 'https://127.0.0.2:19443/jwks'), ['8.8.8.8']);
    throw new RuntimeException('Unapproved literal destination was accepted.');
} catch (RemoteJosePolicyException) {
}

foreach (['https://127.1:19443/jwks', 'https://0x7f000001:19443/jwks'] as $ambiguous) {
    try {
        $transport->sendRequestToApprovedPeers($factory->createRequest('GET', $ambiguous), ['8.8.8.8']);
        throw new RuntimeException('Ambiguous numeric destination was accepted.');
    } catch (RemoteJosePolicyException) {
    }
}

$resolver->answers = ['2606:4700:4700::1111'];
if ($remote->load(true) !== ['keys' => []]) {
    throw new RuntimeException('Approved IPv6 positive control failed.');
}

fwrite(STDOUT, "Approved peer and TLS regression passed.\n");
