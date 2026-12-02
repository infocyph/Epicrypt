<?php

declare(strict_types=1);

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Token\Jwt\CurlRemoteJoseTransport;
use Infocyph\Epicrypt\Token\Jwt\ContextAwareRemoteJoseHostResolverInterface;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwks;
use Infocyph\Epicrypt\Token\Jwt\RemoteJwksConfiguration;
use Infocyph\Runwire\Exception\CancelledException;
use Infocyph\Runwire\RequestContext;
use Infocyph\Runwire\Runtime\RequestExecutionPolicy;
use Infocyph\Runwire\RuntimeContext;
use Nyholm\Psr7\Factory\Psr17Factory;

if (gethostbyname('issuer.example') !== '127.0.0.2') {
    throw new RuntimeException('Independent DNS control does not point at the private listener.');
}

$factory = new Psr17Factory();
$transport = new CurlRemoteJoseTransport($factory, $factory, maximumResponseBytes: 1024, timeoutMilliseconds: 3000);
$resolver = new class implements ContextAwareRemoteJoseHostResolverInterface {
    /** @var list<string> */
    public array $answers = ['8.8.8.8'];

    #[\Override]
    public function resolve(string $hostname, ?RunwireExecutionContext $context = null): array
    {
        unset($hostname, $context);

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

foreach ([['127.0.0.2'], ['8.8.8.8', '127.0.0.2'], ['::ffff:127.0.0.2'], ['8.8.8.8,127.0.0.2']] as $unapproved) {
    try {
        $transport->sendRequestToApprovedPeers($factory->createRequest('GET', $issuer . '/jwks'), $issuer . '/jwks', $unapproved);
        throw new RuntimeException('Direct transport accepted an invalid or non-public DNS pin.');
    } catch (RemoteJosePolicyException) {
    }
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
    $transport->sendRequestToApprovedPeers($factory->createRequest('GET', 'https://127.0.0.2:19443/jwks'), 'https://127.0.0.2:19443/jwks', ['8.8.8.8']);
    throw new RuntimeException('Unapproved literal destination was accepted.');
} catch (RemoteJosePolicyException) {
}

foreach (['https://127.1:19443/jwks', 'https://0x7f000001:19443/jwks', 'ftp://issuer.example/jwks', 'file:///dev/null'] as $ambiguous) {
    try {
        $transport->sendRequestToApprovedPeers($factory->createRequest('GET', $ambiguous), $ambiguous, ['8.8.8.8']);
        throw new RuntimeException('Ambiguous or non-HTTP destination was accepted.');
    } catch (RemoteJosePolicyException) {
    }
}

$resolver->answers = ['2606:4700:4700::1111'];
if ($remote->load(true) !== ['keys' => []]) {
    throw new RuntimeException('Approved IPv6 positive control failed.');
}

$resolver->answers = ['8.8.8.8'];
$query = new RemoteJwks($transport, $factory, new RemoteJwksConfiguration($issuer, $issuer . '/jwks?key=a%2Fb&version=1'), hostResolver: $resolver);
if ($query->load() !== ['keys' => []]) {
    throw new RuntimeException('Approved origin-form query positive control failed.');
}

try {
    $ambiguousTarget = $factory->createRequest('GET', $issuer . '/jwks')->withRequestTarget('//other.example/jwks');
    $transport->sendRequestToApprovedPeers($ambiguousTarget, $issuer . '/jwks', ['8.8.8.8']);
    throw new RuntimeException('Ambiguous network-path request target was accepted.');
} catch (RemoteJosePolicyException) {
}

try {
    $changed = $factory->createRequest('GET', $wrongHost . '/jwks');
    $transport->sendRequestToApprovedPeers($changed, $issuer . '/jwks', ['8.8.8.8']);
    throw new RuntimeException('Changed approved authority was accepted.');
} catch (RemoteJosePolicyException) {
}

$slowTransport = new CurlRemoteJoseTransport($factory, $factory, maximumResponseBytes: 1024, timeoutMilliseconds: 10_000);
$slow = new RemoteJwks($slowTransport, $factory, new RemoteJwksConfiguration($issuer, $issuer . '/slow'), hostResolver: $resolver);
$runtime = RuntimeContext::standalone();
$request = RequestContext::create($runtime, new RequestExecutionPolicy(maxExecutionSeconds: 1.5));
$context = new RunwireExecutionContext($runtime, $request);
$started = microtime(true);
try {
    $slow->load(context: $context);
    throw new RuntimeException('Borrowed deadline was not enforced during transfer.');
} catch (CancelledException) {
    if (!$request->cancelled() || microtime(true) - $started >= 5.0) {
        throw new RuntimeException('Borrowed deadline did not interrupt the active transfer.');
    }
}
if ($request->completed()) {
    throw new RuntimeException('Remote JOSE completed a caller-owned request.');
}

fwrite(STDOUT, "Approved peer, TLS and active deadline regression passed.\n");
