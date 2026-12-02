<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt;

use Infocyph\Epicrypt\Exception\Token\KeyResolutionException;
use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Runwire\Exception\CancelledException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** Host-owned transport that binds a remote JOSE request to approved numeric peers. */
interface RemoteJoseTransportInterface
{
    /**
     * Connect only to an approved numeric peer and verify its actual connected
     * identity before transmitting request bytes. Reject requests whose URI or target
     * differs from the approved URI. Preserve the original HTTP
     * authority and TLS hostname verification. Do not independently resolve,
     * automatically redirect, or use a proxy that cannot enforce this policy.
     * Apply bounded network timeouts and propagate caller cancellation.
     *
     * @param string $approvedUri Exact URI approved by the destination policy.
     * @param non-empty-list<string> $approvedPeers Exact validated addresses for this request.
     * @throws RemoteJosePolicyException For a destination or peer identity denial.
     * @throws ClientExceptionInterface For an ordinary HTTP transport failure.
     * @throws KeyResolutionException For an ordinary bounded resource transfer failure.
     * @throws CancelledException When borrowed execution is cancelled.
     */
    public function sendRequestToApprovedPeers(
        RequestInterface $request,
        string $approvedUri,
        array $approvedPeers,
        ?RunwireExecutionContext $context = null,
    ): ResponseInterface;
}
