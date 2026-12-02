<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Support;

use Http\Mock\Client;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseTransportInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** In-memory test double; does not open any network connection. */
final class RemoteJoseMockTransport extends Client implements RemoteJoseTransportInterface
{
    /** @var list<non-empty-list<string>> */
    public array $approvedPeerSets = [];

    /**
     * @param non-empty-list<string> $approvedPeers
     * @throws ClientExceptionInterface
     */
    #[\Override]
    public function sendRequestToApprovedPeers(
        RequestInterface $request,
        array $approvedPeers,
        ?RunwireExecutionContext $context = null,
    ): ResponseInterface {
        $context?->assertActive();
        $this->approvedPeerSets[] = $approvedPeers;

        return $this->sendRequest($request);
    }
}
