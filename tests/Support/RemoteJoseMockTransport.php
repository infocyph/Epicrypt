<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Support;

use Http\Mock\Client;
use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;
use Infocyph\Epicrypt\Token\Jwt\RemoteJoseTransportInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ResponseFactoryInterface;

/** In-memory test double; does not open any network connection. */
final class RemoteJoseMockTransport implements RemoteJoseTransportInterface
{
    /** @var list<non-empty-list<string>> */
    public array $approvedPeerSets = [];

    /** @var list<string> */
    public array $approvedUris = [];

    private Client $client;

    public function __construct(ResponseFactoryInterface $factory)
    {
        $this->client = new Client($factory);
    }

    public function addResponse(ResponseInterface $response): void
    {
        $this->client->addResponse($response);
    }

    /** @return list<RequestInterface> */
    public function getRequests(): array
    {
        return array_values($this->client->getRequests());
    }

    /**
     * @param non-empty-list<string> $approvedPeers
     * @throws ClientExceptionInterface
     */
    #[\Override]
    public function sendRequestToApprovedPeers(
        RequestInterface $request,
        string $approvedUri,
        array $approvedPeers,
        ?RunwireExecutionContext $context = null,
    ): ResponseInterface {
        $context?->assertActive();
        $this->approvedPeerSets[] = $approvedPeers;
        $this->approvedUris[] = $approvedUri;

        return $this->client->sendRequest($request);
    }
}
