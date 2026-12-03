<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Auth\OAuth;

use LogicException;

final readonly class OAuthAuthorizationResult
{
    private function __construct(
        public ?OAuthAuthorizationRequest $request,
        public ?OAuthClient $client,
        public ?OAuthProtocolError $error,
    ) {}

    public static function accepted(OAuthAuthorizationRequest $request, OAuthClient $client): self
    {
        return new self($request, $client, null);
    }

    public static function rejected(OAuthProtocolError $error): self
    {
        return new self(null, null, $error);
    }

    /** @throws LogicException */
    public function acceptedRequest(): OAuthAuthorizationRequest
    {
        if ($this->request === null) {
            throw new LogicException('OAuth authorization result does not contain an accepted request.');
        }

        return $this->request;
    }

    /**
     * @throws LogicException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function interaction(): OAuthAuthorizationInteraction
    {
        if (!$this->request instanceof OAuthAuthorizationRequest || !$this->client instanceof OAuthClient) {
            throw new LogicException('OAuth authorization result does not contain an accepted interaction.');
        }

        return OAuthAuthorizationInteraction::authenticationRequired($this->request, $this->client);
    }
}
