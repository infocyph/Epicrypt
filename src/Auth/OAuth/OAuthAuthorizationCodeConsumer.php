<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Auth\OAuth;

use Infocyph\Epicrypt\Exception\Token\InvalidTokenException;
use Infocyph\Epicrypt\Internal\Clock\SystemClock;
use Psr\Clock\ClockInterface;

final readonly class OAuthAuthorizationCodeConsumer
{
    public function __construct(
        private AuthorizationCodeArtifact $artifact,
        private AuthorizationCodeStoreInterface $codes,
        private OAuthAuthorizationStoreInterface $authorizations,
        private ClockInterface $clock = new SystemClock(),
    ) {}

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \JsonException
     */
    public function consume(
        #[\SensitiveParameter]
        string $token,
        string $clientId,
        string $redirectUri,
        #[\SensitiveParameter]
        string $pkceVerifier,
    ): OAuthAuthorizationCodeConsumeResult {
        try {
            $code = $this->artifact->decrypt($token);
        } catch (InvalidTokenException) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::INVALID);
        }

        if (!$code->matchesClient($clientId)) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::CLIENT_MISMATCH);
        }
        if (!$code->matchesRedirectUri($redirectUri)) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::REDIRECT_MISMATCH);
        }
        if (!$code->matchesPkceVerifier($pkceVerifier)) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::PKCE_MISMATCH);
        }

        return $this->consumeBoundCode($code);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \JsonException
     */
    private function consumeBoundCode(AuthorizationCode $code): OAuthAuthorizationCodeConsumeResult
    {
        $authorization = $this->matchingAuthorization($code);
        $now = $this->clock->now()->getTimestamp();
        if ($authorization === null || !$authorization->isActive($now)) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::AUTHORIZATION_INACTIVE);
        }

        if ($now >= $code->expiresAt) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::EXPIRED);
        }

        $status = $this->codes->consume(AuthorizationCodeRecord::fromCode($code), $now);
        if ($status !== AuthorizationCodeConsumeStatus::CONSUMED) {
            return OAuthAuthorizationCodeConsumeResult::failure(match ($status) {
                AuthorizationCodeConsumeStatus::REPLAYED => OAuthAuthorizationCodeConsumeStatus::REPLAYED,
                AuthorizationCodeConsumeStatus::EXPIRED => OAuthAuthorizationCodeConsumeStatus::EXPIRED,
                default => OAuthAuthorizationCodeConsumeStatus::INVALID,
            });
        }

        $authorization = $this->matchingAuthorization($code);
        $now = $this->clock->now()->getTimestamp();
        if ($authorization === null || !$authorization->isActive($now)) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::AUTHORIZATION_INACTIVE);
        }

        if ($now >= $code->expiresAt) {
            return OAuthAuthorizationCodeConsumeResult::failure(OAuthAuthorizationCodeConsumeStatus::EXPIRED);
        }

        return OAuthAuthorizationCodeConsumeResult::success($code, $authorization);
    }

    private function matchingAuthorization(AuthorizationCode $code): ?OAuthAuthorizationRecord
    {
        $authorization = $this->authorizations->find($code->authorizationId);

        return $authorization !== null && $authorization->matchesCode($code) ? $authorization : null;
    }
}
