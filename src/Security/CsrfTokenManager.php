<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Security;

use Infocyph\Epicrypt\Internal\Clock\SystemClock;
use Infocyph\Epicrypt\Internal\SecurityPolicy;
use Infocyph\Epicrypt\Internal\SignedPayloadCodec;
use Infocyph\Epicrypt\Security\Enum\SecurityTokenPurpose;
use Psr\Clock\ClockInterface;

final readonly class CsrfTokenManager
{
    private SignedPayloadCodec $codec;

    /** @throws \Infocyph\Epicrypt\Exception\ConfigurationException */
    public function __construct(
        #[\SensitiveParameter]
        string $secret,
        private int $ttlSeconds = 3600,
        private ClockInterface $clock = new SystemClock(),
    ) {
        SecurityPolicy::assertTtl($this->ttlSeconds, 86400, 'CSRF token TTL');
        $this->codec = new SignedPayloadCodec($secret, clock: $this->clock);
    }

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Token\InvalidTokenException
     * @throws \JsonException
     */
    public function issueToken(string $sessionId): string
    {
        SecurityPolicy::assertIdentifier($sessionId, 'CSRF session ID');
        $purpose = SecurityTokenPurpose::CSRF->value;
        $now = $this->clock->now()->getTimestamp();

        return $this->codec->issue([
            'sid' => $sessionId,
            'nonce' => bin2hex(random_bytes(16)),
        ], $now + $this->ttlSeconds, $purpose, $now);
    }

    public function verifyToken(string $sessionId, #[\SensitiveParameter] string $token): bool
    {
        try {
            SecurityPolicy::assertIdentifier($sessionId, 'CSRF session ID');
            $claims = $this->codec->verify($token, SecurityTokenPurpose::CSRF->value, requireExpiry: true);

            return isset($claims['sid']) && is_string($claims['sid']) && hash_equals($claims['sid'], $sessionId);
        } catch (\Throwable) {
            return false;
        }
    }
}
