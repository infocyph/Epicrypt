<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Security;

use Infocyph\Epicrypt\Exception\ConfigurationException;
use Infocyph\Epicrypt\Security\Support\SignedUrlGuard;

final class SignedUrlOptions
{
    /**
     * @param array<int, mixed>|null $allowedHosts
     * @throws ConfigurationException
     */
    public function __construct(
        public ?string $method = null,
        public bool $bindHost = true,
        public bool $bindScheme = true,
        public bool $allowAbsoluteUrls = true,
        public bool $allowRelativeUrls = false,
        public bool $allowArrayParameters = false,
        public ?array $allowedHosts = null,
    ) {
        if ($this->method !== null) {
            $this->method = strtoupper(trim($this->method));
            if (!SignedUrlGuard::isValidHttpMethod($this->method)) {
                throw new ConfigurationException('Signed URL method binding must use valid HTTP token syntax.');
            }
        }

        if ($this->allowedHosts !== null) {
            $this->allowedHosts = self::normalizeAllowedHosts($this->allowedHosts);
        }
    }

    /**
     * @param array<int, mixed> $hosts
     * @return non-empty-list<string>
     * @throws ConfigurationException
     */
    private static function normalizeAllowedHosts(array $hosts): array
    {
        $normalizedHosts = [];
        foreach ($hosts as $host) {
            if (!is_string($host)) {
                throw new ConfigurationException('Signed URL allowedHosts must contain only non-empty strings.');
            }

            $normalized = strtolower(trim($host));
            if ($normalized === '') {
                throw new ConfigurationException('Signed URL allowedHosts must contain only non-empty strings.');
            }

            $normalizedHosts[] = $normalized;
        }

        if ($normalizedHosts === []) {
            throw new ConfigurationException('Signed URL allowedHosts must not be empty when provided.');
        }

        return array_values(array_unique($normalizedHosts));
    }
}
