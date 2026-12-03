<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Internal;

use Infocyph\Epicrypt\Exception\ConfigurationException;

final class Base64Url
{
    /** @throws ConfigurationException */
    public static function decode(#[\SensitiveParameter] string $data): string
    {
        if ($data === '' || preg_match('/\A[A-Za-z0-9_-]+\z/D', $data) !== 1) {
            throw new ConfigurationException('Invalid base64url data.');
        }

        // Unpadded Base64URL must have zero unused bits in its final sextet.
        $canonical = match (strlen($data) % 4) {
            0 => true,
            2 => str_contains('AQgw', $data[-1]),
            3 => str_contains('AEIMQUYcgkosw048', $data[-1]),
            default => false,
        };
        if (!$canonical) {
            throw new ConfigurationException('Invalid base64url data.');
        }

        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        if ($decoded === false) {
            throw new ConfigurationException('Invalid base64url data.');
        }

        return $decoded;
    }

    public static function encode(#[\SensitiveParameter] string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
