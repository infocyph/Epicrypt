<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\RemoteJosePolicyException;

/** @internal Shared public-unicast destination policy for remote JOSE resources. */
final class PublicUnicastAddress
{
    public static function allows(string $address): bool
    {
        $packed = inet_pton($address);
        if (!is_string($packed)) {
            return false;
        }

        if (strlen($packed) === 16) {
            if (substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                $mapped = inet_ntop(substr($packed, 12));

                return is_string($mapped) && self::allows($mapped);
            }

            return ord($packed[0]) !== 0xff
                && !str_starts_with($packed, "\x00\x64\xff\x9b")
                && !str_starts_with($packed, "\x20\x02")
                && !str_starts_with($packed, "\x20\x01\x00\x00")
                && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === $address;
        }

        return strlen($packed) === 4
            && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === $address
            && (ord($packed[0]) < 224 || ord($packed[0]) > 239);
    }

    /** Reject ambiguous numeric DNS spellings before any resolver or transport call. */
    public static function allowsHostname(string $host): bool
    {
        return strtolower(rtrim($host, '.')) !== 'localhost'
            && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === $host
            && preg_match('/(?:^|\.)(?:[0-9]+|0x[0-9a-f]+)\.?\z/Di', $host) === 0;
    }

    /** Return an equivalent packed representation for IPv4 and mapped IPv6 peers. */
    public static function canonical(string $address): ?string
    {
        $packed = inet_pton($address);
        if ($packed === false) {
            return null;
        }

        return strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff"
            ? substr($packed, 12)
            : $packed;
    }

    /**
     * @param array<array-key, mixed> $addresses Untrusted runtime resolver output.
     * @return non-empty-list<string>
     * @throws RemoteJosePolicyException
     */
    public static function validatePeers(array $addresses): array
    {
        if ($addresses === [] || count($addresses) > 64 || !array_is_list($addresses)) {
            throw new RemoteJosePolicyException('Remote JOSE host did not resolve to an allowed address list.');
        }
        foreach ($addresses as $address) {
            if (!is_string($address) || !PublicUnicastAddress::allows($address)) {
                throw new RemoteJosePolicyException('Remote JOSE host resolved to a disallowed address.');
            }
        }

        return $addresses;
    }
}
