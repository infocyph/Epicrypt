<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Internal;

use Infocyph\Epicrypt\Exception\ConfigurationException;

final class Json
{
    /**
     * @return array<string, mixed>
     * @throws ConfigurationException
     * @throws \JsonException
     */
    public static function decodeToArray(#[\SensitiveParameter] string $json): array
    {
        $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new ConfigurationException('JSON payload must decode to an object.');
        }

        $result = [];
        foreach ($decoded as $key => $value) {
            if (!is_string($key)) {
                throw new ConfigurationException('JSON payload keys must be strings.');
            }
            $result[$key] = $value;
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $payload
     * @throws \JsonException
     */
    public static function encode(#[\SensitiveParameter] array $payload): string
    {
        return json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /**
     * @param int<1, 2147483647> $depth
     * @throws \JsonException
     */
    public static function encodeValue(mixed $value, int $depth): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR, $depth);
    }
}
