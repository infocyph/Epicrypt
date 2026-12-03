<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt\Support;

use Infocyph\Epicrypt\Exception\Token\InvalidTokenException;
use Infocyph\Epicrypt\Internal\Base64Url;
use Infocyph\Epicrypt\Internal\Json;
use JsonException;
use Throwable;

/** @internal */
final class JwtToken
{
    public const int MAX_TOKEN_SIZE = JosePolicy::MAX_COMPACT_TOKEN_BYTES;

    /**
     * @return array<string, mixed>
     * @throws InvalidTokenException
     */
    public static function decodeJsonObject(
        #[\SensitiveParameter]
        string $json,
        string $name,
        int $maximumBytes = JosePolicy::MAX_COMPACT_TOKEN_BYTES,
        int $maximumMembers = JosePolicy::MAX_DOCUMENT_MEMBERS,
    ): array {
        try {
            JosePolicy::assertInputSize($json, $maximumBytes, 'JOSE ' . $name);
            self::rejectDuplicateObjectKeys($json, $maximumMembers);
            $decoded = json_decode($json, true, JosePolicy::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            if (!is_array($decoded) || array_is_list($decoded)) {
                throw new JsonException('JOSE JSON payload must decode to an object.');
            }

            $result = [];
            foreach ($decoded as $key => $value) {
                if (!is_string($key)) {
                    throw new JsonException('JOSE JSON object keys must be strings.');
                }
                $result[$key] = $value;
            }
            JosePolicy::assertMemberCount($result, $maximumMembers, 'JOSE ' . $name);

            return $result;
        } catch (Throwable $exception) {
            throw new InvalidTokenException(sprintf('Invalid JWT %s.', $name), 0, $exception);
        }
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     * @return array{string, string}
     * @throws JsonException
     */
    public static function encodeSegments(array $header, #[\SensitiveParameter] array $payload): array
    {
        return [
            Base64Url::encode(Json::encode($header)),
            Base64Url::encode(Json::encode($payload)),
        ];
    }

    /**
     * @return array{string, string, string, array<string, mixed>, array<string, mixed>}
     * @throws InvalidTokenException
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public static function parse(#[\SensitiveParameter] string $token): array
    {
        JosePolicy::assertInputSize($token, JosePolicy::MAX_COMPACT_TOKEN_BYTES, 'JWT');

        $parts = explode('.', $token, 4);
        if (count($parts) !== 3 || in_array('', $parts, true)) {
            throw new InvalidTokenException('JWT must contain exactly three non-empty compact segments.');
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $parts;
        $header = self::decodeSegment(
            $encodedHeader,
            'header',
            JosePolicy::MAX_HEADER_BYTES,
            JosePolicy::MAX_HEADER_MEMBERS,
        );
        $payload = self::decodeSegment(
            $encodedPayload,
            'payload',
            JosePolicy::MAX_COMPACT_TOKEN_BYTES,
            JosePolicy::MAX_CLAIM_MEMBERS,
        );
        $signature = Base64Url::decode($encodedSignature);
        if ($signature === '') {
            throw new InvalidTokenException('JWT signature must not be empty.');
        }

        return [$encodedHeader, $encodedPayload, $signature, $header, $payload];
    }

    /**
     * @return array<string, mixed>
     * @throws InvalidTokenException
     */
    private static function decodeSegment(
        #[\SensitiveParameter]
        string $encodedSegment,
        string $name,
        int $maximumBytes,
        int $maximumMembers,
    ): array {
        try {
            return self::decodeJsonObject(
                Base64Url::decode($encodedSegment),
                $name,
                $maximumBytes,
                $maximumMembers,
            );
        } catch (Throwable $exception) {
            throw new InvalidTokenException(sprintf('Invalid JWT %s.', $name), 0, $exception);
        }
    }

    /** @throws JsonException */
    private static function findStringEnd(#[\SensitiveParameter] string $json, int $offset): int
    {
        $length = strlen($json);
        for (; $offset < $length; $offset += 2) {
            $offset += strcspn($json, '"\\', $offset);
            if ($offset === $length) {
                break;
            }
            if ($json[$offset] === '"') {
                return $offset;
            }
            // The remaining delimiter is a backslash; skip its escaped byte.
        }

        throw new JsonException('Unterminated JSON string.');
    }

    /** @param array<int, array<array-key, true>|null> $containers */
    private static function isObjectKey(#[\SensitiveParameter] string $json, int $offset, array $containers): bool
    {
        $index = array_key_last($containers);
        $length = strlen($json);
        $offset += strspn($json, " \t\r\n", $offset);

        return $index !== null && is_array($containers[$index]) && $offset < $length && $json[$offset] === ':';
    }

    /**
     * @param array<int, array<array-key, true>|null> $containers
     * @throws JsonException
     */
    private static function recordObjectKey(array &$containers, #[\SensitiveParameter] string $json, int $start, int $end): void
    {
        $key = json_decode(substr($json, $start, ($end - $start) + 1), true, 2, JSON_THROW_ON_ERROR);
        if (!is_string($key)) {
            throw new JsonException('JSON object key must be a string.');
        }
        $index = array_key_last($containers);
        if ($index === null || $containers[$index] === null) {
            throw new JsonException('JSON object key is outside an object.');
        }
        if (isset($containers[$index][$key])) {
            throw new JsonException('Duplicate JSON object key.');
        }
        $containers[$index][$key] = true;
    }

    /** @throws JsonException */
    private static function rejectDuplicateObjectKeys(#[\SensitiveParameter] string $json, int $maximumMembers): void
    {
        /** @var array<int, array<array-key, true>|null> $containers */
        $containers = [];
        $length = strlen($json);
        $keys = 0;
        $commas = 0;
        for ($offset = 0; $offset < $length; $offset++) {
            $offset += strcspn($json, '{}[],"', $offset);
            if ($offset === $length) {
                break;
            }
            $character = $json[$offset];
            if (in_array($character, ['{', '}', '[', ']'], true)) {
                self::trackContainer($containers, $character);

                continue;
            }
            if ($character === ',' && ++$commas > $maximumMembers) {
                throw new JsonException('JOSE JSON exceeds the member bound.');
            }
            if ($character === ',') {
                continue;
            }

            $start = $offset;
            $offset = self::findStringEnd($json, $offset + 1);
            if (!self::isObjectKey($json, $offset + 1, $containers)) {
                continue;
            }
            if (++$keys > $maximumMembers) {
                throw new JsonException('JOSE JSON exceeds the member bound.');
            }

            self::recordObjectKey($containers, $json, $start, $offset);
        }
    }

    /**
     * @param array<int, array<array-key, true>|null> $containers
     * @throws JsonException
     */
    private static function trackContainer(array &$containers, string $character): void
    {
        if ($character === '{' || $character === '[') {
            if (count($containers) >= JosePolicy::MAX_JSON_DEPTH) {
                throw new JsonException('JOSE JSON exceeds the nesting bound.');
            }
            $containers[] = $character === '{' ? [] : null;

            return;
        }
        $index = array_key_last($containers);
        if ($index === null || is_array($containers[$index]) !== ($character === '}')) {
            throw new JsonException('JOSE JSON has unbalanced containers.');
        }
        array_pop($containers);
    }
}
