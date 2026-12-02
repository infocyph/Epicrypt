<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Password\Secret;

use Infocyph\Epicrypt\Internal\Json;

final class SecureSecretSerializer
{
    /**
     * @return array<string, mixed>
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \JsonException
     */
    public function deserialize(#[\SensitiveParameter] string $serialized): array
    {
        return Json::decodeToArray($serialized);
    }

    /**
     * @param array<string, scalar|array<string, scalar>> $secret
     * @throws \JsonException
     */
    public function serialize(#[\SensitiveParameter] array $secret): string
    {
        return Json::encode($secret);
    }
}
