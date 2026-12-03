<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate\Contract;

interface KeyPairGeneratorInterface
{
    /**
     * @return array{private: string, public: string}
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     */
    public function generate(#[\SensitiveParameter] ?string $passphrase = null, bool $asBase64Url = false): array;
}
