<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Certificate\Contract;

interface KeyExchangeInterface
{
    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function deriveSharedSecret(
        #[\SensitiveParameter]
        string $privateKey,
        string $publicKey,
    ): string;

    /**
     * @throws \Infocyph\Epicrypt\Exception\ConfigurationException
     * @throws \Infocyph\Epicrypt\Exception\Crypto\InvalidKeyException
     */
    public function deriveSharedSecretFromBinaryKeys(
        #[\SensitiveParameter]
        string $privateKey,
        string $publicKey,
    ): string;
}
