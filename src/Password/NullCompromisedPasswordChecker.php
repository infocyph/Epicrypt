<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Password;

use Infocyph\Epicrypt\Password\Contract\CompromisedPasswordCheckerInterface;

/** @api */
final class NullCompromisedPasswordChecker implements CompromisedPasswordCheckerInterface
{
    #[\Override]
    public function isCompromised(#[\SensitiveParameter] string $password): bool
    {
        unset($password);

        return false;
    }
}
