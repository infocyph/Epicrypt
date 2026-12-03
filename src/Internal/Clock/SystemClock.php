<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Internal\Clock;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

/**
 * @internal
 */
final readonly class SystemClock implements ClockInterface
{
    #[\Override]
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable();
    }
}
