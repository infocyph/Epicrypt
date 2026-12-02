<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Tests\Support;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

final class MutableClock implements ClockInterface
{
    public function __construct(public int $timestamp) {}

    #[\Override]
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('@' . $this->timestamp);
    }
}
