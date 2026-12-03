<?php

declare(strict_types=1);

namespace Infocyph\Epicrypt\Token\Jwt;

use Infocyph\Epicrypt\Integration\Runwire\RunwireExecutionContext;

interface ContextAwareRemoteJoseHostResolverInterface extends RemoteJoseHostResolverInterface
{
    /**
     * Resolve all candidate addresses within a bounded DNS wait. When given a
     * borrowed context, observe its deadline and cancellation during resolution,
     * propagate cancellation, and never retain the context after returning.
     *
     * @return list<string>
     */
    #[\Override]
    public function resolve(string $hostname, ?RunwireExecutionContext $context = null): array;
}
