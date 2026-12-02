<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

pest()->extend(TestCase::class)->in(
    'Architecture',
    'Auth',
    'Certificate',
    'Crypto',
    'DataProtection',
    'Documentation',
    'Fuzz',
    'Generate',
    'Integration',
    'Integrity',
    'Internal',
    'Interop',
    'Password',
    'Security',
    'Smoke',
    'Token',
);
