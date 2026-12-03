<?php

declare(strict_types=1);

it('keeps Pathwise outside the Epicrypt production dependency graph', function () {
    $raw = file_get_contents(dirname(__DIR__, 2) . '/composer.json');
    if ($raw === false) {
        throw new RuntimeException('Unable to read Composer manifest.');
    }
    $composer = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
    if (!is_array($composer) || !is_array($composer['require'] ?? null) || !is_array($composer['require-dev'] ?? null)) {
        throw new RuntimeException('Composer dependency manifest is invalid.');
    }

    expect($composer['require'])->not->toHaveKey('infocyph/pathwise')
        ->and($composer['require-dev']['infocyph/pathwise'] ?? null)->toBe('^4.3');
});

it('contains no production Pathwise imports or fully-qualified references', function () {
    $root = dirname(__DIR__, 2) . '/src';
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root));
    $violations = [];

    foreach ($iterator as $file) {
        if (!$file instanceof SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
            continue;
        }
        $contents = file_get_contents($file->getPathname());
        if ($contents === false) {
            throw new RuntimeException('Unable to inspect source file: ' . $file->getPathname());
        }
        if (str_contains($contents, 'Infocyph\\Pathwise\\')) {
            $violations[] = substr($file->getPathname(), strlen(dirname(__DIR__, 2)) + 1);
        }
    }

    expect($violations)->toBe([]);
});
