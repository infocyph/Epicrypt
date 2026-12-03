<?php

declare(strict_types=1);

/** @param list<string> $lines */
function readPhpDocumentationBlock(array $lines, int $start): string
{
    $snippet = [];
    $lineCount = count($lines);
    for ($cursor = $start; $cursor < $lineCount; ++$cursor) {
        $candidate = $lines[$cursor];
        if (trim($candidate) === '') {
            $snippet[] = '';
            continue;
        }
        if (!str_starts_with($candidate, '   ')) {
            break;
        }
        $snippet[] = substr($candidate, 3);
    }

    return rtrim(implode("\n", $snippet)) . "\n";
}

it('includes the full PHP block across blank lines and stops at dedented prose', function () {
    $lines = [
        '.. code-block:: php',
        '',
        '   <?php',
        '',
        '   declare(strict_types=1);',
        '   ',
        '   $value = ;',
        '',
        'Next section',
        '------------',
    ];
    $source = readPhpDocumentationBlock($lines, 1);

    expect(ltrim($source))->toBe("<?php\n\ndeclare(strict_types=1);\n\n\$value = ;\n")
        ->and(fn () => token_get_all($source, TOKEN_PARSE))->toThrow(ParseError::class);
});

it('syntax checks every complete PHP documentation example', function () {
    $documents = glob(dirname(__DIR__, 2) . '/docs/*.rst');
    if ($documents === false) {
        throw new RuntimeException('Unable to enumerate documentation files.');
    }

    $checked = 0;
    foreach ($documents as $document) {
        $contents = file_get_contents($document);
        if ($contents === false) {
            throw new RuntimeException('Unable to read ' . $document);
        }

        $lines = preg_split('/\R/', $contents);
        if ($lines === false) {
            throw new RuntimeException('Unable to split ' . $document);
        }

        $lineCount = count($lines);
        for ($line = 0; $line < $lineCount; ++$line) {
            if (trim($lines[$line]) !== '.. code-block:: php') {
                continue;
            }

            $source = readPhpDocumentationBlock($lines, $line + 1);
            if (!str_starts_with(ltrim($source), '<?php')) {
                continue;
            }

            try {
                $tokens = token_get_all($source, TOKEN_PARSE);
                if ($tokens === []) {
                    throw new RuntimeException('PHP snippet produced no tokens.');
                }
            } catch (ParseError $error) {
                throw new RuntimeException(
                    sprintf('%s:%d contains invalid PHP: %s', $document, $line + 1, $error->getMessage()),
                    previous: $error,
                );
            }
            ++$checked;
        }
    }

    expect($checked)->toBeGreaterThanOrEqual(40);
});
