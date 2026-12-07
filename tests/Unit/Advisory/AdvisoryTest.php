<?php

declare(strict_types=1);

/*
 * This file is part of the library "mteu/advisory-matcher".
 *
 * Copyright (c) 2026 Martin Adler <mteu@mailbox.org>
 *
 * For the full copyright and license information, please read the
 * LICENSE.md file that was distributed with this source code.
 */

namespace mteu\AdvisoryMatcher\Tests\Unit\Advisory;

use mteu\AdvisoryMatcher\Advisory\Advisory;
use mteu\AdvisoryMatcher\Package\PackageUrl;
use mteu\AdvisoryMatcher\Advisory\AdvisoryReference;
use mteu\AdvisoryMatcher\Advisory\Severity;
use mteu\AdvisoryMatcher\Version\AffectedVersions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(Advisory::class)]
final class AdvisoryTest extends TestCase
{
    #[Test]
    #[DataProvider('unsafeLinks')]
    public function refusesALinkThatIsNotAPlainHttpUrl(string $link): void
    {
        $this->expectException(\InvalidArgumentException::class);

        AdvisoryBuilder::build(link: $link);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unsafeLinks(): iterable
    {
        yield 'javascript uri' => ['javascript:alert(1)'];
        yield 'javascript uri in upper case' => ['JAVASCRIPT:alert(1)'];
        yield 'data uri' => ['data:text/html,<script>alert(1)</script>'];
        yield 'no scheme at all' => ['www.example.invalid/advisory'];
        yield 'leading whitespace hiding the scheme' => [' javascript:alert(1)'];
        yield 'blank' => ['   '];
        yield 'no host' => ['https:advisory'];
        yield 'no host, absolute path' => ['http:/advisory'];
        yield 'scheme alone' => ['https:'];
        yield 'OSC 8 hyperlink showing one URL and opening another'
            => ["https://ok.invalid/\e]8;;https://evil.invalid\e\\click\e]8;;\e\\"];
        yield 'ANSI escape clearing the screen' => ["https://ok.invalid/\e[2J"];
        yield 'CRLF forging a log line' => ["https://ok.invalid/\r\nWARNING forged"];
        yield 'line feed alone' => ["https://ok.invalid/\nforged"];
        yield 'tab' => ["https://ok.invalid/\tx"];
        yield 'NUL' => ["https://ok.invalid/\0"];
        yield 'DEL' => ["https://ok.invalid/\x7F"];
        yield 'C1 control sequence introducer' => ["https://ok.invalid/\u{009B}31m"];
        yield 'right-to-left override' => ["https://ok.invalid/\u{202E}lmth.exe"];
        yield 'zero width space' => ["https://ok.invalid/\u{200B}"];
        yield 'embedded space' => ['https://ok.invalid/ trailing text'];
        yield 'trailing space' => ['https://ok.invalid/ '];
        yield 'invalid UTF-8' => ["https://ok.invalid/\xC3\x28"];
    }

    #[Test]
    #[DataProvider('safeLinks')]
    public function acceptsAnHttpLinkOrNone(string $link): void
    {
        self::assertSame($link, AdvisoryBuilder::build(link: $link)->link);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function safeLinks(): iterable
    {
        yield 'https' => ['https://example.invalid/advisory'];
        yield 'http' => ['http://example.invalid/advisory'];
        yield 'scheme in upper case' => ['HTTPS://example.invalid/advisory'];
        yield 'internationalised path' => ['https://example.invalid/sécurité'];
        yield 'percent-encoded space' => ['https://example.invalid/a%20b'];
        yield 'no link' => [''];
    }

    #[Test]
    #[DataProvider('blankNames')]
    public function refusesAnAdvisoryFiledUnderNoPackage(string $packageName): void
    {
        $this->expectException(\InvalidArgumentException::class);

        AdvisoryBuilder::build(packageName: $packageName);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function blankNames(): iterable
    {
        yield 'empty' => [''];
        yield 'whitespace' => ["  \t"];
    }

    #[Test]
    public function refusesReferencesThatAreNotAList(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        self::buildAdvisoryPastTheTypeChecker(['GitHub' => new AdvisoryReference('GitHub', 'GHSA-aaaa-bbbb-cccc')]);
    }

    #[Test]
    public function refusesAReferenceThatIsNotAnAdvisoryReference(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        self::buildAdvisoryPastTheTypeChecker(['GHSA-aaaa-bbbb-cccc']);
    }

    #[Test]
    public function reportsRemediationOnlyWhenAVersionIsNamed(): void
    {
        self::assertFalse(AdvisoryBuilder::build()->hasRemediation());
        self::assertTrue(AdvisoryBuilder::build(firstPatchedVersion: '1.6.0')->hasRemediation());
    }

    #[Test]
    public function reportsACveOnlyWhenOneIsNamed(): void
    {
        self::assertFalse(AdvisoryBuilder::build(cve: '')->hasCve());
        self::assertTrue(AdvisoryBuilder::build(cve: 'CVE-2026-1234')->hasCve());
    }

    #[Test]
    public function exposesTheFingerprintItIsPersistedUnder(): void
    {
        $advisory = AdvisoryBuilder::build(packageName: 'vendor/package', cve: 'CVE-2026-1234');

        self::assertSame('composer|vendor/package|cve|CVE-2026-1234', $advisory->getFingerprint());
    }

    #[Test]
    public function withSeverityChangesTheSeverityAloneAndLeavesTheOriginalUntouched(): void
    {
        $fields = [
            'advisoryId' => 'PKSA-aaaa-bbbb-cccc',
            'packageName' => 'typo3/cms-form',
            'title' => 'Cross-site scripting in the form framework',
            'link' => 'https://typo3.org/security/advisory/typo3-core-sa-2026-024',
            'cve' => 'CVE-2026-109162',
            'affectedVersions' => '>=14.0.0,<14.3.9',
            'references' => [new AdvisoryReference('FriendsOfPHP', 'typo3/cms-form/CVE-2026-109162.yaml')],
            'firstPatchedVersion' => '14.3.9',
        ];
        $unknown = AdvisoryBuilder::build(...$fields, severity: Severity::Unknown);

        $rated = $unknown->withSeverity(Severity::Critical);

        self::assertEquals(AdvisoryBuilder::build(...$fields, severity: Severity::Critical), $rated);
        self::assertSame($unknown->getFingerprint(), $rated->getFingerprint());
        self::assertSame(Severity::Unknown, $unknown->severity);
    }

    /**
     * @param array<mixed> $references
     */
    private static function buildAdvisoryPastTheTypeChecker(array $references): Advisory
    {
        return (new \ReflectionClass(Advisory::class))->newInstanceArgs([
            'advisoryId' => 'PKSA-1111-2222-3333',
            'package' => PackageUrl::fromPackageName('composer', 'vendor/package'),
            'title' => 'A vulnerability',
            'link' => 'https://example.invalid/advisory',
            'cve' => '',
            'affectedVersions' => AffectedVersions::fromComposerConstraint('>=1.0.0,<1.6.0'),
            'reportedAt' => new \DateTimeImmutable('2026-01-01T00:00:00+00:00'),
            'severity' => Severity::Medium,
            'references' => $references,
        ]);
    }
}
