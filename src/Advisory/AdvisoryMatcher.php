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

namespace mteu\AdvisoryMatcher\Advisory;

use Composer\Semver\VersionParser;
use mteu\AdvisoryMatcher\Package\Ecosystem;
use mteu\AdvisoryMatcher\Version\AffectedVersions;
use mteu\AdvisoryMatcher\Version\LenientVersionMatcher;
use mteu\AdvisoryMatcher\Version\VersionConstraintMatcher;

final readonly class AdvisoryMatcher
{
    public function __construct(
        private VersionConstraintMatcher $strict = new VersionConstraintMatcher(),
        private LenientVersionMatcher $lenient = new LenientVersionMatcher(),
        private VersionParser $versionParser = new VersionParser(),
    ) {
    }

    public function match(Advisory $advisory, string $version): MatchResult
    {
        return $this->matchVersions($advisory->affectedVersions, $version, $advisory->ecosystem);
    }

    public function fixedVersionFor(Advisory $advisory, string $installedVersion): string
    {
        foreach ($advisory->affectedVersions->ranges as $range) {
            $branch = new AffectedVersions([$range]);

            if ($this->matchVersions($branch, $installedVersion, $advisory->ecosystem) === MatchResult::Affected) {
                return $range->before;
            }
        }

        return '';
    }

    /**
     * @param iterable<Advisory> $advisories
     */
    public function matchAll(iterable $advisories, string $version): AdvisoryMatches
    {
        $sorted = ['affected' => [], 'not_affected' => [], 'undetermined' => []];

        foreach ($advisories as $advisory) {
            $sorted[$this->match($advisory, $version)->value][] = $advisory;
        }

        return new AdvisoryMatches(
            affected: $sorted['affected'],
            notAffected: $sorted['not_affected'],
            undetermined: $sorted['undetermined'],
        );
    }

    private function matchVersions(AffectedVersions $affected, string $version, Ecosystem $ecosystem): MatchResult
    {
        $result = $this->compareVersions($affected, $version, $ecosystem);

        if ($result === MatchResult::NotAffected && $this->isSuffixedReleaseOfAFixingVersion($version, $affected, $ecosystem)) {
            return MatchResult::Undetermined;
        }

        return $result;
    }

    private function compareVersions(AffectedVersions $affected, string $version, Ecosystem $ecosystem): MatchResult
    {
        if ($affected->isEmpty() || !$this->isComparableVersion($version)) {
            return MatchResult::Undetermined;
        }

        try {
            return $this->resultOf($this->strict->satisfies($version, $affected->toComposerConstraint()));
        } catch (\UnexpectedValueException) {
            // Only Composer, PHP and platform versions are close enough to Composer's rules for the lenient fallback.
        }

        if (!in_array($ecosystem, [Ecosystem::Composer, Ecosystem::Php, Ecosystem::Platform], true)
            || !$this->lenient->canCompare($version, $affected)
        ) {
            return MatchResult::Undetermined;
        }

        return $this->resultOf($this->lenient->satisfies($version, $affected));
    }

    /**
     * Composer reads `<1.2.0` as below every pre-release of 1.2.0, while OSV and
     * NVD sort those pre-releases below 1.2.0 itself. npm also reads `-p1` as a
     * pre-release where Composer sees a post-release. Neither grammar can tell
     * whether such a release carries the fix.
     */
    private function isSuffixedReleaseOfAFixingVersion(string $version, AffectedVersions $affected, Ecosystem $ecosystem): bool
    {
        try {
            $installed = $this->versionParser->normalize($version);
        } catch (\UnexpectedValueException) {
            return false;
        }

        $suffixStart = strpos($installed, '-');
        if ($suffixStart === false) {
            return false;
        }

        $isPostRelease = str_starts_with(substr($installed, $suffixStart), '-patch');
        if ($isPostRelease && $ecosystem !== Ecosystem::Npm) {
            return false;
        }

        $release = substr($installed, 0, $suffixStart);
        foreach ($affected->ranges as $range) {
            if ($range->before !== '' && $this->releaseOf($range->before) === $release) {
                return true;
            }
        }

        return false;
    }

    private function releaseOf(string $version): string
    {
        try {
            return explode('-', $this->versionParser->normalize($version), 2)[0];
        } catch (\UnexpectedValueException) {
            return '';
        }
    }

    private function isComparableVersion(string $version): bool
    {
        return preg_match('/^v?\d/i', trim($version)) === 1;
    }

    private function resultOf(bool $satisfied): MatchResult
    {
        return $satisfied ? MatchResult::Affected : MatchResult::NotAffected;
    }
}
