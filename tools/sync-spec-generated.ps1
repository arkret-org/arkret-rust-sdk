param(
    [Parameter(Mandatory = $true)]
    [string]$ArtifactsDir,
    [switch]$Check
)

# Internal Rust-generation layer. Contributors and CI should normally invoke
# sync-spec.ps1 so every generated Rust surface stays aligned.

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$artifacts = (Resolve-Path -LiteralPath $ArtifactsDir).Path
$manifestPath = Join-Path $PSScriptRoot 'spec-generation-manifest.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

function Get-ToolchainVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [string[]]$Arguments = @()
    )
    try {
        $output = & $Command @Arguments 2>&1
        $firstLine = @(
            $output |
                ForEach-Object { $_.ToString().Trim() } |
                Where-Object { $_ }
        ) | Select-Object -First 1
        if ($LASTEXITCODE -eq 0 -and $firstLine) {
            return $firstLine
        }
        return "unavailable (exit $LASTEXITCODE)"
    }
    catch {
        return "unavailable ($($_.Exception.Message))"
    }
}

$rustcVersion = Get-ToolchainVersion -Command 'rustc' -Arguments @('--version')
$rustfmtVersion = Get-ToolchainVersion -Command 'rustfmt' -Arguments @('+nightly', '--version')
$pythonExe = $null
foreach ($name in @('python', 'python3', 'python3.14', 'python3.13', 'python3.12', 'python3.11', 'py')) {
    $candidate = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $candidate) { continue }
    $probe = @('-c', 'import sys; print(sys.executable if sys.version_info >= (3, 11) else str())')
    if ($name -eq 'py') { $probe = @('-3') + $probe }
    $resolved = & $candidate.Source @probe 2>$null
    if ($LASTEXITCODE -eq 0 -and $resolved -and (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        $pythonExe = $resolved
        break
    }
}
if (-not $pythonExe) { throw 'Python 3.11+ is required for SDK generation.' }
$pythonVersion = Get-ToolchainVersion -Command $pythonExe -Arguments @('--version')
$pwshVersion = "pwsh $($PSVersionTable.PSVersion)"
Write-Host "Toolchain versions: $rustcVersion | $rustfmtVersion | $pythonVersion | $pwshVersion"

$declaredOutputs = @(
    $manifest.entries |
        ForEach-Object { $_.outputs } |
        ForEach-Object { [string]$_ }
)
$duplicates = @(
    $declaredOutputs |
        Group-Object |
        Where-Object { $_.Count -ne 1 }
)
if ($duplicates.Count -ne 0) {
    throw "generation manifest declares duplicate outputs: $($duplicates.Name -join ', ')"
}
$declaredOutputSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($relative in $declaredOutputs) {
    [void]$declaredOutputSet.Add($relative)
}

& $pythonExe (Join-Path $PSScriptRoot 'check-spec-generation-inputs.py') --artifacts-dir $artifacts --manifest $manifestPath
if ($LASTEXITCODE -ne 0) {
    throw 'generation manifest includes an invalid, derived, or noncanonical artifact input'
}

# Both modes generate into a scratch tree first. A generator that fails part
# way through - an artifact the Rust codegen rejects, a rustfmt error, an
# output a generator did not write - must not leave the checkout holding some
# refreshed files and some stale ones, because the half-refreshed tree looks
# exactly like a deliberate partial commit and has to be unpicked by hand.
# Nothing reaches the tracked tree until every generator, rustfmt and the
# manifest completeness check have all succeeded.
$rawTemporaryParent = $null
try {
    $metadataLines = & cargo metadata --format-version 1 --no-deps --manifest-path (Join-Path $repoRoot 'Cargo.toml') 2>$null
    if ($LASTEXITCODE -eq 0 -and $metadataLines) {
        $metadata = ($metadataLines -join "`n") | ConvertFrom-Json
        if ($metadata.target_directory) {
            $rawTemporaryParent = [string]$metadata.target_directory
        }
    }
}
catch {
    $rawTemporaryParent = $null
}
if ([string]::IsNullOrWhiteSpace($rawTemporaryParent)) {
    $rawTemporaryParent = [System.IO.Path]::GetTempPath()
}
New-Item -ItemType Directory -Force -Path $rawTemporaryParent | Out-Null
$temporaryParent = (Resolve-Path -LiteralPath $rawTemporaryParent).Path.TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar
)
$temporaryRoot = Join-Path $temporaryParent (
    'arkret-sdk-generated-' + [System.Guid]::NewGuid().ToString('N')
)
New-Item -ItemType Directory -Path $temporaryRoot | Out-Null
$targetRoot = (Resolve-Path -LiteralPath $temporaryRoot).Path

try {
    $eventOutput = Join-Path $targetRoot 'crates/wire/src/generated/event_kinds.rs'
    $requirementsOutput = Join-Path $targetRoot 'crates/wire/src/generated/profile_requirements.rs'
    @(
        $eventOutput,
        $requirementsOutput
    ) | ForEach-Object {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $_) | Out-Null
    }

    & (Join-Path $PSScriptRoot 'generate-sdk-event-kinds.ps1') -ArtifactsDir $artifacts -OutputPath $eventOutput
    & $pythonExe (Join-Path $PSScriptRoot 'generate-sdk-profile-requirements.py') --artifacts-dir $artifacts --output $requirementsOutput
    if ($LASTEXITCODE -ne 0) {
        throw 'profile requirement generation failed'
    }
    & $pythonExe (Join-Path $PSScriptRoot 'generate-closed-models.py') --artifacts-dir $artifacts --output-root $targetRoot
    if ($LASTEXITCODE -ne 0) {
        throw 'closed model generation failed'
    }

    & $pythonExe (Join-Path $PSScriptRoot 'generate-http-operation-metadata.py') --artifacts-dir $artifacts --output-root $targetRoot
    if ($LASTEXITCODE -ne 0) {
        throw 'HTTP operation metadata generation failed'
    }
    & cargo run --locked --quiet --manifest-path (Join-Path $PSScriptRoot 'spec-codegen/Cargo.toml') -- --artifacts-dir $artifacts --output-root $targetRoot
    if ($LASTEXITCODE -ne 0) {
        throw 'Rust spec code generation failed'
    }

    $missingGenerated = [System.Collections.Generic.List[string]]::new()
    foreach ($relative in $declaredOutputs) {
        $generated = Join-Path $targetRoot $relative
        if (!(Test-Path -LiteralPath $generated)) {
            $missingGenerated.Add($relative)
        }
    }
    if ($missingGenerated.Count -ne 0) {
        $sortedMissing = @($missingGenerated | Sort-Object -Unique)
        throw ("generator did not produce declared output(s):`n  - " + ($sortedMissing -join "`n  - "))
    }

    $undeclaredGenerated = [System.Collections.Generic.List[string]]::new()
    Get-ChildItem -LiteralPath $targetRoot -Recurse -File -Force | ForEach-Object {
        $relative = $_.FullName.Substring($targetRoot.Length + 1).Replace('\', '/')
        if (!$declaredOutputSet.Contains($relative)) {
            $undeclaredGenerated.Add($relative)
        }
    }
    if ($undeclaredGenerated.Count -ne 0) {
        $sortedUndeclared = @($undeclaredGenerated | Sort-Object -Unique)
        throw ("generator produced undeclared output(s):`n  - " + ($sortedUndeclared -join "`n  - "))
    }

    $allOutputs = @(
        $declaredOutputs |
            ForEach-Object { Join-Path $targetRoot $_ }
    )
    & rustfmt +nightly --edition 2024 --config-path (Join-Path $repoRoot '.rustfmt.toml') @allOutputs
    if ($LASTEXITCODE -ne 0) {
        throw 'rustfmt failed for registry generated outputs'
    }

    $missingTracked = [System.Collections.Generic.List[string]]::new()
    $driftedTracked = [System.Collections.Generic.List[string]]::new()
    $staleTracked = [System.Collections.Generic.List[string]]::new()

    if ($Check) {
        foreach ($relative in $declaredOutputs) {
            $generated = Join-Path $targetRoot $relative
            $tracked = Join-Path $repoRoot $relative
            if (!(Test-Path -LiteralPath $tracked)) {
                $missingTracked.Add($relative)
                continue
            }
            $generatedBytes = [System.IO.File]::ReadAllBytes($generated)
            $trackedBytes = [System.IO.File]::ReadAllBytes($tracked)
            if (![System.Linq.Enumerable]::SequenceEqual($generatedBytes, $trackedBytes)) {
                $driftedTracked.Add($relative)
            }
        }
    }

    $generatedRoots = @(
        'crates/wire/src/generated',
        'crates/wire/src/error_codes/generated',
        'crates/schema/src/generated'
    )
    # Directories a generator actually writes into are derived from the manifest
    # rather than only listed here, so retiring or relocating an output cannot
    # leave its old directory unscanned. The literals above stay as the floor:
    # a directory whose last declared output was removed must keep being swept.
    $generatedRoots = @(
        $generatedRoots + @(
            $declaredOutputs | ForEach-Object { ($_ -replace '/[^/]+$', '') }
        ) | Sort-Object -Unique
    )
    $generatedRootSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($relativeRoot in $generatedRoots) {
        [void]$generatedRootSet.Add($relativeRoot)
    }

    $knownSdkGeneratorHeaderPattern = '^// @generated(; do not edit by hand\.| by tools/generate-(closed-models\.py|http-operation-metadata\.py|sdk-event-kinds\.ps1|sdk-profile-requirements\.py); do not edit\.)$'
    $unknownGeneratedFiles = [System.Collections.Generic.List[string]]::new()
    $cratesRoot = Join-Path $repoRoot 'crates'

    if (Test-Path -LiteralPath $cratesRoot) {
        Get-ChildItem -LiteralPath $cratesRoot -Recurse -File -Filter '*.rs' | ForEach-Object {
            $text = Get-Content -LiteralPath $_.FullName -TotalCount 1
            if ($null -eq $text -or $text -cnotmatch '^// @generated\b') {
                return
            }
            $relative = $_.FullName.Substring($repoRoot.Length + 1).Replace('\', '/')
            if ($declaredOutputSet.Contains($relative)) {
                return
            }
            # A `@generated` file the manifest no longer declares is a leftover
            # of a removed generator entry or an unknown generated artifact.
            # `-Check` collects all stale/undeclared files without mutating the
            # tracked tree. Sync mode only auto-deletes files inside known
            # generated roots and carrying a known SDK generator header so
            # hand-written or third-party files are never accidentally removed.
            if ($Check) {
                $staleTracked.Add($relative)
                return
            }
            $relativeDir = $relative -replace '/[^/]+$', ''
            if ($generatedRootSet.Contains($relativeDir) -and $text -cmatch $knownSdkGeneratorHeaderPattern) {
                $staleTracked.Add($relative)
            } else {
                $unknownGeneratedFiles.Add($relative)
            }
        }
    }

    if ($Check) {
        $checkProblems = [System.Collections.Generic.List[string]]::new()
        foreach ($path in ($missingTracked | Sort-Object -Unique)) {
            $checkProblems.Add("missing generated output: $path")
        }
        foreach ($path in ($driftedTracked | Sort-Object -Unique)) {
            $checkProblems.Add("generated output drift: $path")
        }
        foreach ($path in ($staleTracked | Sort-Object -Unique)) {
            $checkProblems.Add("stale or undeclared generated output: $path")
        }
        if ($checkProblems.Count -ne 0) {
            throw ("generated surface check failed ($($checkProblems.Count) issue(s)):`n  - " + ($checkProblems -join "`n  - "))
        }
        Write-Host "Generated registry surfaces match $artifacts"
    } else {
        if ($unknownGeneratedFiles.Count -ne 0) {
            $sortedUnknown = @($unknownGeneratedFiles | Sort-Object -Unique)
            throw ("found unknown @generated file(s) outside allowed roots:`n  - " + ($sortedUnknown -join "`n  - "))
        }
        # Every declared output exists and is formatted. Copy is byte-for-byte
        # so the LF endings the generators pin survive the move, and it happens
        # only after the last thing that can fail has already succeeded.
        foreach ($relative in $declaredOutputs) {
            $generated = Join-Path $targetRoot $relative
            $tracked = Join-Path $repoRoot $relative
            $generatedBytes = [System.IO.File]::ReadAllBytes($generated)
            if ((Test-Path -LiteralPath $tracked) -and
                [System.Linq.Enumerable]::SequenceEqual(
                    $generatedBytes,
                    [System.IO.File]::ReadAllBytes($tracked)
                )) {
                # Keep unchanged output timestamps stable for downstream build gates.
                continue
            }
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $tracked) | Out-Null
            [System.IO.File]::WriteAllBytes($tracked, $generatedBytes)
        }
        foreach ($relative in $staleTracked) {
            Remove-Item -LiteralPath (Join-Path $repoRoot $relative) -Force
            Write-Host "Removed stale generated output: $relative"
        }
        Write-Host "Synchronized generated registry surfaces from $artifacts"
    }
}
finally {
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot)) {
        $resolvedTemporaryRoot = (Resolve-Path -LiteralPath $temporaryRoot).Path
        $resolvedTemporaryParent = (Split-Path -Parent $resolvedTemporaryRoot).TrimEnd(
            [System.IO.Path]::DirectorySeparatorChar,
            [System.IO.Path]::AltDirectorySeparatorChar
        )
        $temporaryLeaf = Split-Path -Leaf $resolvedTemporaryRoot
        if (![string]::Equals($resolvedTemporaryParent, $temporaryParent,
                [System.StringComparison]::OrdinalIgnoreCase) -or
            $temporaryLeaf -notmatch '^arkret-sdk-generated-[0-9a-f]{32}$' -or
            ((Get-Item -LiteralPath $resolvedTemporaryRoot).Attributes -band
                [System.IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing cleanup outside the generated scratch directory: $resolvedTemporaryRoot"
        }
        Remove-Item -LiteralPath $resolvedTemporaryRoot -Recurse -Force
    }
}
