# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Usage (from anywhere):
#   pwsh scripts/check.ps1 [-Features <list>] [-Quick] [-CiBuild] [-CiStatic] [-CiLane <FaultTests|NoDefaultTests|E5>] [-CiShard <1-N>] [-CiShardCount <N>] [-ArchiveFile <path>]
#
#   -Features     extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   -Quick        skip the no-default-features test runs (they still compile and
#                 lint) and the Python runtime conformance/corpus suites. The
#                 interim backend is platform-independent and Linux runs those
#                 tests on every check; checkpoint tasks use the full run.
#                 Also runs at most 16 cases per property test (PROPTEST_CASES),
#                 since Linux CI runs the full counts on every PR.
#   -CiBuild      build the workspace nextest archive at -ArchiveFile for
#                 Windows CI shards (or the FaultTests archive when combined
#                 with -CiLane FaultTests).
#   -CiStatic     run the Windows CI static checks (fmt, build firewall, all
#                 four Clippy passes, standalone format conformance, doctests,
#                 hosted-client unit tests, and cargo-deny).
#   -CiLane       run a single Windows CI secondary test suite (FaultTests,
#                 NoDefaultTests, or E5). FaultTests may also be combined with
#                 -CiBuild and -ArchiveFile to build a shared fault archive, or
#                 with -CiShard, -CiShardCount, and optional -ArchiveFile to run
#                 a balanced partition.
#   -CiShard      run this Windows CI shard's balanced partition of the main
#                 nextest suite (plus EvidenceGate on shard 1 when configured),
#                 or of FaultTests when combined with -CiLane FaultTests.
#                 The default 0 runs everything locally.
#   -CiShardCount total number of Windows CI shards (default 4, minimum 1).
#   -ArchiveFile  path to the nextest .tar.zst archive to write (with -CiBuild)
#                 or execute via --archive-file and --workspace-remap (with
#                 -CiShard, optionally combined with -CiLane FaultTests).

param(
    [string]$Features = "",
    [switch]$Quick,
    [switch]$CiBuild,
    [switch]$CiStatic,
    [ValidateSet("", "FaultTests", "NoDefaultTests", "E5")]
    [string]$CiLane = "",
    [ValidateRange(0, [int]::MaxValue)]
    [int]$CiShard = 0,
    [ValidateRange(1, [int]::MaxValue)]
    [int]$CiShardCount = 4,
    [string]$ArchiveFile = ""
)

$isFaultBuild = ($CiBuild -and $CiLane -eq "FaultTests")
$isShardedFaultLane = ($CiLane -eq "FaultTests" -and $CiShard -ne 0)
if ($CiBuild -and $CiShard -ne 0) {
    throw "-CiBuild cannot be combined with -CiShard."
}
$ciModeCount = 0
if ($CiBuild) { $ciModeCount++ }
if ($CiStatic) { $ciModeCount++ }
if ($CiLane -ne "" -and -not $isFaultBuild) { $ciModeCount++ }
if ($CiShard -ne 0 -and -not $isShardedFaultLane) { $ciModeCount++ }
if ($ciModeCount -gt 1) {
    throw "-CiBuild, -CiStatic, -CiLane, and -CiShard cannot be combined (except -CiLane FaultTests with -CiBuild or -CiShard)."
}
if ($CiShard -ne 0 -and $CiShard -gt $CiShardCount) {
    throw "-CiShard ($CiShard) cannot exceed -CiShardCount ($CiShardCount)."
}
if ($Quick -and ($CiBuild -or $CiStatic -or $CiLane -ne "")) {
    throw "-Quick cannot be used with -CiBuild, -CiStatic, or -CiLane."
}
if ($ArchiveFile -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-ArchiveFile requires -CiBuild (optionally with -CiLane FaultTests) or -CiShard <1-N> (optionally with -CiLane FaultTests and -CiShardCount <N>)."
}
if ($ArchiveFile -ne "" -and $CiLane -ne "" -and $CiLane -ne "FaultTests") {
    throw "-ArchiveFile cannot be combined with -CiLane $CiLane."
}
if ($CiBuild -and $ArchiveFile -eq "") {
    throw "-CiBuild requires -ArchiveFile <path>."
}
if ($ArchiveFile -ne "" -and $CiShard -ne 0 -and $Features -ne "") {
    throw "-Features cannot be combined with -ArchiveFile when running a shard; pass -Features to -CiBuild instead."
}
if ($ArchiveFile -ne "" -and -not [IO.Path]::IsPathRooted($ArchiveFile)) {
    $ArchiveFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ArchiveFile))
}

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

# Keep check-specific environment changes local to this run.
$originalPath = $env:PATH
$originalCases = $env:PROPTEST_CASES
$originalLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER
$hadWrapper = Test-Path Env:RUSTC_WRAPPER
$originalWrapper = $env:RUSTC_WRAPPER
$hadBuildWrapper = Test-Path Env:CARGO_BUILD_RUSTC_WRAPPER
$originalBuildWrapper = $env:CARGO_BUILD_RUSTC_WRAPPER
$originalIncremental = $env:CARGO_INCREMENTAL
$hadM5OfflineRunner = Test-Path Env:ORD_M5_OFFLINE_RUNNER
$originalM5OfflineRunner = $env:ORD_M5_OFFLINE_RUNNER
$hadM6OfflineRunner = Test-Path Env:ORD_M6_OFFLINE_RUNNER
$originalM6OfflineRunner = $env:ORD_M6_OFFLINE_RUNNER
$hadM7OfflineProbeReceipt = Test-Path Env:ORD_M7_OFFLINE_PROBE_RECEIPT
$originalM7OfflineProbeReceipt = $env:ORD_M7_OFFLINE_PROBE_RECEIPT
$hadM7OfflineProbeNonce = Test-Path Env:ORD_M7_OFFLINE_PROBE_NONCE
$originalM7OfflineProbeNonce = $env:ORD_M7_OFFLINE_PROBE_NONCE
$offlineProbeReceiptPath = $null
$startedSccache = $false

function Read-CargoConfigRustcWrapper([string]$ConfigPath) {
    try {
        $lines = [IO.File]::ReadAllLines($ConfigPath)
    } catch {
        return @{ State = "unknown"; Value = $null }
    }

    $section = ""
    $hasInclude = $false
    $found = $false
    $foundValue = $null

    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { continue }

        if ($line -match '^\[\[') {
            $section = "__array__"
            continue
        }
        if ($line -match '^\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$') {
            $section = $Matches[1].Trim()
            continue
        }

        if ($section -eq "" -and $line -match '^(?:include|"include"|''include'')\s*=') {
            $hasInclude = $true
            continue
        }

        if ($section -eq "" -and $line -match '^(?:build|"build"|''build'')\s*=') {
            return @{ State = "unknown"; Value = $null }
        }

        $rhs = $null
        if (($section -eq "build" -or $section -eq '"build"' -or $section -eq "'build'") -and
            $line -match '^(?:rustc-wrapper|"rustc-wrapper"|''rustc-wrapper'')\s*=\s*(.+)$') {
            $rhs = $Matches[1].Trim()
        } elseif ($section -eq "" -and
            $line -match '^(?:build|"build"|''build'')\s*\.\s*(?:rustc-wrapper|"rustc-wrapper"|''rustc-wrapper'')\s*=\s*(.+)$') {
            $rhs = $Matches[1].Trim()
        }

        if ($null -ne $rhs) {
            if ($rhs -match '^"""' -or $rhs -match "^'''") {
                return @{ State = "unknown"; Value = $null }
            }
            if ($rhs -match '^"((?:[^"\\]|\\.)*)"\s*(?:#.*)?$') {
                $foundValue = [regex]::Replace($Matches[1], '\\(["\\trn])', {
                    param($m)
                    switch ($m.Groups[1].Value) {
                        '\' { '\' }
                        '"' { '"' }
                        't' { "`t" }
                        'r' { "`r" }
                        'n' { "`n" }
                    }
                })
                $found = $true
            } elseif ($rhs -match "^'([^']*)'\s*(?:#.*)?$") {
                $foundValue = $Matches[1]
                $found = $true
            } else {
                return @{ State = "unknown"; Value = $null }
            }
        }
    }

    if ($found) { return @{ State = "set"; Value = $foundValue } }
    if ($hasInclude) { return @{ State = "unknown"; Value = $null } }
    return @{ State = "none"; Value = $null }
}

function Get-CargoConfiguredRustcWrapper {
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)

    $dir = (Get-Location).Path
    while ($dir) {
        $cargoDir = Join-Path $dir ".cargo"
        $fullCargoDir = [IO.Path]::GetFullPath($cargoDir).TrimEnd('\', '/')
        if ($seen.Add($fullCargoDir)) { $dirs.Add($cargoDir) }
        $parent = Split-Path -Parent $dir
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }

    $cargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } elseif ($env:USERPROFILE) {
        Join-Path $env:USERPROFILE ".cargo"
    } else {
        Join-Path $HOME ".cargo"
    }
    if ($cargoHome) {
        if (-not [IO.Path]::IsPathRooted($cargoHome)) {
            $cargoHome = Join-Path (Get-Location).Path $cargoHome
        }
        $fullCargoHome = [IO.Path]::GetFullPath($cargoHome).TrimEnd('\', '/')
        if ($seen.Add($fullCargoHome)) { $dirs.Add($cargoHome) }
    }

    foreach ($cargoDir in $dirs) {
        $configFile = $null
        $legacyPath = Join-Path $cargoDir "config"
        $tomlPath = Join-Path $cargoDir "config.toml"
        # Cargo prefers extensionless `config` over `config.toml` when both exist.
        if (Test-Path -LiteralPath $legacyPath -PathType Leaf) {
            $configFile = $legacyPath
        } elseif (Test-Path -LiteralPath $tomlPath -PathType Leaf) {
            $configFile = $tomlPath
        }
        if ($null -eq $configFile) { continue }

        $result = Read-CargoConfigRustcWrapper $configFile
        if ($result.State -ne "none") {
            # Cargo resolves relative config paths against the parent of .cargo / CARGO_HOME.
            $baseDir = Split-Path -Parent $cargoDir
            if (-not $baseDir) { $baseDir = $cargoDir }
            $result["BaseDir"] = $baseDir
            return $result
        }
    }

    return @{ State = "none"; Value = $null; BaseDir = $null }
}

function Test-SccacheLive([string]$ExePath) {
    try {
        $statsOutput = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $ExePath --show-stats --stats-format=json 2>$null
        }
        if ($LASTEXITCODE -ne 0 -or -not $statsOutput) {
            return $false
        }
        $statsJson = ($statsOutput -join "`n") | ConvertFrom-Json -ErrorAction Stop
        return ($statsJson.effective_cache_mode -is [string] -and -not [string]::IsNullOrEmpty($statsJson.effective_cache_mode))
    } catch {
        return $false
    }
}

try {
    if ($Quick -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "16" }
    if ($env:CI -and $null -eq $originalIncremental) { $env:CARGO_INCREMENTAL = "0" }

    # Put Git's real binary first on PATH. The Git\cmd launcher starts a second
    # process for every call, and the tests start tens of thousands of Git
    # processes; skipping it measured 27% faster on the Windows laptop.
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $gitBin = Join-Path (Split-Path (Split-Path (git --exec-path))) "bin"
        if (Test-Path (Join-Path $gitBin "git.exe")) { $env:PATH = "$gitBin;$env:PATH" }
    }

    if (-not $originalLinker -and (Get-Command lld-link -CommandType Application -ErrorAction SilentlyContinue)) {
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = "lld-link"
        Write-Host "==> using lld-link" -ForegroundColor Cyan
    }

    # ord-check: detects-rustc-wrapper (scripts/windows-check.sh keeps the SSH
    # account's wrapper only for check scripts that carry this marker).
    # Preserve a caller-selected wrapper or explicit empty opt-out (env or Cargo config).
    # Otherwise use sccache from PATH when available.
    $wrapperSource = "path"
    $wrapper = $null
    $wrapperBaseDir = $null
    $skipAutoSccache = $false
    $cargoWrapperArgs = @()
    $denyMetadata = $null

    if ($hadWrapper) {
        if ([string]::IsNullOrEmpty($originalWrapper)) {
            $skipAutoSccache = $true
        } else {
            $wrapperSource = "env"
            $wrapper = $originalWrapper
        }
    } elseif ($hadBuildWrapper) {
        if ([string]::IsNullOrEmpty($originalBuildWrapper)) {
            $skipAutoSccache = $true
        } else {
            $wrapperSource = "env"
            $wrapper = $originalBuildWrapper
        }
    } else {
        $configWrapper = Get-CargoConfiguredRustcWrapper
        if ($configWrapper.State -eq "set") {
            if ([string]::IsNullOrEmpty($configWrapper.Value)) {
                $skipAutoSccache = $true
            } else {
                $wrapperSource = "config"
                $wrapper = $configWrapper.Value
                $wrapperBaseDir = $configWrapper.BaseDir
            }
        } elseif ($configWrapper.State -eq "unknown") {
            $skipAutoSccache = $true
        }
    }

    if (-not $skipAutoSccache) {
        $sccacheCommand = $wrapper
        if (-not $sccacheCommand) { $sccacheCommand = "sccache" }
        if ($wrapperSource -eq "config" -and $wrapperBaseDir -and
            ($sccacheCommand.Contains("/") -or $sccacheCommand.Contains("\")) -and
            -not [IO.Path]::IsPathRooted($sccacheCommand)) {
            $sccacheCommand = [IO.Path]::GetFullPath((Join-Path $wrapperBaseDir $sccacheCommand))
        }
        if ([IO.Path]::GetFileNameWithoutExtension($sccacheCommand) -eq "sccache") {
            $sccache = @(Get-Command $sccacheCommand -CommandType Application -ErrorAction SilentlyContinue)[0]
            $sccacheExe = $null
            if ($sccache) {
                $sccacheExe = $sccache.Source
                $item = Get-Item -LiteralPath $sccacheExe -ErrorAction SilentlyContinue
                if ($item.ResolvedTarget) { $sccacheExe = $item.ResolvedTarget }
                elseif ($item.Target) { $sccacheExe = @($item.Target)[0] }
            }
            $sccacheReady = $false
            if ($sccacheExe) {
                if (Test-SccacheLive $sccacheExe) {
                    $sccacheReady = $true
                } else {
                    $startExit = $null
                    try {
                        $null = & {
                            $PSNativeCommandUseErrorActionPreference = $false
                            & $sccacheExe --start-server 2>&1
                        }
                        $startExit = $LASTEXITCODE
                    } catch {
                        # Windows PowerShell can throw on stderr, and SSH can refuse to launch a resolved exe.
                        $startExit = 1
                    }
                    if (Test-SccacheLive $sccacheExe) {
                        $sccacheReady = $true
                        $startedSccache = ($startExit -eq 0)
                    }
                }
            }
            if ($sccacheReady) {
                $env:RUSTC_WRAPPER = $sccacheExe
                Write-Host "==> using sccache" -ForegroundColor Cyan
            } elseif ($sccache -or $wrapper) {
                Write-Warning "sccache is unavailable. Running checks without a compiler cache."
                if ($wrapperSource -ne "path") {
                    $env:RUSTC_WRAPPER = ""
                    $env:CARGO_BUILD_RUSTC_WRAPPER = ""
                }
                if ($wrapperSource -eq "config") {
                    # PowerShell < 7.5 drops empty env vars, so also pass a Cargo
                    # --config override to disable build.rustc-wrapper from config files.
                    $cargoWrapperArgs = @("--config", "build.rustc-wrapper=''")
                }
            }
        }
    }

    $featureArgs = @()
    if ($Features -ne "") { $featureArgs = @("--features", "pqvcs-kernel/$Features") }
    $nextestProfileArgs = @()
    if ($env:CI) { $nextestProfileArgs = @("--profile", "ci") }
    $nextestShardedPropertyFilter = 'package(=pqvcs-cli) & test(/^(backend_)?prop_.*::/) & test(/^(backend_)?prop_.*_shard_[0-7]$/)'
    $nextestShardedPropertyRunFilter = $nextestShardedPropertyFilter
    $nextestShardPartitionArgs = @()
    $nextestShardSuffix = ""
    if ($CiShard -ne 0) {
        # Combine all tests for this shard into a single cargo nextest run so
        # fast workspace tests can backfill idle cores during long property
        # tails. When CiShardCount is 8:
        # 1. 8-way sharded property tests (_shard_0.._shard_7) are assigned
        #    deterministically by suffix (_shard_<k-1> for runner k).
        # 2. All other workspace tests are hash-partitioned via `cargo nextest
        #    list --partition hash:k/8` and unioned into a temporary config's
        #    `default-filter` so the union across all 8 shards covers 100% of
        #    workspace tests with zero overlap or omissions.
        # When CiShardCount is not 8, run a single hash-partitioned pass.
        if ($CiShardCount -eq 8) {
            $shardIndex = $CiShard - 1
            $nextestShardedPropertyRunFilter = "($nextestShardedPropertyFilter) & test(/_shard_${shardIndex}`$/)"
        } else {
            $nextestShardPartitionArgs = @("--partition", "hash:${CiShard}/${CiShardCount}")
        }
        $nextestShardSuffix = " (shard $CiShard/$CiShardCount)"
    }

    # Single-owner Windows CI step assignments:
    # - windows_static (-CiStatic) runs static checks and doctests.
    # - windows_secondary (-CiLane <lane>) runs NoDefaultTests and E5.
    # - windows_fault_build (-CiBuild -CiLane FaultTests -ArchiveFile <path>) builds the FaultTests archive.
    # - windows_fault (-CiLane FaultTests -CiShard <1-N> -CiShardCount <N> -ArchiveFile <path>) runs sharded FaultTests from the archive.
    # - windows_shard (-CiShard <1-N> -CiShardCount <N> -ArchiveFile <path>) runs archive partitions (and EvidenceGate on shard 1).
    $ciStepOwner = @{
        Format = "static"
        BuildFirewall = "static"
        ClippyDefault = "static"
        ClippyFault = "static"
        ClippyNoDefault = "static"
        ClippyHostedClient = "static"
        StandaloneFormat = "static"
        M5Corpus = "static"
        DocTests = "static"
        HostedClientTests = "static"
        CargoDeny = "static"
        FaultTests = "lane:FaultTests"
        NoDefaultTests = "lane:NoDefaultTests"
        E5 = "lane:E5"
        EvidenceGate = 1
    }
    $isCiMode = $CiBuild -or $CiStatic -or $CiLane -ne "" -or $CiShard -ne 0
    function Test-StepEnabled([string]$name) {
        if (-not $isCiMode) {
            if ($Quick -and ($name -eq "StandaloneFormat" -or $name -eq "M5Corpus")) {
                return $false
            }
            return $true
        }
        if (-not $ciStepOwner.ContainsKey($name)) {
            throw "No Windows CI owner assignment for check step '$name'."
        }
        $owner = $ciStepOwner[$name]
        if ($CiBuild) { return $false }
        if ($CiStatic) { return ($owner -eq "static") }
        if ($CiLane -ne "") { return ($owner -eq "lane:$CiLane") }
        if ($CiShard -ne 0) { return ($owner -eq $CiShard) }
        return $false
    }

    function Resolve-PythonCommand([string]$purpose) {
        if (Get-Command python3 -ErrorAction SilentlyContinue) {
            return "python3"
        }
        if (Get-Command python -ErrorAction SilentlyContinue) {
            return "python"
        }
        throw "Python 3 is required for $purpose."
    }

    $offlinePython = $null
    $offlineRunnerPath = $null
    $offlineRunnerPrefix = $null
    if ($env:CI) {
        $offlinePython = Resolve-PythonCommand "the M7 offline isolation runner"
        $offlineRunnerPath = Join-Path (Get-Location).Path "scripts\m7-offline.py"
        $offlineRunnerPrefix = $offlinePython + ' "' + $offlineRunnerPath + '" run'
        if (-not $hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $offlineRunnerPrefix }
        if (-not $hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $offlineRunnerPrefix }
    }

    function Step([string]$name, [scriptblock]$cmd) {
        Write-Host "==> $name" -ForegroundColor Cyan
        & $cmd
        if ($LASTEXITCODE -ne 0) {
            Write-Host "FAILED: $name" -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }

    if ($env:CI -and -not $CiBuild -and -not $CiStatic -and $CiLane -eq "" -and -not $hadM7OfflineProbeReceipt) {
        if ($env:ORD_M6_OFFLINE_RUNNER -eq $offlineRunnerPrefix -or $env:ORD_M5_OFFLINE_RUNNER -eq $offlineRunnerPrefix) {
            $probeReceiptBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
            $offlineProbeReceiptPath = Join-Path $probeReceiptBase ("ord-m7-probe-receipt-{0}.json" -f [Guid]::NewGuid().ToString("N"))
            $env:ORD_M7_OFFLINE_PROBE_NONCE = [Guid]::NewGuid().ToString("N")
            Step "M7 offline isolation preflight probe" { & $offlinePython $offlineRunnerPath probe --receipt-out $offlineProbeReceiptPath }
            if (-not (Test-Path -LiteralPath $offlineProbeReceiptPath -PathType Leaf)) {
                Write-Host "FAILED: M7 offline isolation preflight probe (missing probe receipt)" -ForegroundColor Red
                exit 2
            }
            $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $offlineProbeReceiptPath
        }
    }

    function Invoke-CargoDenyCheck([string]$metadataPath) {
        $denyArgs = @()
        if (-not [string]::IsNullOrEmpty($metadataPath)) {
            $denyArgs += @("--metadata-path", $metadataPath)
        }
        $denyArgs += @("--locked", "--all-features", "check")
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            cargo deny @denyArgs
            $denyExit = $LASTEXITCODE
            if ($denyExit -eq 0) { return }
            if ($attempt -lt 3) {
                $delay = 5 * $attempt
                Write-Host "cargo deny check failed (attempt $attempt/3, exit $denyExit); retrying in $delay seconds..." -ForegroundColor Yellow
                Start-Sleep -Seconds $delay
            }
        }
    }

    # `cargo test --doc --workspace` runs rustdoc even for crates with
    # `[lib] doctest = false`, so resolve the doctest-enabled workspace packages
    # from Cargo metadata and pass them explicitly.
    function Invoke-DocTests {
        $metadataJson = (cargo metadata --locked --no-deps --format-version 1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            return
        }
        $metadata = $metadataJson | ConvertFrom-Json
        $doctestPkgArgs = @()
        foreach ($pkg in $metadata.packages) {
            if (@($pkg.targets | Where-Object { $_.doctest -eq $true }).Count -gt 0) {
                $doctestPkgArgs += "-p"
                $doctestPkgArgs += $pkg.name
            }
        }
        if ($doctestPkgArgs.Count -eq 0) {
            throw "No workspace packages have doctests enabled."
        }
        cargo test @cargoWrapperArgs --locked --doc @doctestPkgArgs @featureArgs
    }

    # Runs a test command while proving at least one test passed. `cargo test`
    # exits zero for a mistyped filter that matches nothing, and older nextest
    # configurations could be told to pass empty selections; neither may become
    # silent check-script success. Output still streams live through Tee-Object.
    function Step-TestRun([string]$name, [scriptblock]$cmd) {
        Write-Host "==> $name" -ForegroundColor Cyan
        $log = Join-Path ([IO.Path]::GetTempPath()) ("ord-check-tests-{0}.log" -f [guid]::NewGuid())
        $commandFailed = $false
        try {
            & $cmd 2>&1 | Tee-Object -FilePath $log
        } catch {
            Write-Host $_ -ForegroundColor Red
            $commandFailed = $true
        }
        $exitCode = $LASTEXITCODE
        if ($commandFailed) { $exitCode = 1 }

        $passed = 0
        if (Test-Path -LiteralPath $log -PathType Leaf) {
            $ansiPattern = [string][char]27 + "\[[0-9;?]*[A-Za-z]"
            foreach ($rawLine in [IO.File]::ReadLines($log)) {
                $line = [regex]::Replace("$rawLine", $ansiPattern, "")
                foreach ($passedMatch in [regex]::Matches($line, '(?i)(\d+)\s+passed')) {
                    $passed += [int]$passedMatch.Groups[1].Value
                }
            }
        }
        Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue

        if ($exitCode -ne 0) {
            Write-Host "FAILED: $name" -ForegroundColor Red
            exit $exitCode
        }
        if ($passed -eq 0) {
            Write-Host "FAILED: $name (no tests passed; empty filter or skipped run)" -ForegroundColor Red
            exit 1
        }
    }

    function Format-NextestExactMatcher([string]$value) {
        return $value.Replace('\', '\\').Replace(')', '\)')
    }

    function New-CombinedShardNextestConfig([string]$listJson, [string]$shardedPropertyFilter, [string]$workspaceRoot, [string]$outputPath) {
        $listed = $listJson | ConvertFrom-Json
        $clauses = [System.Collections.Generic.List[string]]::new()
        $clauses.Add("($shardedPropertyFilter)")
        if ($null -ne $listed.'rust-suites') {
            foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
                $suite = $suiteProp.Value
                if ($suite.status -ne "listed" -or $null -eq $suite.testcases) {
                    continue
                }
                $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }
                $matchedTests = [System.Collections.Generic.List[string]]::new()
                foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                    $tc = $tcProp.Value
                    if ($null -ne $tc.'filter-match' -and $tc.'filter-match'.status -eq "matches") {
                        $matchedTests.Add("test(=" + (Format-NextestExactMatcher ([string]$tcProp.Name)) + ")")
                    }
                }
                if ($matchedTests.Count -gt 0) {
                    $escapedBinaryId = Format-NextestExactMatcher $binaryId
                    $testsExpr = [string]::Join(" | ", $matchedTests)
                    $clauses.Add("(binary_id(=$escapedBinaryId) & ($testsExpr))")
                }
            }
        }
        $combinedFilter = [string]::Join(" | ", $clauses)
        $escapedTomlFilter = $combinedFilter.Replace('\', '\\').Replace('"', '\"')
        $baseConfigPath = Join-Path (Join-Path $workspaceRoot ".config") "nextest.toml"
        $baseConfig = [IO.File]::ReadAllText($baseConfigPath)
        $profileBlock = "`n[profile.ci-windows-shard-combined]`ninherits = `"ci-windows-shard`"`ndefault-filter = `"$escapedTomlFilter`"`n"
        [IO.File]::WriteAllText($outputPath, $baseConfig + $profileBlock, [Text.UTF8Encoding]::new($false))
    }

    if (Test-StepEnabled "Format") {
        Step "cargo fmt --check" { cargo fmt --all -- --check }
    }
    if (Test-StepEnabled "BuildFirewall") {
        Step "locked dependency qualification and build firewall" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-build-firewall --no-default-features -- . }
    } elseif ($CiShard -ne 0 -and $CiLane -eq "") {
        # Swatinem/rust-cache removes config.json from sparse registry indices.
        # Restore it before probing offline metadata so warm shard caches skip fetching.
        $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
        $registryIndexRoot = Join-Path $cargoHome "registry\index"
        if (Test-Path -LiteralPath $registryIndexRoot -PathType Container) {
            foreach ($indexDir in (Get-ChildItem -LiteralPath $registryIndexRoot -Directory -Filter "index.crates.io-*" -ErrorAction SilentlyContinue)) {
                $cacheDir = Join-Path $indexDir.FullName ".cache"
                $configPath = Join-Path $indexDir.FullName "config.json"
                if ((Test-Path -LiteralPath $cacheDir -PathType Container) -and -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
                    [IO.File]::WriteAllText($configPath, '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}', [Text.UTF8Encoding]::new($false))
                }
            }
        }
        # The offline AT-C20 test reads the full lock graph, including non-Windows
        # crates. Probe offline metadata first so warm shard caches skip fetching.
        $offlineMetadataReady = $false
        try {
            $null = & {
                $PSNativeCommandUseErrorActionPreference = $false
                cargo metadata @cargoWrapperArgs --format-version 1 --locked --all-features --offline 2>&1
            }
            $offlineMetadataReady = ($LASTEXITCODE -eq 0)
        } catch {
            $offlineMetadataReady = $false
        }
        if ($offlineMetadataReady) {
            Write-Host "==> offline cargo metadata cache warm; skipping cargo fetch" -ForegroundColor Cyan
        } else {
            Step "fetch locked dependencies for offline tests" { cargo fetch @cargoWrapperArgs --locked }
        }
    }
    # Check all four interim-backend packages in one invocation to unify dependencies.
    $interim = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-cli", "-p", "pqvcs-keystore", "--no-default-features")
    if (Test-StepEnabled "ClippyDefault") {
        Step "cargo clippy" { cargo clippy @cargoWrapperArgs --locked --workspace --all-targets @featureArgs -- -D warnings }
    }
    # The default pass above already lints every workspace target. Secondary
    # feature passes only lint targets affected by each feature configuration:
    # - fault-injection: pqvcs-cli's lib hooks and fault_integration test.
    # - --no-default-features: the four interim-backend libs, the pqvcs-sign
    #   and ord binaries, and the integration/backend_integration tests.
    # - hosted-client: pqvcs-cli's opt-in hosted_transport lib module.
    # Extend these target lists if new fault-injection, interim-backend, or
    # hosted-client binaries, crates, or integration tests are added.
    if (Test-StepEnabled "ClippyFault") {
        Step "cargo clippy (fault injection)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings }
    }
    if (Test-StepEnabled "ClippyNoDefault") {
        Step "cargo clippy (no default features)" { cargo clippy @cargoWrapperArgs --locked @interim --lib --bin pqvcs-sign --bin ord --test integration --test backend_integration -- -D warnings }
    }
    if (Test-StepEnabled "ClippyHostedClient") {
        Step "cargo clippy (hosted-client)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli --lib --features hosted-client -- -D warnings }
    }
    if (Test-StepEnabled "StandaloneFormat") {
        $pythonCommand = Resolve-PythonCommand "the standalone format publication conformance tests"
        Step "standalone format publication conformance" { & $pythonCommand -m unittest discover -s docs/m4 -p test_standalone_format.py }
    }
    if (Test-StepEnabled "M5Corpus") {
        $pythonCommand = Resolve-PythonCommand "the M5/M6 mutation, refusal, demo, and baseline corpus tests"
        Step "M5/M6 mutation, refusal, demo, and baseline corpus" { & $pythonCommand -m unittest docs/m5/test_proof_fixtures.py docs/m5/test_verifier_contract.py docs/m5/test_demo_contract.py docs/m6/test_local_baseline.py docs/m7/test_m7_offline.py }
    }
    # The interim build reruns only the tests whose behavior depends on the active
    # signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
    # module named `backend_tests` (unit tests) or `backend_*` (modules of
    # tests/integration/main.rs). Both runners match `backend_` anywhere in the
    # test's path.
    $hasNextest = [bool](Get-Command cargo-nextest -ErrorAction SilentlyContinue)
    if (($CiShard -ne 0 -or $CiBuild -or $CiLane -ne "") -and -not $hasNextest) {
        throw "cargo-nextest is required for Windows CI build, lane, and shard execution."
    }
    if ($CiBuild) {
        $archiveParent = Split-Path -Parent $ArchiveFile
        if ($archiveParent -and -not (Test-Path -LiteralPath $archiveParent)) {
            New-Item -ItemType Directory -Force -Path $archiveParent | Out-Null
        }
        if ($CiLane -eq "FaultTests") {
            Step "cargo nextest archive (fault injection)" { cargo nextest archive --archive-file $ArchiveFile --locked @cargoWrapperArgs -p pqvcs-cli --features fault-injection --test fault_integration }
        } else {
            Step "cargo nextest archive" { cargo nextest archive --archive-file $ArchiveFile --locked @cargoWrapperArgs --workspace --exclude pqvcs-server-core @featureArgs }
        }
    } elseif ($CiStatic) {
        if (Test-StepEnabled "DocTests") {
            Step "cargo test --doc" { Invoke-DocTests }
        }
        if (Test-StepEnabled "HostedClientTests") {
            Step-TestRun "cargo test (hosted-client)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --lib --features hosted-client hosted_transport }
        }
    } elseif ($CiLane -ne "") {
        if (Test-StepEnabled "E5") {
            $e5AdapterArgs = @()
            $e5AdapterArgs += $nextestProfileArgs
            Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @e5AdapterArgs @cargoWrapperArgs @featureArgs }
        }
        if (Test-StepEnabled "NoDefaultTests") {
            Step-TestRun "cargo nextest run (no default features, backend_ tests)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @interim --lib --test integration --test backend_integration -E 'test(backend_)' }
        }
        if (Test-StepEnabled "FaultTests") {
            $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
            $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
            $faultPartitionArgs = @()
            if ($CiShard -ne 0) {
                $faultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")
            }
            if ($ArchiveFile -ne "") {
                if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) {
                    throw "Nextest archive not found: $ArchiveFile"
                }
                $workspaceRoot = (Get-Location).Path
                try {
                    $env:ORD_TEST_WORKERS = "1"
                    Step-TestRun "cargo nextest run (archive, checkout, bridge and export fault injection)$nextestShardSuffix" { cargo nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot --profile ci-fault @faultPartitionArgs -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
                } finally {
                    if ($hadOrdTestWorkers) {
                        $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                    } else {
                        Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                    }
                }
            } else {
                try {
                    $env:ORD_TEST_WORKERS = "1"
                    Step-TestRun "cargo nextest run (checkout, bridge and export fault injection)$nextestShardSuffix" { cargo nextest run --locked --profile ci-fault @cargoWrapperArgs @faultPartitionArgs -p pqvcs-cli --features fault-injection --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
                } finally {
                    if ($hadOrdTestWorkers) {
                        $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                    } else {
                        Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    } elseif ($CiShard -ne 0) {
        $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
        $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
        $workspaceRoot = (Get-Location).Path
        $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        if ($ArchiveFile -ne "") {
            if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) {
                throw "Nextest archive not found: $ArchiveFile"
            }
            $extractDir = Join-Path $extractBase ("nextest-extract-" + [Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            try {
                $extractedTargetDir = Join-Path $extractDir "target"
                $extractedNextestDir = Join-Path $extractedTargetDir "nextest"
                $cargoMetadataPath = Join-Path $extractedNextestDir "cargo-metadata.json"
                $binariesMetadataPath = Join-Path $extractedNextestDir "binaries-metadata.json"
                if ($CiShardCount -eq 8) {
                    $nonShardedFilter = "not ($nextestShardedPropertyFilter)"
                    $listJson = (cargo nextest list --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard --message-format json --partition "hash:${CiShard}/${CiShardCount}" -E $nonShardedFilter | Out-String)
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "FAILED: cargo nextest list (archive)$nextestShardSuffix" -ForegroundColor Red
                        exit $LASTEXITCODE
                    }
                    $shardConfigPath = Join-Path $extractDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -listJson $listJson -shardedPropertyFilter $nextestShardedPropertyRunFilter -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    try {
                        $env:ORD_TEST_WORKERS = "1"
                        Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo nextest run --cargo-metadata $cargoMetadataPath --binaries-metadata $binariesMetadataPath --target-dir-remap $extractedTargetDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
                    } finally {
                        if ($hadOrdTestWorkers) {
                            $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                        } else {
                            Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                        }
                    }
                } else {
                    try {
                        $env:ORD_TEST_WORKERS = "1"
                        Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard @nextestShardPartitionArgs }
                    } finally {
                        if ($hadOrdTestWorkers) {
                            $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                        } else {
                            Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                        }
                    }
                }
            } finally {
                Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        } else {
            $shardConfigDir = $null
            try {
                if ($CiShardCount -eq 8) {
                    $shardConfigDir = Join-Path $extractBase ("nextest-shard-config-" + [Guid]::NewGuid().ToString("N"))
                    New-Item -ItemType Directory -Force -Path $shardConfigDir | Out-Null
                    $nonShardedFilter = "not ($nextestShardedPropertyFilter)"
                    $listJson = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace --exclude pqvcs-server-core @featureArgs --message-format json --partition "hash:${CiShard}/${CiShardCount}" -E $nonShardedFilter | Out-String)
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "FAILED: cargo nextest list$nextestShardSuffix" -ForegroundColor Red
                        exit $LASTEXITCODE
                    }
                    $shardConfigPath = Join-Path $shardConfigDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -listJson $listJson -shardedPropertyFilter $nextestShardedPropertyRunFilter -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    $env:ORD_TEST_WORKERS = "1"
                    Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --config-file $shardConfigPath --profile ci-windows-shard-combined @cargoWrapperArgs --workspace --exclude pqvcs-server-core @featureArgs }
                } else {
                    $env:ORD_TEST_WORKERS = "1"
                    Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --profile ci-windows-shard @cargoWrapperArgs @nextestShardPartitionArgs --workspace --exclude pqvcs-server-core @featureArgs }
                }
            } finally {
                if ($hadOrdTestWorkers) {
                    $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                } else {
                    Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                }
                if ($shardConfigDir) {
                    Remove-Item -LiteralPath $shardConfigDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if ($env:EVIDENCE_GATE_ARTIFACTS -and (Test-StepEnabled "EvidenceGate")) {
            Step "evidence-only gate artifact validation" { ./scripts/evidence-gate.ps1 -ArtifactDir $env:EVIDENCE_GATE_ARTIFACTS }
        }
    } elseif ($hasNextest) {
        # Extra caller-selected features are outside the canonical qualification
        # matrix. Quick mode also keeps a direct workspace lane because Quick
        # skips the feature-qualification adapter below.
        if ($Quick -or $featureArgs.Count -gt 0) {
            Step-TestRun "cargo nextest run" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs --workspace --exclude pqvcs-server-core @featureArgs }
        }
        if (Test-StepEnabled "E5") {
            $e5AdapterArgs = @("--workspace-build")
            if (-not $Quick -and $featureArgs.Count -eq 0) {
                $e5AdapterArgs += "--e5-only"
            }
            $e5AdapterArgs += $nextestProfileArgs
            Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @e5AdapterArgs @cargoWrapperArgs @featureArgs }
        }
        if (Test-StepEnabled "DocTests") {
            Step "cargo test --doc" { Invoke-DocTests }
        }
        if (Test-StepEnabled "HostedClientTests") {
            Step-TestRun "cargo test (hosted-client)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --lib --features hosted-client hosted_transport }
        }
        if ($Quick) {
            Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
        } else {
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; running those lanes
            # separately would duplicate the full test matrix.
            Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
        }
        if ($env:EVIDENCE_GATE_ARTIFACTS -and (Test-StepEnabled "EvidenceGate")) {
            Step "evidence-only gate artifact validation" { ./scripts/evidence-gate.ps1 -ArtifactDir $env:EVIDENCE_GATE_ARTIFACTS }
        }
    } else {
        Write-Host "==> cargo-nextest not found; falling back to cargo test" -ForegroundColor Yellow
        Step-TestRun "cargo test" { cargo test @cargoWrapperArgs --locked --workspace @featureArgs }
        if ($Quick) {
            Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
        } else {
            Step-TestRun "cargo test (no default features, backend_ tests)" { cargo test @cargoWrapperArgs --locked @interim --lib --test integration --test backend_integration backend_ }
            Step-TestRun "cargo test (checkout crash safety)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test fault_integration prop_checkout_safety }
            Step-TestRun "cargo test (bridge crash safety)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test fault_integration backend_prop_git_crash }
            Step-TestRun "cargo test (export fault injection)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test fault_integration export_fault_env }
        }
        if (Test-StepEnabled "HostedClientTests") {
            Step-TestRun "cargo test (hosted-client)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --lib --features hosted-client hosted_transport }
        }
    }
    if (Test-StepEnabled "CargoDeny") {
        if ($cargoWrapperArgs.Count -gt 0) {
            # cargo-deny runs its own `cargo metadata`, which would still use the
            # unavailable config wrapper (PowerShell < 7.5 drops the empty env vars).
            # Generate the metadata with the --config override and hand it over.
            # --all-features matches [graph] all-features = true in deny.toml.
            $denyMetadata = Join-Path ([IO.Path]::GetTempPath()) ("ord-check-deny-metadata-{0}.json" -f [guid]::NewGuid())
            Step "cargo metadata (for cargo deny)" {
                $metadata = cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features
                [IO.File]::WriteAllText($denyMetadata, ($metadata -join "`n"), (New-Object Text.UTF8Encoding $false))
            }
            Step "cargo deny check" { Invoke-CargoDenyCheck $denyMetadata }
        } else {
            Step "cargo deny check" { Invoke-CargoDenyCheck "" }
        }
    }

    if ($CiBuild) {
        Write-Host "Windows CI build checks passed." -ForegroundColor Green
    } elseif ($CiStatic) {
        Write-Host "Windows CI static checks passed." -ForegroundColor Green
    } elseif ($CiLane -ne "") {
        Write-Host "Windows CI lane $CiLane$nextestShardSuffix checks passed." -ForegroundColor Green
    } elseif ($CiShard -eq 0) {
        Write-Host "All checks passed." -ForegroundColor Green
    } else {
        Write-Host "Windows CI shard $CiShard/$CiShardCount checks passed." -ForegroundColor Green
    }
    exit 0
} finally {
    if ($startedSccache) {
        try {
            & $sccacheExe --stop-server *> $null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Could not stop the sccache server started by this check."
            }
        } catch {
            Write-Warning "Could not stop the sccache server started by this check."
        }
    }
    if ($denyMetadata) { Remove-Item -LiteralPath $denyMetadata -ErrorAction SilentlyContinue }
    if ($offlineProbeReceiptPath) { Remove-Item -LiteralPath $offlineProbeReceiptPath -Force -ErrorAction SilentlyContinue }
    $env:PATH = $originalPath
    $env:PROPTEST_CASES = $originalCases
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $originalLinker
    if ($hadWrapper) { $env:RUSTC_WRAPPER = $originalWrapper } else { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadBuildWrapper) { $env:CARGO_BUILD_RUSTC_WRAPPER = $originalBuildWrapper } else { Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    $env:CARGO_INCREMENTAL = $originalIncremental
    if ($hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $originalM5OfflineRunner } else { Remove-Item Env:ORD_M5_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $originalM6OfflineRunner } else { Remove-Item Env:ORD_M6_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeReceipt) { $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $originalM7OfflineProbeReceipt } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_RECEIPT -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeNonce) { $env:ORD_M7_OFFLINE_PROBE_NONCE = $originalM7OfflineProbeNonce } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_NONCE -ErrorAction SilentlyContinue }
}
