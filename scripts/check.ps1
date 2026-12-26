# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Usage (from anywhere):
#   pwsh scripts/check.ps1 [-Features <list>] [-Quick] [-WithDebugInfo] [-Worker <nextest args...>] [-CiBuild] [-CiStatic] [-ScopeFault <true|false>] [-ScopeNoDefault <true|false>] [-CiDoctests] [-CiPrCore] [-CiLane <FaultTests|NoDefaultTests|E5>] [-CiShard <1-N>] [-CiShardCount <N>] [-ArchiveFile <path>] [-TestListJson <path>] [-FirewallGraphJson <path>] [-ActiveUnitsFile <path>] [-JunitOutput <path>]
#
#   -Features     extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   -Quick        skip the no-default-features test runs (they still compile and
#                 lint) and the Python runtime conformance/corpus suites. The
#                 interim backend is platform-independent and Linux runs those
#                 tests on every check; checkpoint tasks use the full run.
#                 Also runs at most 16 cases per property test (PROPTEST_CASES),
#                 since Linux CI runs the full counts on every PR.
#   -WithDebugInfo opt back into line-tables-only debuginfo (overrides default
#                 debug=0)
#   -Worker       local static checks plus targeted nextest runs with
#                 PROPTEST_CASES=16, not full CI (counterpart of check.sh --worker).
#   -CiBuild      build the workspace nextest archive at -ArchiveFile for
#                 Windows CI shards (or the PR core archive when combined with
#                 -CiPrCore, or the FaultTests / NoDefaultTests archive when
#                 combined with -CiLane FaultTests or NoDefaultTests).
#   -CiStatic     run the Windows CI static checks (default workspace Clippy
#                 and scoped secondary Clippy passes; OS-independent
#                 formatting, cargo-deny, firewall, and Python checks are
#                 owned by linux_static).
#   -ScopeFault   whether to run cargo clippy (fault-injection) in -CiStatic
#                 (default "true"; fails closed on omitted or invalid values).
#   -ScopeNoDefault whether to run cargo clippy (no default features) in
#                 -CiStatic (default "true"; fails closed on omitted or invalid
#                 values).
#   -CiDoctests   run workspace doctests (cargo test --doc) for doctest-enabled
#                 crates.
#   -CiPrCore     build and run core Windows runtime tests for standard pull
#                 requests (pqvcs-kernel, pqvcs-keystore, pqvcs-sign,
#                 pqvcs-cli-core, pqvcs-cli-wc, pqvcs-cli-git, pqvcs-cli, and
#                 pqvcs-proof-verifier) with PROPTEST_CASES=32 by default. May
#                 be combined with -CiBuild, -ArchiveFile, and -TestListJson to
#                 build a shared PR core archive, or with -CiShard,
#                 -CiShardCount, -ArchiveFile, and -TestListJson to run a
#                 weighted archive shard.
#   -CiLane       run a single Windows CI secondary test suite (FaultTests,
#                 NoDefaultTests, or E5). FaultTests and NoDefaultTests may also
#                 be combined with -CiBuild and -ArchiveFile to build a shared
#                 lane archive, or with -CiShard, -CiShardCount, and optional
#                 -ArchiveFile to run a partitioned shard.
#   -CiShard      run this Windows CI shard's balanced partition of the main
#                 nextest suite (plus EvidenceGate on shard 1 when configured),
#                 or of FaultTests / NoDefaultTests when combined with -CiLane.
#                 The default 0 runs everything locally.
#   -CiShardCount total number of Windows CI shards (default 4, minimum 1).
#   -ArchiveFile  path to the nextest .tar.zst archive to write (with -CiBuild)
#                 or execute via --archive-file and --workspace-remap (with
#                 -CiShard, optionally combined with -CiLane FaultTests or
#                 NoDefaultTests).
#   -TestListJson optional path to the precomputed nextest list JSON to write
#                 (with -CiBuild) or read (with -CiShard) so shards skip
#                 re-running `cargo-nextest nextest list`.
#   -FirewallGraphJson optional path to the precomputed Cargo.lock-bound
#                 firewall graph JSON to write (with -CiBuild) or pass via
#                 PQVCS_FIREWALL_PRECOMPUTED_GRAPH (with -CiShard).
#   -ActiveUnitsFile optional path to append Cargo JSON artifact messages for
#                 active-unit target cache pruning (`scripts/prune-target-cache.py --active-units`).
#   -JunitOutput  optional path to copy the nextest JUnit XML report to after
#                 running a Windows CI shard (`-CiShard`).

param(
    [string]$Features = "",
    [switch]$Quick,
    [switch]$WithDebugInfo,
    [switch]$Worker,
    [switch]$CiBuild,
    [switch]$CiStatic,
    [switch]$CiDoctests,
    [switch]$CiPrCore,
    [string]$ScopeFault = "true",
    [string]$ScopeNoDefault = "true",
    [ValidateSet("", "FaultTests", "NoDefaultTests", "E5")]
    [string]$CiLane = "",
    [ValidateRange(0, [int]::MaxValue)]
    [int]$CiShard = 0,
    [ValidateRange(1, [int]::MaxValue)]
    [int]$CiShardCount = 4,
    [string]$ArchiveFile = "",
    [string]$TestListJson = "",
    [string]$FirewallGraphJson = "",
    [string]$ActiveUnitsFile = "",
    [string]$JunitOutput = "",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$WorkerArgs = @()
)

$isArchiveCapableLane = ($CiLane -eq "FaultTests" -or $CiLane -eq "NoDefaultTests")
$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore)
$isLaneArchiveBuild = ($CiBuild -and $isArchiveCapableLane)
$isShardedLane = (($isArchiveCapableLane -or $CiPrCore) -and $CiShard -ne 0)
if ($CiBuild -and $CiShard -ne 0) {
    throw "-CiBuild cannot be combined with -CiShard."
}
if ($CiPrCore -and $CiLane -ne "") {
    throw "-CiPrCore cannot be combined with -CiLane."
}
$ciModeCount = 0
if ($CiBuild) { $ciModeCount++ }
if ($CiStatic) { $ciModeCount++ }
if ($CiDoctests) { $ciModeCount++ }
if ($CiPrCore -and -not $isPrCoreArchiveBuild) { $ciModeCount++ }
if ($CiLane -ne "" -and -not $isLaneArchiveBuild) { $ciModeCount++ }
if ($CiShard -ne 0 -and -not $isShardedLane) { $ciModeCount++ }
if ($ciModeCount -gt 1) {
    throw "-CiBuild, -CiStatic, -CiDoctests, -CiPrCore, -CiLane, and -CiShard cannot be combined (except -CiPrCore or -CiLane FaultTests or NoDefaultTests with -CiBuild or -CiShard)."
}
if ($CiShard -ne 0 -and $CiShard -gt $CiShardCount) {
    throw "-CiShard ($CiShard) cannot exceed -CiShardCount ($CiShardCount)."
}
if ($Quick -and ($CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "")) {
    throw "-Quick cannot be used with -CiBuild, -CiStatic, -CiDoctests, -CiPrCore, or -CiLane."
}
if ($Worker -and ($Quick -or $CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "" -or $CiShard -ne 0)) {
    throw "-Worker cannot be combined with other mode flags."
}
if (($PSBoundParameters.ContainsKey("ScopeFault") -or $PSBoundParameters.ContainsKey("ScopeNoDefault")) -and -not $CiStatic) {
    throw "-ScopeFault and -ScopeNoDefault require -CiStatic."
}
if ($Worker -and ($WorkerArgs.Count -eq 0 -or -not (Get-Command cargo-nextest -ErrorAction SilentlyContinue))) {
    [Console]::Error.WriteLine("Worker checks require cargo-nextest and explicit test arguments (e.g. -p pqvcs-cli -E 'test(prop_verify)').")
    exit 2
}
if ($ArchiveFile -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-ArchiveFile requires -CiBuild (optionally with -CiLane FaultTests or NoDefaultTests) or -CiShard <1-N> (optionally with -CiLane FaultTests or NoDefaultTests and -CiShardCount <N>)."
}
if ($ArchiveFile -ne "" -and $CiLane -ne "" -and -not $isArchiveCapableLane) {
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
if ($TestListJson -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-TestListJson requires -CiBuild or -CiShard <1-N>."
}
if ($TestListJson -ne "" -and $CiLane -ne "") {
    throw "-TestListJson cannot be combined with -CiLane $CiLane."
}
if ($TestListJson -ne "" -and -not [IO.Path]::IsPathRooted($TestListJson)) {
    $TestListJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $TestListJson))
}
if ($FirewallGraphJson -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-FirewallGraphJson requires -CiBuild or -CiShard <1-N>."
}
if ($FirewallGraphJson -ne "" -and $CiLane -ne "") {
    throw "-FirewallGraphJson cannot be combined with -CiLane $CiLane."
}
if ($FirewallGraphJson -ne "" -and -not [IO.Path]::IsPathRooted($FirewallGraphJson)) {
    $FirewallGraphJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $FirewallGraphJson))
}
if ($ActiveUnitsFile -ne "" -and -not [IO.Path]::IsPathRooted($ActiveUnitsFile)) {
    $ActiveUnitsFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ActiveUnitsFile))
}
if ($JunitOutput -ne "" -and $CiShard -eq 0) {
    throw "-JunitOutput requires -CiShard <1-N>."
}
if ($JunitOutput -ne "" -and -not [IO.Path]::IsPathRooted($JunitOutput)) {
    $JunitOutput = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $JunitOutput))
}

$workerChangedFilesFile = ""
if (-not [string]::IsNullOrEmpty($env:ORD_WORKER_CHANGED_FILES_FILE)) {
    if ([IO.Path]::IsPathRooted($env:ORD_WORKER_CHANGED_FILES_FILE)) {
        $workerChangedFilesFile = $env:ORD_WORKER_CHANGED_FILES_FILE
    } else {
        $workerChangedFilesFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:ORD_WORKER_CHANGED_FILES_FILE))
    }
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
$hadAwsLcSysCc = Test-Path Env:AWS_LC_SYS_CC
$originalAwsLcSysCc = $env:AWS_LC_SYS_CC
$originalIncremental = $env:CARGO_INCREMENTAL
$hadCargoProfileDevDebug = Test-Path Env:CARGO_PROFILE_DEV_DEBUG
$originalCargoProfileDevDebug = $env:CARGO_PROFILE_DEV_DEBUG
$hadCargoProfileTestDebug = Test-Path Env:CARGO_PROFILE_TEST_DEBUG
$originalCargoProfileTestDebug = $env:CARGO_PROFILE_TEST_DEBUG
$hadM5OfflineRunner = Test-Path Env:ORD_M5_OFFLINE_RUNNER
$originalM5OfflineRunner = $env:ORD_M5_OFFLINE_RUNNER
$hadM6OfflineRunner = Test-Path Env:ORD_M6_OFFLINE_RUNNER
$originalM6OfflineRunner = $env:ORD_M6_OFFLINE_RUNNER
$hadM7OfflineProbeReceipt = Test-Path Env:ORD_M7_OFFLINE_PROBE_RECEIPT
$originalM7OfflineProbeReceipt = $env:ORD_M7_OFFLINE_PROBE_RECEIPT
$hadM7OfflineProbeNonce = Test-Path Env:ORD_M7_OFFLINE_PROBE_NONCE
$originalM7OfflineProbeNonce = $env:ORD_M7_OFFLINE_PROBE_NONCE
$hadPrecomputedFirewallGraph = Test-Path Env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH
$originalPrecomputedFirewallGraph = $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH
$hadPythonDontWriteBytecode = Test-Path Env:PYTHONDONTWRITEBYTECODE
$originalPythonDontWriteBytecode = $env:PYTHONDONTWRITEBYTECODE
$hadOrdCargoMetadataPath = Test-Path Env:ORD_CARGO_METADATA_PATH
$originalOrdCargoMetadataPath = $env:ORD_CARGO_METADATA_PATH
$hadOrdFmtParityReceipt = Test-Path Env:ORD_FMT_PARITY_RECEIPT
$originalOrdFmtParityReceipt = $env:ORD_FMT_PARITY_RECEIPT
$hadOrdFmtParityRcPath = Test-Path Env:ORD_FMT_PARITY_RC_PATH
$originalOrdFmtParityRcPath = $env:ORD_FMT_PARITY_RC_PATH
$offlineProbeReceiptPath = $null
$startedSccache = $false
$staticJobs = @()
$staticTmpDir = $null
$workerPool = $null
$workerHandles = $null
$workerMetadataPool = $null
$workerMetadataHandles = $null
$localMetadataPool = $null
$localMetadataHandles = $null
$localPreClippyPool = $null
$localPreClippyHandles = $null
$localPreClippyTmpDir = $null
$localBgTmpDir = $null
$script:lastStepExitCode = 0

function Resolve-OrdTestWorkers {
    param(
        [string]$DefaultWorkers,
        [string]$CurrentValue
    )
    $parsed = 0
    if (-not [string]::IsNullOrWhiteSpace($CurrentValue) -and [int]::TryParse($CurrentValue.Trim(), [ref]$parsed) -and $parsed -gt 0) {
        return $CurrentValue.Trim()
    }
    return $DefaultWorkers
}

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
    if (($Quick -or $Worker) -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "16" }
    if ($CiPrCore -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "32" }
    if ($env:CI -and $null -eq $originalIncremental) { $env:CARGO_INCREMENTAL = "0" }
    if ($WithDebugInfo) {
        $env:CARGO_PROFILE_DEV_DEBUG = "line-tables-only"
        $env:CARGO_PROFILE_TEST_DEBUG = "line-tables-only"
    } else {
        if ([string]::IsNullOrEmpty($env:CARGO_PROFILE_DEV_DEBUG)) {
            $env:CARGO_PROFILE_DEV_DEBUG = "0"
        }
        if ([string]::IsNullOrEmpty($env:CARGO_PROFILE_TEST_DEBUG)) {
            $env:CARGO_PROFILE_TEST_DEBUG = "0"
        }
    }

    # Put Git's real binary first on PATH. The Git\cmd launcher starts a second
    # process for every call, and the tests start tens of thousands of Git
    # processes; skipping it measured 27% faster on the Windows laptop.
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $gitBin = Join-Path (Split-Path (Split-Path (git --exec-path))) "bin"
        if (Test-Path (Join-Path $gitBin "git.exe")) { $env:PATH = "$gitBin;$env:PATH" }
    }

    $isPrebuiltArchiveRun = ($ArchiveFile -ne "" -and -not $CiBuild)
    if (-not $originalLinker -and -not $isPrebuiltArchiveRun) {
        $linkerPath = $null
        if (Get-Command lld-link -CommandType Application -ErrorAction SilentlyContinue) {
            $linkerPath = "lld-link"
        } elseif (Get-Command rustc -CommandType Application -ErrorAction SilentlyContinue) {
            $sysroot = $null
            try {
                $sysrootOutput = & {
                    $PSNativeCommandUseErrorActionPreference = $false
                    & rustc --print sysroot 2>$null
                }
                if ($LASTEXITCODE -eq 0 -and $sysrootOutput) {
                    $sysroot = ($sysrootOutput -join "`n").Trim()
                }
            } catch {
                $sysroot = $null
            }
            if ($sysroot) {
                $sysrootBin = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-msvc\bin"
                foreach ($candidate in @(
                    (Join-Path $sysrootBin "gcc-ld\lld-link.exe"),
                    (Join-Path $sysrootBin "rust-lld.exe")
                )) {
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                        $linkerPath = $candidate
                        break
                    }
                }
            }
        }
        if ($linkerPath) {
            $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $linkerPath
            Write-Host "==> using $linkerPath" -ForegroundColor Cyan
        }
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
                if (-not $hadAwsLcSysCc) {
                    $sccacheToken = if ($sccacheExe -match '\s') {
                        if (Get-Command sccache -CommandType Application -ErrorAction SilentlyContinue) { "sccache" } else { $null }
                    } else {
                        $sccacheExe
                    }
                    if ($sccacheToken) {
                        if (-not [string]::IsNullOrWhiteSpace($env:CC)) {
                            $ccFirst = ($env:CC.Trim() -split '\s+', 2)[0]
                            if ([IO.Path]::GetFileNameWithoutExtension($ccFirst) -ieq "sccache") {
                                $env:AWS_LC_SYS_CC = $env:CC.Trim()
                            } else {
                                $env:AWS_LC_SYS_CC = "$sccacheToken $($env:CC.Trim())"
                            }
                        } else {
                            foreach ($ccCandidate in @("cl.exe", "clang-cl", "cc", "clang", "gcc")) {
                                if (Get-Command $ccCandidate -CommandType Application -ErrorAction SilentlyContinue) {
                                    $env:AWS_LC_SYS_CC = "$sccacheToken $ccCandidate"
                                    break
                                }
                            }
                        }
                    }
                }
                Write-Host "==> using sccache" -ForegroundColor Cyan
            } elseif ($sccache -or $wrapper) {
                Write-Warning "sccache is unavailable. Running checks without a compiler cache."
                if ($wrapperSource -ne "path") {
                    $env:RUSTC_WRAPPER = ""
                    $env:CARGO_BUILD_RUSTC_WRAPPER = ""
                }
                if ($hadAwsLcSysCc -and -not [string]::IsNullOrWhiteSpace($originalAwsLcSysCc)) {
                    $awsLcCcFirst = ($originalAwsLcSysCc.Trim() -split '\s+', 2)[0]
                    if ([IO.Path]::GetFileNameWithoutExtension($awsLcCcFirst) -ieq "sccache") {
                        Remove-Item Env:AWS_LC_SYS_CC -ErrorAction SilentlyContinue
                    }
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
    $nextestShardPartitionArgs = @()
    $nextestShardSuffix = ""
    if ($CiShard -ne 0) {
        # Combine all tests for this shard into a single cargo nextest run so
        # fast workspace tests can backfill idle cores during long property
        # tails. When CiShardCount is 8:
        # 1. List all workspace tests without `--partition`.
        # 2. Pre-load each shard with its configured overhead (such as
        #    EvidenceGate on shard 1).
        # 3. Assign all workspace tests (including *_shard_0..7 property tests)
        #    via deterministic concurrency-aware Longest Processing Time (LPT)
        #    bin-packing using `.config/windows-shard-weights.json` and the
        #    nextest test-group `max-threads` limits from `.config/nextest.toml`
        #    (with deterministic hash tie-breaking for unlisted tests), and emit
        #    the exact per-shard `default-filter` so the union across all 8
        #    shards covers 100% of workspace tests with zero overlap or
        #    omissions.
        # When CiShardCount is not 8, run a single hash-partitioned pass.
        if ($CiShardCount -ne 8) {
            $nextestShardPartitionArgs = @("--partition", "hash:${CiShard}/${CiShardCount}")
        }
        $nextestShardSuffix = " (shard $CiShard/$CiShardCount)"
    }

    # Single-owner Windows CI step assignments:
    # - windows_static (-CiStatic) runs static checks (and -CiDoctests runs workspace doctests when scoped).
    # - windows_secondary (-CiLane <lane>) runs NoDefaultTests, FaultTests, and E5.
    # - windows_shard (-CiShard <1-N> -CiShardCount <N> -ArchiveFile <path>) runs archive partitions (and EvidenceGate on shard 1).
    $ciStepOwner = @{
        Format = "static"
        LegacyNames = "static"
        NoPathAttrs = "static"
        WildcardReexports = "static"
        PythonImports = "static"
        CliMldsaCfg = "static"
        FileSizeRatchet = "static"
        VisibilityRatchet = "static"
        BuildFirewall = "static"
        ClippyDefault = "static"
        ClippyFaultHostedClient = "static"
        ClippyNoDefault = "static"
        WireTables = "static"
        ConformanceStatic = "static"
        ConformanceBinary = "lane:E5"
        CliDocsCoverage = "static"
        M8Lab = "static"
        M9Corpus = "static"
        SnapshotTests = "static"
        SnapshotDrift = "static"
        ArtifactSchemas = "static"
        CheckFmtTests = "static"
        DocHonesty = "static"
        PrototypeAudit = "static"
        PrototypeAuditTests = "static"
        DocTests = "doctests"
        AdapterTests = "static"
        CargoDeny = "static"
        FaultTests = "lane:FaultTests"
        NoDefaultTests = "lane:NoDefaultTests"
        E5 = "lane:E5"
        EvidenceGate = 1
    }
    $isCiMode = $CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "" -or $CiShard -ne 0
    function Test-StepEnabled([string]$name) {
        if ($Worker) {
            return ($name -in @("Format", "NoPathAttrs", "CliMldsaCfg", "FileSizeRatchet", "VisibilityRatchet", "BuildFirewall", "ClippyDefault", "ClippyFaultHostedClient", "ClippyNoDefault"))
        }
        if (-not $isCiMode) {
            if ($Quick -and ($name -eq "WireTables" -or $name -eq "ConformanceStatic" -or $name -eq "ConformanceBinary" -or $name -eq "M8Lab" -or $name -eq "SnapshotTests" -or $name -eq "SnapshotDrift" -or $name -eq "ArtifactSchemas" -or $name -eq "CheckFmtTests")) {
                return $false
            }
            return $true
        }
        if (-not $ciStepOwner.ContainsKey($name)) {
            throw "No Windows CI owner assignment for check step '$name'."
        }
        $owner = $ciStepOwner[$name]
        if ($CiBuild -or $CiPrCore) { return $false }
        if ($CiStatic) { return ($owner -eq "static") }
        if ($CiDoctests) { return ($owner -eq "doctests") }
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
    # CI always sets the runner. Locally on Windows, set it too (when Python exists) so
    # the M6 offline tests run against the same isolation backend instead of failing closed.
    if ($env:CI -or ($IsWindows -and (Get-Command python -ErrorAction SilentlyContinue))) {
        $offlinePython = Resolve-PythonCommand "the M7 offline isolation runner"
        $offlineRunnerPath = Join-Path (Get-Location).Path "scripts\m7-offline.py"
        $offlineRunnerPrefix = $offlinePython + ' "' + $offlineRunnerPath + '" run'
        if (-not $hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $offlineRunnerPrefix }
        if (-not $hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $offlineRunnerPrefix }
    }

    function Restore-SparseRegistryConfig {
        # Swatinem/rust-cache removes config.json from sparse registry indices.
        # Restore it before Cargo runs in CI modes so warm registry caches skip
        # crates.io index network stalls.
        $cargoHome = if ($env:CARGO_HOME) {
            $env:CARGO_HOME
        } elseif ($env:USERPROFILE) {
            Join-Path $env:USERPROFILE ".cargo"
        } elseif ($HOME) {
            Join-Path $HOME ".cargo"
        } else {
            $null
        }
        if (-not $cargoHome) {
            return
        }
        $registryIndexRoot = Join-Path (Join-Path $cargoHome "registry") "index"
        if (Test-Path -LiteralPath $registryIndexRoot -PathType Container) {
            foreach ($indexDir in (Get-ChildItem -LiteralPath $registryIndexRoot -Directory -Filter "index.crates.io-*" -ErrorAction SilentlyContinue)) {
                $cacheDir = Join-Path $indexDir.FullName ".cache"
                $configPath = Join-Path $indexDir.FullName "config.json"
                if ((Test-Path -LiteralPath $cacheDir -PathType Container) -and -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
                    [IO.File]::WriteAllText($configPath, '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}', [Text.UTF8Encoding]::new($false))
                }
            }
        }
    }

    function Write-BgStepResult([string]$name, [string]$prefix) {
        Write-Host "==> $name" -ForegroundColor Cyan
        $logPath = "$prefix.log"
        $rcPath = "$prefix.rc"
        if (Test-Path -LiteralPath $logPath -PathType Leaf) {
            Get-Content -LiteralPath $logPath | ForEach-Object { Write-Host $_ }
        }
        $rc = 1
        if (Test-Path -LiteralPath $rcPath -PathType Leaf) {
            $rawRc = ([IO.File]::ReadAllText($rcPath)).Trim()
            if (-not [int]::TryParse($rawRc, [ref]$rc)) {
                $rc = 1
            }
        }
        if ($rc -ne 0) {
            Write-Host "FAILED: $name" -ForegroundColor Red
            return $rc
        }
        return 0
    }

    function Get-BoundedBgJobLimit {
        $cpus = [Environment]::ProcessorCount
        if ($cpus -lt 1) { return 1 }
        if ($cpus -gt 4) { return 4 }
        return $cpus
    }

    function Invoke-ParallelBgSteps([string]$root, [array]$steps, [int]$maxJobs) {
        if ($null -eq $steps -or $steps.Count -eq 0) {
            return
        }
        $boundedJobs = [Math]::Max(1, [Math]::Min($maxJobs, $steps.Count))
        $pool = [runspacefactory]::CreateRunspacePool(1, $boundedJobs)
        $pool.Open()
        $handles = [System.Collections.Generic.List[object]]::new()
        try {
            foreach ($stepSpec in $steps) {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $pool
                $null = $ps.AddScript({
                    param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                    $ErrorActionPreference = "Continue"
                    $PSNativeCommandUseErrorActionPreference = $false
                    Set-Location -LiteralPath $workRoot

                    function Invoke-BgStep([string]$stepPrefix, [scriptblock]$cmd) {
                        $logPath = "$stepPrefix.log"
                        $rcPath = "$stepPrefix.rc"
                        $rc = 0
                        try {
                            $global:LASTEXITCODE = 0
                            & $cmd *> $logPath
                            if ($null -ne $LASTEXITCODE) {
                                $rc = [int]$LASTEXITCODE
                            }
                        } catch {
                            $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                            $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                        }
                        [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
                    }

                    Invoke-BgStep $prefix { & $exe @cmdArgs }
                }).AddArgument($root).AddArgument([string]$stepSpec.Prefix).AddArgument([string]$stepSpec.Exe).AddArgument([string[]]$stepSpec.Args)
                $async = $ps.BeginInvoke()
                $handles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $async })
            }
            foreach ($entry in $handles) {
                try {
                    $null = $entry.PowerShell.EndInvoke($entry.Handle)
                } catch {
                    # Per-step failures are already captured in .log/.rc by Invoke-BgStep.
                }
            }
        } finally {
            foreach ($entry in $handles) {
                try { $entry.PowerShell.Stop() } catch {}
                try { $entry.PowerShell.Dispose() } catch {}
            }
            try { $pool.Close() } catch {}
            try { $pool.Dispose() } catch {}
        }
    }

    function Step([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
        $script:lastStepExitCode = 0
        Write-Host "==> $name" -ForegroundColor Cyan
        & $cmd
        if ($LASTEXITCODE -ne 0) {
            $script:lastStepExitCode = $LASTEXITCODE
            Write-Host "FAILED: $name" -ForegroundColor Red
            if (-not $NoExit) {
                exit $LASTEXITCODE
            }
        }
    }

    function Stop-RunspacePoolHandles($pool, $handles) {
        if ($null -ne $handles) {
            foreach ($entry in $handles) {
                try { $entry.PowerShell.Stop() } catch {}
                try { $entry.PowerShell.Dispose() } catch {}
            }
        }
        if ($null -ne $pool) {
            try { $pool.Close() } catch {}
            try { $pool.Dispose() } catch {}
        }
    }

    function Invoke-StaticCargoMetadata([string]$outputPath) {
        $metadata = $null
        $offlineOk = $false
        try {
            $metadata = & {
                $PSNativeCommandUseErrorActionPreference = $false
                cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features --offline 2>$null
            }
            $offlineOk = ($LASTEXITCODE -eq 0)
        } catch {
            $offlineOk = $false
        }
        if (-not $offlineOk) {
            $metadata = cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features
            if ($LASTEXITCODE -ne 0) {
                return
            }
        }
        [IO.File]::WriteAllText($outputPath, ($metadata -join "`n"), [Text.UTF8Encoding]::new($false))
    }

    function Start-StaticCargoMetadataBg([string]$workRoot, [string]$prefix, [string]$outputPath, [string[]]$wrapperArgs) {
        $pool = [runspacefactory]::CreateRunspacePool(1, 1)
        $pool.Open()
        $handles = [System.Collections.Generic.List[object]]::new()
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        $null = $ps.AddScript({
            param([string]$root, [string]$stepPrefix, [string]$outPath, [string[]]$cargoArgs)
            $ErrorActionPreference = "Continue"
            $PSNativeCommandUseErrorActionPreference = $false
            Set-Location -LiteralPath $root
            if ($null -eq $cargoArgs) { $cargoArgs = @() }
            $logPath = "$stepPrefix.log"
            $rcPath = "$stepPrefix.rc"
            $rc = 0
            try {
                $metadata = $null
                $offlineOk = $false
                try {
                    $global:LASTEXITCODE = 0
                    $metadata = cargo metadata @cargoArgs --locked --format-version 1 --all-features --offline 2>$null
                    $offlineOk = ($LASTEXITCODE -eq 0)
                } catch {
                    $offlineOk = $false
                }
                if (-not $offlineOk) {
                    $global:LASTEXITCODE = 0
                    $metadata = cargo metadata @cargoArgs --locked --format-version 1 --all-features 2>$logPath
                    if ($null -ne $LASTEXITCODE) {
                        $rc = [int]$LASTEXITCODE
                    } else {
                        $rc = 1
                    }
                }
                if ($rc -eq 0) {
                    [IO.File]::WriteAllText($outPath, ($metadata -join "`n"), [Text.UTF8Encoding]::new($false))
                }
            } catch {
                $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
            }
            [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
        }).AddArgument($workRoot).AddArgument($prefix).AddArgument($outputPath).AddArgument([string[]]$wrapperArgs)
        $handles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        return @{ Pool = $pool; Handles = $handles }
    }

    function Complete-StaticCargoMetadataBg([string]$prefix, $pool, $handles) {
        $metaPoolFailed = $false
        if ($null -ne $handles) {
            foreach ($entry in $handles) {
                try {
                    $null = $entry.PowerShell.EndInvoke($entry.Handle)
                    if ($entry.PowerShell.HadErrors) {
                        $metaPoolFailed = $true
                        foreach ($err in $entry.PowerShell.Streams.Error) {
                            Write-Host $err -ForegroundColor Red
                        }
                    }
                } catch {
                    $metaPoolFailed = $true
                    Write-Host $_ -ForegroundColor Red
                }
            }
        }
        Stop-RunspacePoolHandles $pool $handles
        $metaExit = Write-BgStepResult "cargo metadata (shared static graph)" $prefix
        if ($metaExit -ne 0) {
            exit $metaExit
        }
        if ($metaPoolFailed) {
            exit 1
        }
    }

    function Record-CargoJsonUnits([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
        if ([string]::IsNullOrEmpty($ActiveUnitsFile)) {
            Step $name $cmd -NoExit:$NoExit
            return
        }
        $script:lastStepExitCode = 0
        $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
        if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
            New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
        }
        Write-Host "==> $name" -ForegroundColor Cyan
        $lines = @(& $cmd)
        $cmdExit = $LASTEXITCODE
        if ($lines.Count -gt 0) {
            [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$lines, [Text.UTF8Encoding]::new($false))
        } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
            [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
        }
        if ($cmdExit -ne 0) {
            $script:lastStepExitCode = $cmdExit
            Write-Host "FAILED: $name" -ForegroundColor Red
            if (-not $NoExit) {
                exit $cmdExit
            }
        }
    }

    $isDeferred8WayArchiveShard = ($CiShard -ne 0 -and $CiLane -eq "" -and $ArchiveFile -ne "" -and $CiShardCount -eq 8)
    $hasPrecomputedFirewallGraph = $false
    if ($CiShard -ne 0 -and $CiLane -eq "") {
        if ($FirewallGraphJson -ne "") {
            if (-not (Test-Path -LiteralPath $FirewallGraphJson -PathType Leaf)) {
                throw "Precomputed firewall graph not found: $FirewallGraphJson"
            }
            $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH = $FirewallGraphJson
        }
        if ($ArchiveFile -ne "" -and -not [string]::IsNullOrEmpty($env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH)) {
            if (-not (Test-Path -LiteralPath $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH -PathType Leaf)) {
                throw "Precomputed firewall graph not found: $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH"
            }
            $hasPrecomputedFirewallGraph = $true
        }
    }

    function Invoke-AdapterLibTests([switch]$NoExit) {
        if ([string]::IsNullOrEmpty($ActiveUnitsFile)) {
            Step-TestRun "cargo test (adapter crates)" { cargo test @cargoWrapperArgs --locked -p pqvcs-e5-test-adapter -p pqvcs-feature-qualification-adapter --lib } -NoExit:$NoExit
            return
        }
        $script:lastStepExitCode = 0
        $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
        if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
            New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
        }
        Write-Host "==> build and record active Cargo units (adapter crates)" -ForegroundColor Cyan
        $buildLines = @(cargo test @cargoWrapperArgs --locked --no-run --message-format=json-render-diagnostics -p pqvcs-e5-test-adapter -p pqvcs-feature-qualification-adapter --lib)
        $buildExit = $LASTEXITCODE
        if ($buildLines.Count -gt 0) {
            [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$buildLines, [Text.UTF8Encoding]::new($false))
        } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
            [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
        }
        if ($buildExit -ne 0) {
            $script:lastStepExitCode = $buildExit
            Write-Host "FAILED: build and record active Cargo units (adapter crates)" -ForegroundColor Red
            if (-not $NoExit) {
                exit $buildExit
            }
            return
        }
        $adapterTestExes = [System.Collections.Generic.List[string]]::new()
        foreach ($line in $buildLines) {
            $text = [string]$line
            if ($text.StartsWith("{")) {
                $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $null -ne $msg.profile -and $msg.profile.test -eq $true -and -not [string]::IsNullOrEmpty($msg.executable)) {
                    $adapterTestExes.Add([string]$msg.executable)
                }
            }
        }
        if ($adapterTestExes.Count -lt 2) {
            $script:lastStepExitCode = 1
            Write-Host "FAILED: adapter test binary paths missing from cargo test JSON output" -ForegroundColor Red
            if (-not $NoExit) {
                exit 1
            }
            return
        }
        foreach ($adapterTestExe in $adapterTestExes) {
            Step-TestRun "cargo test (adapter crates: $([IO.Path]::GetFileNameWithoutExtension($adapterTestExe)))" { & $adapterTestExe } -NoExit:$NoExit
            if ($script:lastStepExitCode -ne 0) {
                return
            }
        }
    }

    function Invoke-M7OfflinePreflightProbe {
        if ($env:CI -and -not $CiBuild -and -not $CiStatic -and -not $CiDoctests -and -not $CiPrCore -and $CiLane -eq "" -and -not $hadM7OfflineProbeReceipt) {
            if ($env:ORD_M6_OFFLINE_RUNNER -eq $offlineRunnerPrefix -or $env:ORD_M5_OFFLINE_RUNNER -eq $offlineRunnerPrefix) {
                $probeReceiptBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
                $offlineProbeReceiptPath = Join-Path $probeReceiptBase ("ord-m7-probe-receipt-{0}.json" -f [Guid]::NewGuid().ToString("N"))
                $script:offlineProbeReceiptPath = $offlineProbeReceiptPath
                $env:ORD_M7_OFFLINE_PROBE_NONCE = [Guid]::NewGuid().ToString("N")
                Step "M7 offline isolation preflight probe" { & $offlinePython $offlineRunnerPath probe --receipt-out $offlineProbeReceiptPath }
                if (-not (Test-Path -LiteralPath $offlineProbeReceiptPath -PathType Leaf)) {
                    Write-Host "FAILED: M7 offline isolation preflight probe (missing probe receipt)" -ForegroundColor Red
                    exit 2
                }
                $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $offlineProbeReceiptPath
            }
        }
    }

    function Ensure-OfflineCargoMetadata {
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

    function Get-ShardPreflightRequirements {
        param(
            [string]$listJson = "",
            [AllowEmptyCollection()]
            [object[]]$AssignedTests = $null
        )
        $needsOfflineMetadata = $false
        $needsM7OfflineProbe = $false
        if ($null -ne $AssignedTests) {
            foreach ($entry in $AssignedTests) {
                $packageName = if ($entry.PackageName) { [string]$entry.PackageName } else { "" }
                $binaryId = if ($entry.BinaryId) { [string]$entry.BinaryId } else { "" }
                $testName = if ($entry.TestName) { [string]$entry.TestName } else { "" }
                $isBuildFirewall = ($packageName -eq "pqvcs-build-firewall" -or $binaryId -eq "pqvcs-build-firewall" -or $binaryId.StartsWith("pqvcs-build-firewall::"))
                $isServerSim = ($packageName -eq "pqvcs-server-sim" -or $binaryId -eq "pqvcs-server-sim" -or $binaryId.StartsWith("pqvcs-server-sim::"))
                if ($isBuildFirewall) {
                    $needsOfflineMetadata = $true
                }
                if ($isServerSim -and ($testName -match '(^|::)(m6_export|m6_journey|m6_pilot)(::|_|$)')) {
                    $needsM7OfflineProbe = $true
                }
            }
            return @{
                NeedsOfflineMetadata = $needsOfflineMetadata
                NeedsM7OfflineProbe = $needsM7OfflineProbe
            }
        }
        $listed = $listJson | ConvertFrom-Json
        if ($null -ne $listed.'rust-suites') {
            foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
                $suite = $suiteProp.Value
                if ($suite.status -ne "listed" -or $null -eq $suite.testcases) {
                    continue
                }
                $packageName = if ($suite.'package-name') { [string]$suite.'package-name' } else { "" }
                $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }
                $isBuildFirewall = ($packageName -eq "pqvcs-build-firewall" -or $binaryId -eq "pqvcs-build-firewall" -or $binaryId.StartsWith("pqvcs-build-firewall::"))
                $isServerSim = ($packageName -eq "pqvcs-server-sim" -or $binaryId -eq "pqvcs-server-sim" -or $binaryId.StartsWith("pqvcs-server-sim::"))
                if (-not $isBuildFirewall -and -not $isServerSim) {
                    continue
                }
                foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                    $tc = $tcProp.Value
                    if ($null -ne $tc.'filter-match' -and $tc.'filter-match'.status -eq "matches") {
                        if ($isBuildFirewall) {
                            $needsOfflineMetadata = $true
                        }
                        if ($isServerSim) {
                            $testName = [string]$tcProp.Name
                            if ($testName -match '(^|::)(m6_export|m6_journey|m6_pilot)(::|_|$)') {
                                $needsM7OfflineProbe = $true
                            }
                        }
                    }
                }
            }
        }
        return @{
            NeedsOfflineMetadata = $needsOfflineMetadata
            NeedsM7OfflineProbe = $needsM7OfflineProbe
        }
    }

    if (-not $isDeferred8WayArchiveShard -and -not $CiPrCore) {
        Invoke-M7OfflinePreflightProbe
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
        if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
            $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
            if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
                New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
            }
            $writer = [IO.StreamWriter]::new($ActiveUnitsFile, $true, [Text.UTF8Encoding]::new($false))
            try {
                cargo test @cargoWrapperArgs --locked --doc --message-format=json-render-diagnostics @doctestPkgArgs @featureArgs | ForEach-Object {
                    $line = [string]$_
                    if ($line.StartsWith("{")) {
                        $writer.WriteLine($line)
                    } else {
                        Write-Host $line
                    }
                }
            } finally {
                $writer.Dispose()
            }
        } else {
            cargo test @cargoWrapperArgs --locked --doc @doctestPkgArgs @featureArgs
        }
    }

    # Runs a test command while proving at least one test passed. `cargo test`
    # exits zero for a mistyped filter that matches nothing, and older nextest
    # configurations could be told to pass empty selections; neither may become
    # silent check-script success. Output still streams live through Tee-Object.
    function Step-TestRun([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
        $script:lastStepExitCode = 0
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
            $script:lastStepExitCode = $exitCode
            Write-Host "FAILED: $name" -ForegroundColor Red
            if (-not $NoExit) {
                exit $exitCode
            }
            return
        }
        if ($passed -eq 0) {
            $script:lastStepExitCode = 1
            Write-Host "FAILED: $name (no tests passed; empty filter or skipped run)" -ForegroundColor Red
            if (-not $NoExit) {
                exit 1
            }
            return
        }
    }

    function Format-NextestExactMatcher([string]$value) {
        return $value.Replace('\', '\\').Replace(')', '\)')
    }

    function ConvertTo-WeightMs([double]$seconds, [long]$minimumMs = 1) {
        if ([double]::IsNaN($seconds) -or [double]::IsInfinity($seconds) -or $seconds -lt 0.0) {
            return $minimumMs
        }
        $ms = [long][Math]::Round($seconds * 1000.0)
        if ($ms -lt $minimumMs) {
            return $minimumMs
        }
        return $ms
    }

    function Get-WindowsShardWeights([string]$workspaceRoot) {
        $weightsPath = if (-not [string]::IsNullOrWhiteSpace($env:ORD_WINDOWS_SHARD_WEIGHTS_FILE)) {
            $env:ORD_WINDOWS_SHARD_WEIGHTS_FILE
        } else {
            Join-Path (Join-Path $workspaceRoot ".config") "windows-shard-weights.json"
        }
        $testWeights = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
        $moduleWeights = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
        $shardOverhead = [System.Collections.Generic.Dictionary[int, long]]::new()
        $defaultWeightMs = [long]250

        if (-not (Test-Path -LiteralPath $weightsPath -PathType Leaf)) {
            Write-Warning "Windows shard weights manifest not found at '$weightsPath'; falling back to default weight (0.25s) and deterministic hash tie-breaking."
            return @{
                DefaultWeightMs = $defaultWeightMs
                TestWeights = $testWeights
                ModuleWeights = $moduleWeights
                ShardOverhead = $shardOverhead
            }
        }

        $raw = [IO.File]::ReadAllText($weightsPath) | ConvertFrom-Json
        if ($null -ne $raw.default_weight_secs) {
            $defaultWeightMs = ConvertTo-WeightMs ([double]$raw.default_weight_secs) 1
        }
        if ($null -ne $raw.test_weights_secs) {
            foreach ($prop in $raw.test_weights_secs.PSObject.Properties) {
                $testWeights[[string]$prop.Name] = ConvertTo-WeightMs ([double]$prop.Value) 1
            }
        }
        if ($null -ne $raw.module_weights_secs) {
            foreach ($prop in $raw.module_weights_secs.PSObject.Properties) {
                $moduleWeights[[string]$prop.Name] = ConvertTo-WeightMs ([double]$prop.Value) 1
            }
        }
        if ($null -ne $raw.shard_overhead_secs) {
            foreach ($prop in $raw.shard_overhead_secs.PSObject.Properties) {
                $shardKey = 0
                if ([int]::TryParse([string]$prop.Name, [ref]$shardKey) -and $shardKey -ge 1) {
                    $shardOverhead[$shardKey] = ConvertTo-WeightMs ([double]$prop.Value) 0
                }
            }
        }

        return @{
            DefaultWeightMs = $defaultWeightMs
            TestWeights = $testWeights
            ModuleWeights = $moduleWeights
            ShardOverhead = $shardOverhead
        }
    }

    function Get-WindowsShardTestWeightMs([string]$binaryId, [string]$packageName, [string]$testName, [hashtable]$weights) {
        $testMap = $weights.TestWeights
        $moduleMap = $weights.ModuleWeights
        $weightVal = [long]0

        $binaryFullKey = "${binaryId}::${testName}"
        if ($testMap.TryGetValue($binaryFullKey, [ref]$weightVal)) {
            return $weightVal
        }
        if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
            $pkgFullKey = "${packageName}::${testName}"
            if ($testMap.TryGetValue($pkgFullKey, [ref]$weightVal)) {
                return $weightVal
            }
        }

        # Check longest matching module prefix under binaryId, then packageName.
        $sepIdx = $testName.LastIndexOf("::")
        while ($sepIdx -gt 0) {
            $modPrefix = $testName.Substring(0, $sepIdx)
            if ($moduleMap.TryGetValue("${binaryId}::${modPrefix}", [ref]$weightVal)) {
                return $weightVal
            }
            if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
                if ($moduleMap.TryGetValue("${packageName}::${modPrefix}", [ref]$weightVal)) {
                    return $weightVal
                }
            }
            $sepIdx = $modPrefix.LastIndexOf("::")
        }

        if ($moduleMap.TryGetValue($binaryId, [ref]$weightVal)) {
            return $weightVal
        }
        if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
            if ($moduleMap.TryGetValue($packageName, [ref]$weightVal)) {
                return $weightVal
            }
        }

        return [long]$weights.DefaultWeightMs
    }

    function Get-WindowsShardTestGroupConfig([string]$workspaceRoot) {
        $groupLimits = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        $rules = [System.Collections.Generic.List[object]]::new()
        $nextestConfigPath = Join-Path (Join-Path $workspaceRoot ".config") "nextest.toml"

        if (Test-Path -LiteralPath $nextestConfigPath -PathType Leaf) {
            $section = ""
            $pendingFilter = ""
            $pendingGroup = ""
            $flushOverride = {
                if (-not [string]::IsNullOrEmpty($pendingFilter) -and -not [string]::IsNullOrEmpty($pendingGroup)) {
                    if ($pendingFilter -match 'package\(=([^)]+)\)\s*&\s*test\(/(.+)/\)') {
                        $rules.Add([PSCustomObject]@{
                            Package = $Matches[1]
                            TestRegex = $Matches[2]
                            Group = $pendingGroup
                        })
                    }
                }
                $pendingFilter = ""
                $pendingGroup = ""
            }
            foreach ($rawLine in [IO.File]::ReadLines($nextestConfigPath)) {
                $line = $rawLine.Trim()
                if ([string]::IsNullOrEmpty($line) -or $line.StartsWith("#")) {
                    continue
                }
                if ($line -eq "[[profile.ci-windows-shard.overrides]]") {
                    & $flushOverride
                    $section = "ci-windows-shard-override"
                    continue
                }
                if ($line.StartsWith("[")) {
                    & $flushOverride
                    $section = $line
                    continue
                }
                if ($section -eq "[test-groups]") {
                    if ($line -match '^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*max-threads\s*=\s*(\d+)') {
                        $groupLimits[$Matches[1]] = [Math]::Max(1, [int]$Matches[2])
                    }
                } elseif ($section -eq "ci-windows-shard-override") {
                    if ($line -match "^filter\s*=\s*'([^']+)'") {
                        $pendingFilter = $Matches[1]
                    } elseif ($line -match '^filter\s*=\s*"([^"]+)"') {
                        $pendingFilter = $Matches[1]
                    } elseif ($line -match '^test-group\s*=\s*"([^"]+)"') {
                        $pendingGroup = $Matches[1]
                    } elseif ($line -match "^test-group\s*=\s*'([^']+)'") {
                        $pendingGroup = $Matches[1]
                    }
                }
            }
            & $flushOverride
        }

        if ($groupLimits.Count -eq 0 -or $rules.Count -eq 0) {
            $groupLimits.Clear()
            $rules.Clear()
            $groupLimits["windows-subprocess-heavy"] = 3
            $groupLimits["windows-ord-property"] = 3
            $rules.Add([PSCustomObject]@{
                Package = "pqvcs-cli"
                TestRegex = '^(backend_prop_git_crash|prop_git_(agent|clean|drift|export|ignore|import|index|no_panic|objects|smudge|undo|verify|wc))::'
                Group = "windows-subprocess-heavy"
            })
            $rules.Add([PSCustomObject]@{
                Package = "pqvcs-cli"
                TestRegex = '^(backend_prop_no_panic|prop_undo|prop_undo_run)::'
                Group = "windows-ord-property"
            })
        }

        return @{
            GroupLimits = $groupLimits
            Rules = $rules
        }
    }

    function Resolve-WindowsShardTestGroup([string]$packageName, [string]$binaryId, [string]$testName, [hashtable]$groupConfig) {
        foreach ($rule in $groupConfig.Rules) {
            $pkgMatches = ($packageName -eq $rule.Package) -or (
                [string]::IsNullOrEmpty($packageName) -and (
                    $binaryId -eq $rule.Package -or $binaryId.StartsWith("$($rule.Package)::")
                )
            )
            if ($pkgMatches -and ($testName -cmatch $rule.TestRegex)) {
                if ($groupConfig.GroupLimits.ContainsKey($rule.Group)) {
                    return $rule.Group
                }
            }
        }
        return ""
    }

    function Resolve-WindowsShardPartition([string]$listJson, [int]$shard, [int]$shardCount, [string]$workspaceRoot, [int]$runnerThreads = 4) {
        $weights = Get-WindowsShardWeights -workspaceRoot $workspaceRoot
        $groupConfig = Get-WindowsShardTestGroupConfig -workspaceRoot $workspaceRoot
        $listed = $listJson | ConvertFrom-Json
        $effectiveRunnerThreads = [Math]::Max(1, $runnerThreads)
        $groupNames = @($groupConfig.GroupLimits.Keys | Sort-Object)

        $shardOverheads = [long[]]::new($shardCount + 1)
        $shardGlobalSlots = [object[]]::new($shardCount + 1)
        $shardGlobalMakespans = [long[]]::new($shardCount + 1)
        $shardGroupSlots = [object[]]::new($shardCount + 1)
        $shardGroupMakespans = [object[]]::new($shardCount + 1)
        $shardGroupWork = [object[]]::new($shardCount + 1)
        $shardTotalWork = [long[]]::new($shardCount + 1)
        $shardMakespans = [long[]]::new($shardCount + 1)
        $shardBuckets = [object[]]::new($shardCount + 1)
        for ($s = 1; $s -le $shardCount; $s++) {
            $overheadMs = [long]0
            if ($weights.ShardOverhead.TryGetValue($s, [ref]$overheadMs)) {
                $shardOverheads[$s] = $overheadMs
            } else {
                $shardOverheads[$s] = [long]0
            }
            $shardGlobalSlots[$s] = [long[]]::new($effectiveRunnerThreads)
            $shardGlobalMakespans[$s] = [long]0
            $gSlots = [System.Collections.Generic.Dictionary[string, long[]]]::new([System.StringComparer]::Ordinal)
            $gMakespans = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
            $gWork = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
            foreach ($gName in $groupNames) {
                $limit = [Math]::Max(1, [int]$groupConfig.GroupLimits[$gName])
                $gSlots[$gName] = [long[]]::new($limit)
                $gMakespans[$gName] = [long]0
                $gWork[$gName] = [long]0
            }
            $shardGroupSlots[$s] = $gSlots
            $shardGroupMakespans[$s] = $gMakespans
            $shardGroupWork[$s] = $gWork
            $shardTotalWork[$s] = [long]0
            $shardMakespans[$s] = $shardOverheads[$s]
            $shardBuckets[$s] = [System.Collections.Generic.List[object]]::new()
        }

        $unpinned = [System.Collections.Generic.List[object]]::new()
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            if ($null -ne $listed.'rust-suites') {
                foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
                    $suite = $suiteProp.Value
                    if ($suite.status -ne "listed" -or $null -eq $suite.testcases) {
                        continue
                    }
                    $packageName = if ($suite.'package-name') { [string]$suite.'package-name' } else { "" }
                    $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }

                    foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                        $tc = $tcProp.Value
                        if ($null -eq $tc.'filter-match' -or $tc.'filter-match'.status -ne "matches") {
                            continue
                        }
                        $testName = [string]$tcProp.Name
                        $weightMs = Get-WindowsShardTestWeightMs -binaryId $binaryId -packageName $packageName -testName $testName -weights $weights
                        $testGroup = Resolve-WindowsShardTestGroup -packageName $packageName -binaryId $binaryId -testName $testName -groupConfig $groupConfig
                        $groupLimit = if (-not [string]::IsNullOrEmpty($testGroup)) { [int]$groupConfig.GroupLimits[$testGroup] } else { $effectiveRunnerThreads }
                        $hashInput = [System.Text.Encoding]::UTF8.GetBytes("${binaryId}::${testName}")
                        $hashBytes = $sha256.ComputeHash($hashInput)
                        $tieHex = ([System.BitConverter]::ToString($hashBytes, 0, 8)).Replace("-", "").ToLowerInvariant()
                        [uint32]$bucketWord = (([uint32]$hashBytes[0] -shl 24) -bor ([uint32]$hashBytes[1] -shl 16) -bor ([uint32]$hashBytes[2] -shl 8) -bor [uint32]$hashBytes[3])
                        $preferredShard = [int]($bucketWord % [uint32]$shardCount) + 1
                        $unpinned.Add([PSCustomObject]@{
                            BinaryId = $binaryId
                            PackageName = $packageName
                            TestName = $testName
                            WeightMs = $weightMs
                            TestGroup = $testGroup
                            GroupLimit = $groupLimit
                            TieHex = $tieHex
                            PreferredShard = $preferredShard
                            Pinned = $false
                        })
                    }
                }
            }
        } finally {
            $sha256.Dispose()
        }

        # Deterministic LPT order: heaviest first, tighter concurrency group first, then SHA-256 tie-breaker, then ordinal binaryId/testName.
        $unpinned.Sort([System.Comparison[object]]{
            param($a, $b)
            $cmp = $b.WeightMs.CompareTo($a.WeightMs)
            if ($cmp -ne 0) { return $cmp }
            $cmp = $a.GroupLimit.CompareTo($b.GroupLimit)
            if ($cmp -ne 0) { return $cmp }
            $cmp = [System.StringComparer]::Ordinal.Compare($a.TieHex, $b.TieHex)
            if ($cmp -ne 0) { return $cmp }
            $cmp = [System.StringComparer]::Ordinal.Compare($a.BinaryId, $b.BinaryId)
            if ($cmp -ne 0) { return $cmp }
            return [System.StringComparer]::Ordinal.Compare($a.TestName, $b.TestName)
        })

        $globalMaxMakespan = $shardMakespans[1]
        for ($s = 2; $s -le $shardCount; $s++) {
            if ($shardMakespans[$s] -gt $globalMaxMakespan) { $globalMaxMakespan = $shardMakespans[$s] }
        }

        foreach ($entry in $unpinned) {
            $w = [long]$entry.WeightMs
            $group = [string]$entry.TestGroup
            $bestShard = 1
            $bestPeak = [long]::MaxValue
            $bestGroupWork = [long]::MaxValue
            $bestTotalWork = [long]::MaxValue
            $bestMakespan = [long]::MaxValue
            $bestDist = [int]::MaxValue
            $bestGlobalIdx = 0
            $bestGroupIdx = 0

            for ($s = 1; $s -le $shardCount; $s++) {
                $gSlotsArr = $shardGlobalSlots[$s]
                $minGlobalIdx = 0
                $minGlobalVal = $gSlotsArr[0]
                for ($i = 1; $i -lt $gSlotsArr.Length; $i++) {
                    if ($gSlotsArr[$i] -lt $minGlobalVal) {
                        $minGlobalVal = $gSlotsArr[$i]
                        $minGlobalIdx = $i
                    }
                }
                $candGlobalMakespan = $minGlobalVal + $w
                if ($shardGlobalMakespans[$s] -gt $candGlobalMakespan) {
                    $candGlobalMakespan = $shardGlobalMakespans[$s]
                }

                $candWorkMakespan = $candGlobalMakespan
                $candGroupWork = [long]0
                $minGroupIdx = 0
                $sGroupMakespans = $shardGroupMakespans[$s]
                foreach ($gName in $groupNames) {
                    $gm = $sGroupMakespans[$gName]
                    if ($gName -eq $group) {
                        $grpArr = $shardGroupSlots[$s][$gName]
                        $minGroupIdx = 0
                        $minGroupVal = $grpArr[0]
                        for ($i = 1; $i -lt $grpArr.Length; $i++) {
                            if ($grpArr[$i] -lt $minGroupVal) {
                                $minGroupVal = $grpArr[$i]
                                $minGroupIdx = $i
                            }
                        }
                        $candGrpMakespan = $minGroupVal + $w
                        if ($gm -gt $candGrpMakespan) {
                            $candGrpMakespan = $gm
                        }
                        if ($candGrpMakespan -gt $candWorkMakespan) {
                            $candWorkMakespan = $candGrpMakespan
                        }
                        $candGroupWork = $shardGroupWork[$s][$gName] + $w
                    } elseif ($gm -gt $candWorkMakespan) {
                        $candWorkMakespan = $gm
                    }
                }

                $candMakespan = $shardOverheads[$s] + $candWorkMakespan
                $candPeak = if ($candMakespan -gt $globalMaxMakespan) { $candMakespan } else { $globalMaxMakespan }
                $candTotalWork = $shardTotalWork[$s] + $w
                $candDist = ($s - $entry.PreferredShard + $shardCount) % $shardCount

                $isBetter = $false
                if ($candPeak -lt $bestPeak) {
                    $isBetter = $true
                } elseif ($candPeak -eq $bestPeak) {
                    if ($candGroupWork -lt $bestGroupWork) {
                        $isBetter = $true
                    } elseif ($candGroupWork -eq $bestGroupWork) {
                        if ($candTotalWork -lt $bestTotalWork) {
                            $isBetter = $true
                        } elseif ($candTotalWork -eq $bestTotalWork) {
                            if ($candMakespan -lt $bestMakespan) {
                                $isBetter = $true
                            } elseif ($candMakespan -eq $bestMakespan -and $candDist -lt $bestDist) {
                                $isBetter = $true
                            }
                        }
                    }
                }

                if ($isBetter) {
                    $bestShard = $s
                    $bestPeak = $candPeak
                    $bestGroupWork = $candGroupWork
                    $bestTotalWork = $candTotalWork
                    $bestMakespan = $candMakespan
                    $bestDist = $candDist
                    $bestGlobalIdx = $minGlobalIdx
                    $bestGroupIdx = $minGroupIdx
                }
            }

            $shardBuckets[$bestShard].Add($entry)
            $shardGlobalSlots[$bestShard][$bestGlobalIdx] += $w
            if ($shardGlobalSlots[$bestShard][$bestGlobalIdx] -gt $shardGlobalMakespans[$bestShard]) {
                $shardGlobalMakespans[$bestShard] = $shardGlobalSlots[$bestShard][$bestGlobalIdx]
            }
            if (-not [string]::IsNullOrEmpty($group)) {
                $grpArr = $shardGroupSlots[$bestShard][$group]
                $grpArr[$bestGroupIdx] += $w
                if ($grpArr[$bestGroupIdx] -gt $shardGroupMakespans[$bestShard][$group]) {
                    $shardGroupMakespans[$bestShard][$group] = $grpArr[$bestGroupIdx]
                }
                $shardGroupWork[$bestShard][$group] += $w
            }
            $shardTotalWork[$bestShard] += $w
            $shardMakespans[$bestShard] = $bestMakespan
            if ($bestMakespan -gt $globalMaxMakespan) {
                $globalMaxMakespan = $bestMakespan
            }
        }

        $minLoad = $shardMakespans[1]
        $maxLoad = $shardMakespans[1]
        for ($s = 2; $s -le $shardCount; $s++) {
            if ($shardMakespans[$s] -lt $minLoad) { $minLoad = $shardMakespans[$s] }
            if ($shardMakespans[$s] -gt $maxLoad) { $maxLoad = $shardMakespans[$s] }
        }

        return @{
            AssignedTests = $shardBuckets[$shard]
            EstimatedLoadMs = $shardMakespans[$shard]
            EstimatedSpreadMs = ($maxLoad - $minLoad)
            ShardLoadsMs = $shardMakespans
        }
    }

    function New-CombinedShardNextestConfig {
        param(
            [AllowEmptyCollection()]
            [object[]]$AssignedTests = $null,
            [string]$listJson = "",
            [string]$shardedPropertyFilter = "",
            [string]$workspaceRoot,
            [string]$outputPath
        )
        $clauses = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $AssignedTests) {
            $byBinary = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::Ordinal)
            foreach ($entry in $AssignedTests) {
                $binaryId = [string]$entry.BinaryId
                $testName = [string]$entry.TestName
                $list = $null
                if (-not $byBinary.TryGetValue($binaryId, [ref]$list)) {
                    $list = [System.Collections.Generic.List[string]]::new()
                    $byBinary[$binaryId] = $list
                }
                $list.Add($testName)
            }
            $binaryIds = [System.Collections.Generic.List[string]]::new($byBinary.Keys)
            $binaryIds.Sort([System.StringComparer]::Ordinal)
            foreach ($binaryId in $binaryIds) {
                $testNames = $byBinary[$binaryId]
                $testNames.Sort([System.StringComparer]::Ordinal)
                $matchedTests = [System.Collections.Generic.List[string]]::new($testNames.Count)
                foreach ($testName in $testNames) {
                    $matchedTests.Add("test(=" + (Format-NextestExactMatcher $testName) + ")")
                }
                if ($matchedTests.Count -gt 0) {
                    $escapedBinaryId = Format-NextestExactMatcher $binaryId
                    $testsExpr = [string]::Join(" | ", $matchedTests)
                    $clauses.Add("(binary_id(=$escapedBinaryId) & ($testsExpr))")
                }
            }
        } else {
            if (-not [string]::IsNullOrEmpty($shardedPropertyFilter)) {
                $clauses.Add("($shardedPropertyFilter)")
            }
            $listed = $listJson | ConvertFrom-Json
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
        }
        $combinedFilter = if ($clauses.Count -gt 0) { [string]::Join(" | ", $clauses) } else { "none()" }
        $escapedTomlFilter = $combinedFilter.Replace('\', '\\').Replace('"', '\"')
        $baseConfigPath = Join-Path (Join-Path $workspaceRoot ".config") "nextest.toml"
        $baseConfig = [IO.File]::ReadAllText($baseConfigPath)
        $profileBlock = "`n[profile.ci-windows-shard-combined]`ninherits = `"ci-windows-shard`"`ndefault-filter = `"$escapedTomlFilter`"`n"
        [IO.File]::WriteAllText($outputPath, $baseConfig + $profileBlock, [Text.UTF8Encoding]::new($false))
    }

    if ($isCiMode -or $env:CI) {
        Restore-SparseRegistryConfig
    }

    # Check all interim-backend packages in one invocation to unify dependencies.
    $interim = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-cli-core", "-p", "pqvcs-cli-runtime", "-p", "pqvcs-cli-hosted", "-p", "pqvcs-cli-wc", "-p", "pqvcs-cli-git", "-p", "pqvcs-cli-engine", "-p", "pqvcs-cli-proof", "-p", "pqvcs-cli-rehearse", "-p", "pqvcs-cli-agent", "-p", "pqvcs-cli-inspect", "-p", "pqvcs-cli-mutate", "-p", "pqvcs-cli", "-p", "pqvcs-keystore", "--no-default-features")
    # Pass 3 Clippy only lints the three crates with mldsa-context cfg gates; CLI crates
    # are guarded by scripts/check-cli-mldsa-cfg.py and still built/tested via $interim.
    $interimClippy = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-keystore", "--no-default-features")
    $clippyMessageFormatArgs = @()
    if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
        $clippyMessageFormatArgs = @("--message-format=json-render-diagnostics")
    }

    if ($CiStatic) {
        $ciStaticClippyFault = ($ScopeFault -ne "false")
        $ciStaticClippyNoDefault = ($ScopeNoDefault -ne "false")

        Record-CargoJsonUnits "cargo clippy" { cargo clippy @cargoWrapperArgs --locked --workspace --all-targets @featureArgs @clippyMessageFormatArgs -- -D warnings }
        if ($ciStaticClippyFault) {
            Record-CargoJsonUnits "cargo clippy (fault-injection)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings }
        } else {
            Write-Host "==> cargo clippy (fault-injection) (skipped; outside fault closure)" -ForegroundColor Cyan
        }
        if ($ciStaticClippyNoDefault) {
            Record-CargoJsonUnits "cargo clippy (no default features)" { cargo clippy @cargoWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings }
        } else {
            Write-Host "==> cargo clippy (no default features) (skipped; outside no_default closure)" -ForegroundColor Cyan
        }

        Invoke-AdapterLibTests

        Write-Host "Windows CI static checks passed." -ForegroundColor Green
        exit 0
    }

    if ($Worker) {
        $pythonCommand = Resolve-PythonCommand "worker static checks and scope graph classification"
        $workspaceRoot = (Get-Location).Path
        $workerScoped = $false
        $workerRunFirewall = $true
        $workerClippyFault = $true
        $workerClippyNoDefault = $true
        $workerExistingFiles = [System.Collections.Generic.List[string]]::new()
        $workerWildcardFiles = [System.Collections.Generic.List[string]]::new()
        $workerClippyPkgArgs = [System.Collections.Generic.List[string]]::new()

        if (-not [string]::IsNullOrEmpty($workerChangedFilesFile) -and (Test-Path -LiteralPath $workerChangedFilesFile -PathType Leaf)) {
            $workerPlanOk = $false
            $workerPlanLines = @()
            try {
                $manifestText = [IO.File]::ReadAllText($workerChangedFilesFile)
                $workerPlanLines = @(& {
                    $PSNativeCommandUseErrorActionPreference = $false
                    $manifestText | & $pythonCommand scripts/ci-scope-graph.py --repo-root . --worker-plan 2>$null
                })
                $workerPlanOk = ($LASTEXITCODE -eq 0)
            } catch {
                $workerPlanOk = $false
            }

            if ($workerPlanOk) {
                $scopeFault = ""
                $scopeNoDefault = ""
                $workerFailClosed = $true
                $planClippyNoDefault = $true
                foreach ($rawPlanLine in $workerPlanLines) {
                    $planLine = ([string]$rawPlanLine).TrimEnd("`r")
                    if ($planLine -eq "fault=true" -or $planLine -eq "fault=false") {
                        $scopeFault = $planLine.Substring("fault=".Length)
                    } elseif ($planLine -eq "no_default=true" -or $planLine -eq "no_default=false") {
                        $scopeNoDefault = $planLine.Substring("no_default=".Length)
                    } elseif ($planLine -eq "FAIL_CLOSED=0") {
                        $workerFailClosed = $false
                    } elseif ($planLine -eq "FAIL_CLOSED=1") {
                        $workerFailClosed = $true
                    } elseif ($planLine -eq "CLIPPY_NO_DEFAULT=0") {
                        $planClippyNoDefault = $false
                    } elseif ($planLine -eq "CLIPPY_NO_DEFAULT=1") {
                        $planClippyNoDefault = $true
                    } elseif ($planLine.StartsWith("CRATE=")) {
                        $workerClippyPkgArgs.Add("-p")
                        $workerClippyPkgArgs.Add($planLine.Substring("CRATE=".Length))
                    } elseif ($planLine.StartsWith("EXISTING=")) {
                        $workerExistingFiles.Add($planLine.Substring("EXISTING=".Length))
                    } elseif ($planLine.StartsWith("WILDCARD=")) {
                        $workerWildcardFiles.Add($planLine.Substring("WILDCARD=".Length))
                    }
                }

                if ($scopeFault -ne "" -and $scopeNoDefault -ne "" -and -not $workerFailClosed) {
                    $workerScoped = $true
                    $workerClippyFault = ($scopeFault -eq "true")
                    $workerClippyNoDefault = $planClippyNoDefault
                    $workerRunFirewall = ($env:ORD_WORKER_NEEDS_DEPS -ne "0")
                }
            }
        }

        $workerRunStatic = -not ($workerScoped -and $workerExistingFiles.Count -eq 0)
        if (-not $workerRunStatic) {
            Write-Host "==> static checks (skipped; no existing changed files)" -ForegroundColor Cyan
        }

        $workerHasBg = $workerRunStatic -or $workerRunFirewall
        $workerWorkspaceRoot = (Get-Location).Path
        $workerMetadataPath = $null
        $workerFirewallExe = $null
        if ($workerHasBg) {
            $staticTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
            $staticTmpDir = Join-Path $staticTmpBase ("ord-worker-static-{0}" -f [Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $staticTmpDir | Out-Null
        }

        if ($workerRunFirewall) {
            $workerMetadataPath = Join-Path $staticTmpDir "cargo-metadata.json"
            $workerMetadataPrefix = Join-Path $staticTmpDir "metadata"
            $workerMetadataBg = Start-StaticCargoMetadataBg $workerWorkspaceRoot $workerMetadataPrefix $workerMetadataPath $cargoWrapperArgs
            $workerMetadataPool = $workerMetadataBg.Pool
            $workerMetadataHandles = $workerMetadataBg.Handles

            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
                if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
                    New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
                }
                Write-Host "==> build and record active Cargo units (build firewall)" -ForegroundColor Cyan
                $fwBuildLines = @(cargo build @cargoWrapperArgs --locked --message-format=json-render-diagnostics -p pqvcs-build-firewall --no-default-features)
                $fwBuildExit = $LASTEXITCODE
                if ($fwBuildLines.Count -gt 0) {
                    [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$fwBuildLines, [Text.UTF8Encoding]::new($false))
                } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
                    [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
                }
                if ($fwBuildExit -ne 0) {
                    Write-Host "FAILED: build and record active Cargo units (build firewall)" -ForegroundColor Red
                    exit $fwBuildExit
                }
                foreach ($line in $fwBuildLines) {
                    $text = [string]$line
                    if ($text.StartsWith("{")) {
                        $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
                        if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $msg.target.name -eq "pqvcs-build-firewall" -and -not [string]::IsNullOrEmpty($msg.executable)) {
                            $workerFirewallExe = [string]$msg.executable
                        }
                    }
                }
                if ([string]::IsNullOrEmpty($workerFirewallExe)) {
                    Write-Host "FAILED: build firewall binary path missing from cargo build JSON output" -ForegroundColor Red
                    exit 1
                }
            } else {
                Step "cargo build (pqvcs-build-firewall)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-build-firewall --no-default-features }
                $workerTargetDir = if ($env:CARGO_TARGET_DIR) {
                    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path $workerWorkspaceRoot $env:CARGO_TARGET_DIR)) }
                } else {
                    Join-Path $workerWorkspaceRoot "target"
                }
                $workerFirewallExeName = if ($IsLinux -or $IsMacOS) { "pqvcs-build-firewall" } else { "pqvcs-build-firewall.exe" }
                $workerFirewallExe = Join-Path (Join-Path $workerTargetDir "debug") $workerFirewallExeName
            }

            Complete-StaticCargoMetadataBg $workerMetadataPrefix $workerMetadataPool $workerMetadataHandles
            $workerMetadataHandles = $null
            $workerMetadataPool = $null
        } else {
            Write-Host "==> locked dependency qualification and build firewall (skipped; no dependency or manifest changes)" -ForegroundColor Cyan
        }

        $workerOrderedSteps = [System.Collections.Generic.List[object]]::new()
        if ($workerHasBg) {
            $workerExecSpecs = [System.Collections.Generic.List[object]]::new()
            if ($workerRunStatic) {
                $existingArgs = if ($workerScoped) { $workerExistingFiles.ToArray() } else { @() }
                $wildcardArgs = if ($workerScoped) { $workerWildcardFiles.ToArray() } else { @() }

                $prefix = Join-Path $staticTmpDir "fmt"
                $workerOrderedSteps.Add(@{ Name = "cargo fmt --check"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 7; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check_fmt.py") + $existingArgs) })

                $prefix = Join-Path $staticTmpDir "legacy_names"
                $workerOrderedSteps.Add(@{ Name = "legacy naming guard"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 4; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/naming-guard.py") + $existingArgs) })

                $prefix = Join-Path $staticTmpDir "no_path_attrs"
                $workerOrderedSteps.Add(@{ Name = "no #[path] attributes"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-no-path-attrs.py") + $existingArgs) })

                $prefix = Join-Path $staticTmpDir "cli_mldsa_cfg"
                $workerOrderedSteps.Add(@{ Name = "CLI mldsa-context cfg guard"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-cli-mldsa-cfg.py") + $existingArgs) })

                $prefix = Join-Path $staticTmpDir "file_size_ratchet"
                $workerOrderedSteps.Add(@{ Name = "file-size ratchet"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 3; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-file-size-ratchet.py", "--check-slack") + $existingArgs) })

                $prefix = Join-Path $staticTmpDir "visibility_ratchet"
                $workerOrderedSteps.Add(@{ Name = "visibility ratchet"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 9; Prefix = $prefix; Exe = $pythonCommand; Args = @("scripts/check-visibility-ratchet.py") })

                if (-not $workerScoped -or $wildcardArgs.Count -gt 0) {
                    $prefix = Join-Path $staticTmpDir "wildcard_reexports"
                    $workerOrderedSteps.Add(@{ Name = "wildcard re-export check"; Prefix = $prefix })
                    $workerExecSpecs.Add(@{ Weight = 5; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-wildcard-reexports.py") + $wildcardArgs) })
                }
            }
            if ($workerRunFirewall) {
                $prefix = Join-Path $staticTmpDir "firewall"
                $workerOrderedSteps.Add(@{ Name = "locked dependency qualification and build firewall"; Prefix = $prefix })
                $workerExecSpecs.Add(@{ Weight = 1; Prefix = $prefix; Exe = $workerFirewallExe; Args = @("--metadata-path", $workerMetadataPath, ".") })
            }

            $env:PYTHONDONTWRITEBYTECODE = "1"
            $scheduledWorkerSpecs = @($workerExecSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
            $workerBgJobs = [Math]::Max(1, [Math]::Min((Get-BoundedBgJobLimit), $scheduledWorkerSpecs.Count))
            $workerPool = [runspacefactory]::CreateRunspacePool(1, $workerBgJobs)
            $workerPool.Open()
            $workerHandles = [System.Collections.Generic.List[object]]::new()
            foreach ($spec in $scheduledWorkerSpecs) {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $workerPool
                $null = $ps.AddScript({
                    param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                    $ErrorActionPreference = "Continue"
                    $PSNativeCommandUseErrorActionPreference = $false
                    Set-Location -LiteralPath $workRoot
                    if ($null -eq $cmdArgs) { $cmdArgs = @() }

                    $logPath = "$prefix.log"
                    $rcPath = "$prefix.rc"
                    $rc = 0
                    try {
                        $global:LASTEXITCODE = 0
                        & $exe @cmdArgs *> $logPath
                        if ($null -ne $LASTEXITCODE) {
                            $rc = [int]$LASTEXITCODE
                        }
                    } catch {
                        $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                        $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                    }
                    [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
                }).AddArgument($workerWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.Exe).AddArgument([string[]]$spec.Args)
                $workerHandles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
            }
        }

        $workerClippyExit = 0
        if ($workerScoped -and $workerClippyPkgArgs.Count -gt 0) {
            $clippyPkgArray = $workerClippyPkgArgs.ToArray()
            Record-CargoJsonUnits "cargo clippy" { cargo clippy @cargoWrapperArgs --locked @clippyPkgArray --all-targets @featureArgs @clippyMessageFormatArgs -- -D warnings } -NoExit
            if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
        } else {
            Record-CargoJsonUnits "cargo clippy" { cargo clippy @cargoWrapperArgs --locked --workspace --all-targets @featureArgs @clippyMessageFormatArgs -- -D warnings } -NoExit
            if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
        }

        if ($workerClippyExit -eq 0) {
            if ($workerClippyFault) {
                Record-CargoJsonUnits "cargo clippy (fault-injection)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings } -NoExit
                if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
            } else {
                Write-Host "==> cargo clippy (fault-injection) (skipped; outside fault closure)" -ForegroundColor Cyan
            }
        }

        if ($workerClippyExit -eq 0) {
            if ($workerClippyNoDefault) {
                Record-CargoJsonUnits "cargo clippy (no default features)" { cargo clippy @cargoWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings } -NoExit
                if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
            } else {
                Write-Host "==> cargo clippy (no default features) (skipped; outside no_default closure)" -ForegroundColor Cyan
            }
        }

        if ($workerHasBg) {
            $workerPoolFailed = $false
            foreach ($entry in $workerHandles) {
                try {
                    $null = $entry.PowerShell.EndInvoke($entry.Handle)
                    if ($entry.PowerShell.HadErrors) {
                        $workerPoolFailed = $true
                        foreach ($err in $entry.PowerShell.Streams.Error) {
                            Write-Host $err -ForegroundColor Red
                        }
                    }
                } catch {
                    $workerPoolFailed = $true
                    Write-Host $_ -ForegroundColor Red
                }
            }
            Stop-RunspacePoolHandles $workerPool $workerHandles
            $workerHandles = $null
            $workerPool = $null

            $bgExit = 0
            foreach ($st in $workerOrderedSteps) {
                $stepExit = Write-BgStepResult $st.Name $st.Prefix
                if ($stepExit -ne 0) {
                    $bgExit = $stepExit
                }
            }
            if ($staticTmpDir) {
                Remove-Item -LiteralPath $staticTmpDir -Recurse -Force -ErrorAction SilentlyContinue
                $staticTmpDir = $null
            }
            if ($workerClippyExit -ne 0) {
                exit $workerClippyExit
            }
            if ($bgExit -ne 0) {
                exit $bgExit
            }
            if ($workerPoolFailed) {
                exit 1
            }
        } elseif ($workerClippyExit -ne 0) {
            exit $workerClippyExit
        }

        Step-TestRun "worker: targeted nextest" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @WorkerArgs }
        $review = (& $pythonCommand scripts/automation/review_check.py | Out-String).Trim()
        if ($review) {
            Write-Host $review
            Step-TestRun "worker: M4 binding, retry and durability regressions" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs -p pqvcs-server-proofs -p pqvcs-server-sim --lib --test unit --test integration -E 'test(/^proof_composition::(tests::)?(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)' }
        }
        Write-Host "Worker checks passed (targeted tests only; full CI still required)." -ForegroundColor Green
        exit 0
    }

    $runFormat = Test-StepEnabled "Format"
    $runLegacyNames = Test-StepEnabled "LegacyNames"
    $runNoPathAttrs = Test-StepEnabled "NoPathAttrs"
    $runWildcardReexports = Test-StepEnabled "WildcardReexports"
    $runPythonImports = Test-StepEnabled "PythonImports"
    $runCliMldsaCfg = Test-StepEnabled "CliMldsaCfg"
    $runFileSizeRatchet = Test-StepEnabled "FileSizeRatchet"
    $runVisibilityRatchet = Test-StepEnabled "VisibilityRatchet"
    $runBuildFirewall = Test-StepEnabled "BuildFirewall"
    $runCargoDeny = Test-StepEnabled "CargoDeny"
    $needsLocalSharedMetadata = $runFormat -or $runBuildFirewall -or $runCargoDeny
    $hasLocalPreClippyBgSteps = $runFormat -or $runLegacyNames -or $runNoPathAttrs -or $runWildcardReexports -or $runPythonImports -or $runCliMldsaCfg -or $runFileSizeRatchet -or $runVisibilityRatchet -or $runBuildFirewall -or $runCargoDeny

    $localWorkspaceRoot = (Get-Location).Path
    $localPreClippyOrderedSteps = [System.Collections.Generic.List[object]]::new()
    $localStaticMetadataPath = $null
    $localStaticFmtReceiptPath = $null
    $localMetadataOverlapped = $false
    if ($hasLocalPreClippyBgSteps) {
        $localPreClippyTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        $localPreClippyTmpDir = Join-Path $localPreClippyTmpBase ("ord-local-preclippy-{0}" -f [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $localPreClippyTmpDir | Out-Null
        if ($needsLocalSharedMetadata) {
            $localStaticMetadataPath = Join-Path $localPreClippyTmpDir "cargo-metadata.json"
        }
    }

    $firewallExe = $null
    if ($runBuildFirewall) {
        $localMetadataPrefix = $null
        if ($needsLocalSharedMetadata -and $localStaticMetadataPath) {
            $localMetadataPrefix = Join-Path $localPreClippyTmpDir "metadata"
            $localMetadataBg = Start-StaticCargoMetadataBg $localWorkspaceRoot $localMetadataPrefix $localStaticMetadataPath $cargoWrapperArgs
            $localMetadataPool = $localMetadataBg.Pool
            $localMetadataHandles = $localMetadataBg.Handles
            $localMetadataOverlapped = $true
        }
        if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
            $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
            if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
                New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
            }
            Write-Host "==> build and record active Cargo units (build firewall)" -ForegroundColor Cyan
            $fwBuildLines = @(cargo build @cargoWrapperArgs --locked --message-format=json-render-diagnostics -p pqvcs-build-firewall --no-default-features)
            $fwBuildExit = $LASTEXITCODE
            if ($fwBuildLines.Count -gt 0) {
                [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$fwBuildLines, [Text.UTF8Encoding]::new($false))
            } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
                [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
            }
            if ($fwBuildExit -ne 0) {
                Write-Host "FAILED: build and record active Cargo units (build firewall)" -ForegroundColor Red
                exit $fwBuildExit
            }
            foreach ($line in $fwBuildLines) {
                $text = [string]$line
                if ($text.StartsWith("{")) {
                    $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
                    if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $msg.target.name -eq "pqvcs-build-firewall" -and -not [string]::IsNullOrEmpty($msg.executable)) {
                        $firewallExe = [string]$msg.executable
                    }
                }
            }
            if ([string]::IsNullOrEmpty($firewallExe)) {
                Write-Host "FAILED: build firewall binary path missing from cargo build JSON output" -ForegroundColor Red
                exit 1
            }
        } else {
            Step "cargo build (pqvcs-build-firewall)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-build-firewall --no-default-features }
            $localTargetDir = if ($env:CARGO_TARGET_DIR) {
                if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:CARGO_TARGET_DIR)) }
            } else {
                Join-Path (Get-Location).Path "target"
            }
            $firewallExeName = if ($IsLinux -or $IsMacOS) { "pqvcs-build-firewall" } else { "pqvcs-build-firewall.exe" }
            $firewallExe = Join-Path (Join-Path $localTargetDir "debug") $firewallExeName
        }
        if ($localMetadataOverlapped) {
            Complete-StaticCargoMetadataBg $localMetadataPrefix $localMetadataPool $localMetadataHandles
            $localMetadataHandles = $null
            $localMetadataPool = $null
        }
    } elseif ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and -not $isDeferred8WayArchiveShard -and -not $hasPrecomputedFirewallGraph) {
        Ensure-OfflineCargoMetadata
    }

    if ($hasLocalPreClippyBgSteps) {
        if ($needsLocalSharedMetadata -and -not $localMetadataOverlapped) {
            Step "cargo metadata (shared static graph)" { Invoke-StaticCargoMetadata $localStaticMetadataPath }
        }

        $localPreClippyPython = $null
        if ($runFormat -or $runLegacyNames -or $runNoPathAttrs -or $runWildcardReexports -or $runPythonImports -or $runCliMldsaCfg -or $runFileSizeRatchet -or $runVisibilityRatchet) {
            $localPreClippyPython = Resolve-PythonCommand "the static Python guard and formatting checks"
        }

        $localPreClippyExecSpecs = [System.Collections.Generic.List[object]]::new()
        if (Test-StepEnabled "Format") {
            $prefix = Join-Path $localPreClippyTmpDir "fmt"
            $localStaticFmtReceiptPath = Join-Path $localPreClippyTmpDir "fmt-parity.json"
            $localPreClippyOrderedSteps.Add(@{ Name = "cargo fmt --check"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 7; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check_fmt.py", "--metadata-path", $localStaticMetadataPath, "--verify-parity", "--parity-receipt", $localStaticFmtReceiptPath) })
        }
        if ($runLegacyNames) {
            $prefix = Join-Path $localPreClippyTmpDir "legacy_names"
            $localPreClippyOrderedSteps.Add(@{ Name = "legacy naming guard"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 4; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/naming-guard.py") })
        }
        if ($runNoPathAttrs) {
            $prefix = Join-Path $localPreClippyTmpDir "no_path_attrs"
            $localPreClippyOrderedSteps.Add(@{ Name = "no #[path] attributes"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-no-path-attrs.py") })
        }
        if ($runWildcardReexports) {
            $prefix = Join-Path $localPreClippyTmpDir "wildcard_reexports"
            $localPreClippyOrderedSteps.Add(@{ Name = "wildcard re-export check"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 5; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-wildcard-reexports.py") })
        }
        if ($runPythonImports) {
            $prefix = Join-Path $localPreClippyTmpDir "python_imports"
            $localPreClippyOrderedSteps.Add(@{ Name = "python import hygiene check"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 6; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-python-imports.py") })
        }
        if ($runCliMldsaCfg) {
            $prefix = Join-Path $localPreClippyTmpDir "cli_mldsa_cfg"
            $localPreClippyOrderedSteps.Add(@{ Name = "CLI mldsa-context cfg guard"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-cli-mldsa-cfg.py") })
        }
        if ($runFileSizeRatchet) {
            $prefix = Join-Path $localPreClippyTmpDir "file_size_ratchet"
            $localPreClippyOrderedSteps.Add(@{ Name = "file-size ratchet"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 3; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-file-size-ratchet.py", "--check-slack") })
        }
        if ($runVisibilityRatchet) {
            $prefix = Join-Path $localPreClippyTmpDir "visibility_ratchet"
            $localPreClippyOrderedSteps.Add(@{ Name = "visibility ratchet"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 9; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-visibility-ratchet.py") })
        }
        if ($runBuildFirewall) {
            $prefix = Join-Path $localPreClippyTmpDir "firewall"
            $localPreClippyOrderedSteps.Add(@{ Name = "locked dependency qualification and build firewall"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 1; Prefix = $prefix; Exe = $firewallExe; Args = @("--metadata-path", $localStaticMetadataPath, ".") })
        }
        if ($runCargoDeny) {
            $prefix = Join-Path $localPreClippyTmpDir "deny"
            $localPreClippyOrderedSteps.Add(@{ Name = "cargo deny check"; Prefix = $prefix })
            $localPreClippyExecSpecs.Add(@{ Kind = "deny"; Weight = 10; Prefix = $prefix; MetadataPath = $localStaticMetadataPath })
        }

        $env:PYTHONDONTWRITEBYTECODE = "1"
        $scheduledLocalPreClippySpecs = @($localPreClippyExecSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
        $localPreClippyJobs = [Math]::Max(1, [Math]::Min((Get-BoundedBgJobLimit), $scheduledLocalPreClippySpecs.Count))
        $localPreClippyPool = [runspacefactory]::CreateRunspacePool(1, $localPreClippyJobs)
        $localPreClippyPool.Open()
        $localPreClippyHandles = [System.Collections.Generic.List[object]]::new()
        foreach ($spec in $scheduledLocalPreClippySpecs) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $localPreClippyPool
            if ($spec.Kind -eq "deny") {
                $null = $ps.AddScript({
                    param([string]$workRoot, [string]$prefix, [string]$metadataPath)
                    $ErrorActionPreference = "Continue"
                    $PSNativeCommandUseErrorActionPreference = $false
                    Set-Location -LiteralPath $workRoot

                    $logPath = "$prefix.log"
                    $rcPath = "$prefix.rc"
                    $rc = 0
                    try {
                        $global:LASTEXITCODE = 0
                        & {
                            $denyArgs = @("--metadata-path", $metadataPath, "--locked", "--all-features", "check")
                            for ($attempt = 1; $attempt -le 3; $attempt++) {
                                cargo deny @denyArgs
                                $denyExit = $LASTEXITCODE
                                if ($denyExit -eq 0) { return }
                                if ($attempt -lt 3) {
                                    $delay = 5 * $attempt
                                    Write-Output "cargo deny check failed (attempt $attempt/3, exit $denyExit); retrying in $delay seconds..."
                                    Start-Sleep -Seconds $delay
                                }
                            }
                        } *> $logPath
                        if ($null -ne $LASTEXITCODE) {
                            $rc = [int]$LASTEXITCODE
                        }
                    } catch {
                        $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                        $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                    }
                    [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
                }).AddArgument($localWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.MetadataPath)
            } else {
                $null = $ps.AddScript({
                    param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                    $ErrorActionPreference = "Continue"
                    $PSNativeCommandUseErrorActionPreference = $false
                    Set-Location -LiteralPath $workRoot

                    $logPath = "$prefix.log"
                    $rcPath = "$prefix.rc"
                    $rc = 0
                    try {
                        $global:LASTEXITCODE = 0
                        & $exe @cmdArgs *> $logPath
                        if ($null -ne $LASTEXITCODE) {
                            $rc = [int]$LASTEXITCODE
                        }
                    } catch {
                        $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                        $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                    }
                    [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
                }).AddArgument($localWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.Exe).AddArgument([string[]]$spec.Args)
            }
            $localPreClippyHandles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        }
    }

    $localClippyExit = 0
    if (Test-StepEnabled "ClippyDefault") {
        Record-CargoJsonUnits "cargo clippy" { cargo clippy @cargoWrapperArgs --locked --workspace --all-targets @featureArgs @clippyMessageFormatArgs -- -D warnings } -NoExit
        if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
    }
    # The default pass above already lints every workspace target (including
    # pqvcs-hosted-client). Secondary feature passes only lint targets affected
    # by each feature configuration:
    # - fault-injection: additive optional feature on pqvcs-cli-core and
    #   pqvcs-cli (lib hooks and fault_integration).
    # - --no-default-features: the three mldsa-context-gated crates
    #   (pqvcs-kernel, pqvcs-sign, pqvcs-keystore), the pqvcs-sign binary, and
    #   their integration tests. The four CLI crates have no mldsa-context cfg
    #   gates (enforced by scripts/check-cli-mldsa-cfg.py) and remain built and
    #   tested with --no-default-features in NoDefaultTests.
    # Extend these target lists if new fault-injection or mldsa-context-gated
    # binaries, crates, or integration tests are added.
    if ($localClippyExit -eq 0 -and (Test-StepEnabled "ClippyFaultHostedClient")) {
        Record-CargoJsonUnits "cargo clippy (fault-injection)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings } -NoExit
        if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
    }
    if ($localClippyExit -eq 0 -and (Test-StepEnabled "ClippyNoDefault")) {
        Record-CargoJsonUnits "cargo clippy (no default features)" { cargo clippy @cargoWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings } -NoExit
        if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
    }

    if ($hasLocalPreClippyBgSteps) {
        $localPreClippyPoolFailed = $false
        foreach ($entry in $localPreClippyHandles) {
            try {
                $null = $entry.PowerShell.EndInvoke($entry.Handle)
                if ($entry.PowerShell.HadErrors) {
                    $localPreClippyPoolFailed = $true
                    foreach ($err in $entry.PowerShell.Streams.Error) {
                        Write-Host $err -ForegroundColor Red
                    }
                }
            } catch {
                $localPreClippyPoolFailed = $true
                Write-Host $_ -ForegroundColor Red
            }
        }
        Stop-RunspacePoolHandles $localPreClippyPool $localPreClippyHandles
        $localPreClippyHandles = $null
        $localPreClippyPool = $null

        $localPreClippyBgExit = 0
        foreach ($stepItem in $localPreClippyOrderedSteps) {
            $stepExit = Write-BgStepResult $stepItem.Name $stepItem.Prefix
            if ($stepExit -ne 0) {
                $localPreClippyBgExit = $stepExit
            }
        }
        if ($localClippyExit -ne 0) {
            exit $localClippyExit
        }
        if ($localPreClippyBgExit -ne 0) {
            exit $localPreClippyBgExit
        }
        if ($localPreClippyPoolFailed) {
            exit 1
        }
    } elseif ($localClippyExit -ne 0) {
        exit $localClippyExit
    }

    function Invoke-BinaryConformanceSuites {
        $pythonCommand = Resolve-PythonCommand "the binary-dependent M8 conformance tests"
        $hadReplayBin = Test-Path Env:ORD_M8_REPLAY_BIN
        $originalReplayBin = $env:ORD_M8_REPLAY_BIN
        try {
            if (-not $hadReplayBin -or [string]::IsNullOrEmpty($env:ORD_M8_REPLAY_BIN)) {
                $targetDir = if ($env:CARGO_TARGET_DIR) {
                    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:CARGO_TARGET_DIR)) }
                } else {
                    Join-Path (Get-Location).Path "target"
                }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                    Record-CargoJsonUnits "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-cli --bin ord }
                } else {
                    Step "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-cli --bin ord }
                }
                $ordExeName = if ($IsLinux -or $IsMacOS) { "ord" } else { "ord.exe" }
                $ordCandidate = Join-Path (Join-Path $targetDir "debug") $ordExeName
                if (-not (Test-Path -LiteralPath $ordCandidate -PathType Leaf)) {
                    throw "Expected ord binary at $ordCandidate after cargo build -p pqvcs-cli --bin ord."
                }
                $env:ORD_M8_REPLAY_BIN = $ordCandidate
            }
            Step "conformance suites (docs/m8 binary)" { & $pythonCommand -m unittest docs/m8/test_qualification_cases.py }
        } finally {
            if ($hadReplayBin) {
                $env:ORD_M8_REPLAY_BIN = $originalReplayBin
            } else {
                Remove-Item Env:ORD_M8_REPLAY_BIN -ErrorAction SilentlyContinue
            }
        }
    }
    $localBgTmpDir = $null
    $localStaticSteps = [System.Collections.Generic.List[object]]::new()
    $localStaticPythonPurpose = $null
    if (Test-StepEnabled "WireTables") {
        $localStaticPythonPurpose = "the M4 and M7 wire table checks"
        $localStaticSteps.Add(@{ Name = "M4 wire table check"; Key = "wire_m4"; Weight = 1; Args = @("docs/m4/gen_wire_table.py", "--check") })
        $localStaticSteps.Add(@{ Name = "M7 wire table check"; Key = "wire_m7"; Weight = 1; Args = @("docs/m7/gen_wire_table.py", "--check") })
    }
    if (Test-StepEnabled "ConformanceStatic") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the docs/m4..m8 static conformance suites" }
        foreach ($suiteDir in @("docs/m4", "docs/m5", "docs/m6", "docs/m7")) {
            $suiteKey = "conformance_" + ($suiteDir -replace '[^A-Za-z0-9_]', '_')
            $localStaticSteps.Add(@{ Name = "conformance suites ($suiteDir)"; Key = $suiteKey; Weight = 3; Args = @("-m", "unittest", "discover", "-s", $suiteDir, "-p", "test_*.py") })
        }
        $m8StaticSuites = @(
            Get-ChildItem -LiteralPath "docs/m8" -File -Filter "test_*.py" |
                Where-Object { $_.Name -ne "test_qualification_cases.py" } |
                Sort-Object -Property Name |
                ForEach-Object { "docs/m8/$($_.Name)" }
        )
        if ($m8StaticSuites.Count -eq 0) {
            throw "No static conformance suites found in docs/m8."
        }
        $localStaticSteps.Add(@{ Name = "conformance suites (docs/m8 static)"; Key = "conformance_m8_static"; Weight = 4; Args = (@("-m", "unittest") + $m8StaticSuites) })
    }
    if (Test-StepEnabled "CliDocsCoverage") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the CLI user-guide documentation coverage check" }
        $localStaticSteps.Add(@{ Name = "CLI user-guide documentation coverage"; Key = "cli_docs"; Weight = 1; Args = @("scripts/check-cli-docs-coverage.py") })
    }
    if (Test-StepEnabled "M8Lab") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the M8 lab harness unit tests" }
        $localStaticSteps.Add(@{ Name = "M8 lab harness unit tests"; Key = "m8_lab"; Weight = 2; Args = @("-m", "unittest", "discover", "-s", "scripts/m8-lab", "-p", "test_*.py") })
    }
    if (Test-StepEnabled "M9Corpus") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the M9 corpus, schema and byte-identical tests" }
        $localStaticSteps.Add(@{ Name = "M9 corpus, schema and byte-identical tests"; Key = "m9_corpus"; Weight = 10; Args = @("-m", "unittest", "discover", "-s", "docs/m9", "-p", "test_*.py") })
    }
    if (Test-StepEnabled "SnapshotTests") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the snapshot contract unit tests" }
        $localStaticSteps.Add(@{ Name = "snapshot contract unit tests"; Key = "snapshot_tests"; Weight = 2; Args = @("-m", "unittest", "discover", "-s", "scripts/automation", "-p", "test_stitch_snapshot.py") })
    }
    if (Test-StepEnabled "SnapshotDrift") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the context doc and snapshot drift check" }
        $localStaticSteps.Add(@{ Name = "context doc and snapshot drift check"; Key = "snapshot_drift"; Weight = 1; Args = @("scripts/automation/stitch_snapshot.py", "check") })
    }
    if (Test-StepEnabled "ArtifactSchemas") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the artifact JSON Schema validation tests" }
        $localStaticSteps.Add(@{ Name = "artifact JSON Schema validation"; Key = "artifact_schemas"; Weight = 6; Args = @("-m", "unittest", "scripts/test_artifact_schemas.py", "scripts/test_artifact_schemas_batch.py") })
    }
    if (Test-StepEnabled "CheckFmtTests") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the parallel rustfmt helper unit tests" }
        $localStaticSteps.Add(@{ Name = "parallel rustfmt helper unit tests"; Key = "check_fmt_tests"; Weight = 8; Args = @("-m", "unittest", "scripts/test_check_fmt.py") })
    }
    if (Test-StepEnabled "DocHonesty") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the documentation honesty checks" }
        $localStaticSteps.Add(@{ Name = "documentation honesty check"; Key = "doc_honesty"; Weight = 1; Args = @("-m", "unittest", "discover", "-s", "scripts", "-p", "test_doc_honesty.py") })
    }
    if (Test-StepEnabled "PrototypeAudit") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype suite audit" }
        $localStaticSteps.Add(@{ Name = "prototype suite audit"; Key = "prototype_audit"; Weight = 1; Args = @("docs/prototypes/prototype_audit.py", "--json") })
    }
    if (Test-StepEnabled "PrototypeAuditTests") {
        if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype audit unit tests" }
        $localStaticSteps.Add(@{ Name = "prototype audit unit tests"; Key = "prototype_audit_tests"; Weight = 1; Args = @("-m", "unittest", "docs/prototypes/test_prototype_audit.py") })
    }
    if ($localStaticSteps.Count -gt 0) {
        $pythonCommand = Resolve-PythonCommand $localStaticPythonPurpose
        $localBgTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        $localBgTmpDir = Join-Path $localBgTmpBase ("ord-local-static-{0}" -f [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $localBgTmpDir | Out-Null
        try {
            $orderedSpecs = @(
                foreach ($item in $localStaticSteps) {
                    @{
                        Name = $item.Name
                        Prefix = (Join-Path $localBgTmpDir $item.Key)
                        Weight = $item.Weight
                        Exe = $pythonCommand
                        Args = $item.Args
                    }
                }
            )
            $scheduledSpecs = @($orderedSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
            if ($localStaticMetadataPath -and (Test-Path -LiteralPath $localStaticMetadataPath -PathType Leaf)) {
                $env:ORD_CARGO_METADATA_PATH = $localStaticMetadataPath
            }
            if ($localStaticFmtReceiptPath -and (Test-Path -LiteralPath $localStaticFmtReceiptPath -PathType Leaf)) {
                $env:ORD_FMT_PARITY_RECEIPT = $localStaticFmtReceiptPath
                Remove-Item Env:ORD_FMT_PARITY_RC_PATH -ErrorAction SilentlyContinue
            }
            Invoke-ParallelBgSteps (Get-Location).Path $scheduledSpecs (Get-BoundedBgJobLimit)
            $localStaticExit = 0
            foreach ($spec in $orderedSpecs) {
                $stepExit = Write-BgStepResult $spec.Name $spec.Prefix
                if ($stepExit -ne 0) {
                    $localStaticExit = $stepExit
                }
            }
            if ($localStaticExit -ne 0) {
                exit $localStaticExit
            }
        } finally {
            if ($localBgTmpDir) {
                Remove-Item -LiteralPath $localBgTmpDir -Recurse -Force -ErrorAction SilentlyContinue
                $localBgTmpDir = $null
            }
        }
    }
    # The interim build reruns only the tests whose behavior depends on the active
    # signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
    # module named `backend_tests` (unit tests) or `backend_*` (modules of
    # tests/integration/main.rs). Both runners match `backend_` anywhere in the
    # test's path.
    $hasNextest = [bool](Get-Command cargo-nextest -ErrorAction SilentlyContinue)
    if (($CiShard -ne 0 -or $CiBuild -or $CiPrCore -or $CiLane -ne "") -and -not $hasNextest) {
        throw "cargo-nextest is required for Windows CI build, PR core, lane, and shard execution."
    }
    $prCorePackages = @(
        "-p", "pqvcs-kernel",
        "-p", "pqvcs-keystore",
        "-p", "pqvcs-sign",
        "-p", "pqvcs-cli-core",
        "-p", "pqvcs-cli-wc",
        "-p", "pqvcs-cli-git",
        "-p", "pqvcs-cli",
        "-p", "pqvcs-proof-verifier"
    )
    $prCoreFilter = "not test(/prop_/)"
    if ($CiBuild) {
        $archiveParent = Split-Path -Parent $ArchiveFile
        if ($archiveParent -and -not (Test-Path -LiteralPath $archiveParent)) {
            New-Item -ItemType Directory -Force -Path $archiveParent | Out-Null
        }
        if ($CiPrCore) {
            Step "cargo nextest archive (Windows PR core crates)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @prCorePackages @featureArgs }
            if ($TestListJson -ne "") {
                $testListParent = Split-Path -Parent $TestListJson
                if ($testListParent -and -not (Test-Path -LiteralPath $testListParent)) {
                    New-Item -ItemType Directory -Force -Path $testListParent | Out-Null
                }
                Step "cargo nextest list (precomputed Windows PR core shard list)" {
                    $listOut = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs @prCorePackages @featureArgs -E $prCoreFilter --message-format json | Out-String)
                    if ($LASTEXITCODE -eq 0) {
                        [IO.File]::WriteAllText($TestListJson, $listOut, (New-Object Text.UTF8Encoding $false))
                    }
                }
            }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (Windows PR core crates)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @prCorePackages @featureArgs }
            }
        } elseif ($CiLane -eq "FaultTests") {
            Step "cargo nextest archive (fault injection)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs -p pqvcs-cli --features fault-injection --test fault_integration }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (fault injection)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json -p pqvcs-cli --features fault-injection --test fault_integration }
            }
        } elseif ($CiLane -eq "NoDefaultTests") {
            Step "cargo nextest archive (no default features)" { cargo nextest archive --archive-file $ArchiveFile --locked @cargoWrapperArgs @interim --lib --test integration --test backend_integration }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (no default features)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @interim --lib --test integration --test backend_integration }
            }
        } else {
            $e5ExcludeArgs = @(
                "--exclude", "pqvcs-server-admission",
                "--exclude", "pqvcs-server-concealment",
                "--exclude", "pqvcs-server-foundation",
                "--exclude", "pqvcs-server-governance",
                "--exclude", "pqvcs-server-hosted",
                "--exclude", "pqvcs-server-identity",
                "--exclude", "pqvcs-server-ops",
                "--exclude", "pqvcs-server-proofs",
                "--exclude", "pqvcs-server-qualification",
                "--exclude", "pqvcs-e5-test-adapter",
                "--exclude", "pqvcs-feature-qualification-adapter"
            )
            Step "cargo nextest archive" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs }
            if ($TestListJson -ne "") {
                $testListParent = Split-Path -Parent $TestListJson
                if ($testListParent -and -not (Test-Path -LiteralPath $testListParent)) {
                    New-Item -ItemType Directory -Force -Path $testListParent | Out-Null
                }
                Step "cargo nextest list (precomputed windows shard list)" {
                    $listOut = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs --message-format json | Out-String)
                    if ($LASTEXITCODE -eq 0) {
                        [IO.File]::WriteAllText($TestListJson, $listOut, (New-Object Text.UTF8Encoding $false))
                    }
                }
            }
            if ($FirewallGraphJson -ne "") {
                $pythonCommand = Resolve-PythonCommand "precomputed firewall graph generation"
                $genArgs = @("scripts/generate-firewall-graph.py", "--output", $FirewallGraphJson)
                foreach ($wrapperArg in $cargoWrapperArgs) {
                    $genArgs += "--cargo-arg=$wrapperArg"
                }
                Step "generate precomputed firewall graph" { & $pythonCommand @genArgs }
            }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (workspace)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json --workspace @e5ExcludeArgs @featureArgs }
            }
        }
    } elseif ($CiStatic) {
        # Static checks have already run above; doctests run via -CiDoctests when scoped.
        if (Test-StepEnabled "AdapterTests") {
            Invoke-AdapterLibTests
        }
    } elseif ($CiDoctests) {
        if (Test-StepEnabled "DocTests") {
            Step "cargo test --doc" { Invoke-DocTests }
        }
    } elseif ($CiPrCore) {
        Write-Host "==> PR core excludes pqvcs-build-firewall and pqvcs-server-sim; skipping offline cargo metadata check and M7 offline isolation preflight probe" -ForegroundColor Cyan
        $workspaceRoot = (Get-Location).Path
        $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        if ($CiShard -ne 0) {
            $prCoreShardSuffix = " (shard ${CiShard}/${CiShardCount})"
            if ($ArchiveFile -ne "") {
                if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) {
                    throw "Nextest archive not found: $ArchiveFile"
                }
                $shardWorkDir = Join-Path $extractBase ("nextest-pr-core-extract-" + [Guid]::NewGuid().ToString("N"))
                $extractDir = Join-Path $shardWorkDir "extracted"
                New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
                try {
                    $extractedTargetDir = Join-Path $extractDir "target"
                    $extractedNextestDir = Join-Path $extractedTargetDir "nextest"
                    $cargoMetadataPath = Join-Path $extractedNextestDir "cargo-metadata.json"
                    $binariesMetadataPath = Join-Path $extractedNextestDir "binaries-metadata.json"
                    $usedPrecomputedTestList = $false
                    if ($TestListJson -ne "") {
                        if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) {
                            throw "Precomputed nextest list not found: $TestListJson"
                        }
                        $listJson = [IO.File]::ReadAllText($TestListJson)
                        $usedPrecomputedTestList = $true
                    } else {
                        $listJson = (cargo-nextest nextest list --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard -E $prCoreFilter --message-format json | Out-String)
                        if ($LASTEXITCODE -ne 0) {
                            Write-Host "FAILED: cargo nextest list (Windows PR core archive)$prCoreShardSuffix" -ForegroundColor Red
                            exit $LASTEXITCODE
                        }
                    }
                    $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot
                    $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
                    $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
                    Write-Host "==> PR core shard $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
                    $shardConfigPath = Join-Path $shardWorkDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    if ($usedPrecomputedTestList) {
                        Step-TestRun "cargo nextest run (Windows PR core archive)$prCoreShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
                    } else {
                        Step-TestRun "cargo nextest run (Windows PR core archive)$prCoreShardSuffix" { cargo-nextest nextest run --cargo-metadata $cargoMetadataPath --binaries-metadata $binariesMetadataPath --target-dir-remap $extractedTargetDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
                    }
                } finally {
                    if ($JunitOutput -ne "") {
                        $junitCandidates = @(
                            (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard-combined") "junit.xml"),
                            (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard-combined") "junit.xml"),
                            (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard") "junit.xml"),
                            (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard") "junit.xml")
                        )
                        foreach ($junitSrc in $junitCandidates) {
                            if (Test-Path -LiteralPath $junitSrc -PathType Leaf) {
                                $junitParent = Split-Path -Parent $JunitOutput
                                if ($junitParent -and -not (Test-Path -LiteralPath $junitParent)) {
                                    New-Item -ItemType Directory -Force -Path $junitParent | Out-Null
                                }
                                Copy-Item -LiteralPath $junitSrc -Destination $JunitOutput -Force
                                break
                            }
                        }
                    }
                    Remove-Item -LiteralPath $shardWorkDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            } else {
                $shardConfigDir = Join-Path $extractBase ("nextest-pr-core-config-" + [Guid]::NewGuid().ToString("N"))
                New-Item -ItemType Directory -Force -Path $shardConfigDir | Out-Null
                try {
                    if ($TestListJson -ne "") {
                        if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) {
                            throw "Precomputed nextest list not found: $TestListJson"
                        }
                        $listJson = [IO.File]::ReadAllText($TestListJson)
                    } else {
                        $listJson = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs @prCorePackages @featureArgs -E $prCoreFilter --message-format json | Out-String)
                        if ($LASTEXITCODE -ne 0) {
                            Write-Host "FAILED: cargo nextest list (Windows PR core crates)$prCoreShardSuffix" -ForegroundColor Red
                            exit $LASTEXITCODE
                        }
                    }
                    $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot
                    $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
                    $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
                    Write-Host "==> PR core shard $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
                    $shardConfigPath = Join-Path $shardConfigDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    Step-TestRun "cargo nextest run (Windows PR core crates)$prCoreShardSuffix" { cargo nextest run --locked --config-file $shardConfigPath --profile ci-windows-shard-combined @cargoWrapperArgs @prCorePackages @featureArgs }
                } finally {
                    Remove-Item -LiteralPath $shardConfigDir -Recurse -Force -ErrorAction SilentlyContinue
                }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                    Record-CargoJsonUnits "record active Cargo units (Windows PR core crates)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @prCorePackages @featureArgs }
                }
            }
        } else {
            Step-TestRun "cargo nextest run (Windows PR core crates)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @prCorePackages @featureArgs -E $prCoreFilter }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (Windows PR core crates)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @prCorePackages @featureArgs }
            }
        }
    } elseif ($CiLane -ne "") {
        if (Test-StepEnabled "E5") {
            $e5AdapterArgs = @()
            $e5AdapterArgs += $nextestProfileArgs
            Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @e5AdapterArgs @cargoWrapperArgs @featureArgs }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (E5 adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter }
                Record-CargoJsonUnits "record active Cargo units (E5)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json -p pqvcs-server-admission -p pqvcs-server-concealment -p pqvcs-server-foundation -p pqvcs-server-governance -p pqvcs-server-hosted -p pqvcs-server-identity -p pqvcs-server-ops -p pqvcs-server-proofs -p pqvcs-server-qualification @featureArgs }
            }
        }
        if (Test-StepEnabled "ConformanceBinary") {
            Invoke-BinaryConformanceSuites
        }
        if (Test-StepEnabled "NoDefaultTests") {
            $noDefaultPartitionArgs = @()
            if ($CiShard -ne 0) {
                $noDefaultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")
            }
            if ($ArchiveFile -ne "") {
                if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) {
                    throw "Nextest archive not found: $ArchiveFile"
                }
                $workspaceRoot = (Get-Location).Path
                Step-TestRun "cargo nextest run (archive, no default features, backend_ tests)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot @nextestProfileArgs @noDefaultPartitionArgs -E 'test(backend_)' }
            } else {
                Step-TestRun "cargo nextest run (no default features, backend_ tests)$nextestShardSuffix" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @noDefaultPartitionArgs @interim --lib --test integration --test backend_integration -E 'test(backend_)' }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                    Record-CargoJsonUnits "record active Cargo units (no default features)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @interim --lib --test integration --test backend_integration }
                }
            }
        }
        if (Test-StepEnabled "FaultTests") {
            $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
            $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
            $faultTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "2" -CurrentValue $originalOrdTestWorkers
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
                    $env:ORD_TEST_WORKERS = $faultTestWorkers
                    Step-TestRun "cargo nextest run (archive, checkout, bridge and export fault injection)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot --profile ci-fault @faultPartitionArgs -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
                } finally {
                    if ($hadOrdTestWorkers) {
                        $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                    } else {
                        Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                    }
                }
            } else {
                try {
                    $env:ORD_TEST_WORKERS = $faultTestWorkers
                    Step-TestRun "cargo nextest run (checkout, bridge and export fault injection)$nextestShardSuffix" { cargo nextest run --locked --profile ci-fault @cargoWrapperArgs @faultPartitionArgs -p pqvcs-cli --features fault-injection --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
                } finally {
                    if ($hadOrdTestWorkers) {
                        $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                    } else {
                        Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                    }
                }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                    Record-CargoJsonUnits "record active Cargo units (fault injection)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json -p pqvcs-cli --features fault-injection --test fault_integration }
                }
            }
        }
    } elseif ($CiShard -ne 0) {
        $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
        $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
        $shardTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "1" -CurrentValue $originalOrdTestWorkers
        $workspaceRoot = (Get-Location).Path
        $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        if ($ArchiveFile -ne "") {
            if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) {
                throw "Nextest archive not found: $ArchiveFile"
            }
            $shardWorkDir = Join-Path $extractBase ("nextest-extract-" + [Guid]::NewGuid().ToString("N"))
            $extractDir = Join-Path $shardWorkDir "extracted"
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            try {
                $extractedTargetDir = Join-Path $extractDir "target"
                $extractedNextestDir = Join-Path $extractedTargetDir "nextest"
                $cargoMetadataPath = Join-Path $extractedNextestDir "cargo-metadata.json"
                $binariesMetadataPath = Join-Path $extractedNextestDir "binaries-metadata.json"
                if ($CiShardCount -eq 8) {
                    $usedPrecomputedTestList = $false
                    if ($TestListJson -ne "") {
                        if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) {
                            throw "Precomputed nextest list not found: $TestListJson"
                        }
                        $listJson = [IO.File]::ReadAllText($TestListJson)
                        $usedPrecomputedTestList = $true
                    } else {
                        $listJson = (cargo-nextest nextest list --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard --message-format json | Out-String)
                        if ($LASTEXITCODE -ne 0) {
                            Write-Host "FAILED: cargo nextest list (archive)$nextestShardSuffix" -ForegroundColor Red
                            exit $LASTEXITCODE
                        }
                    }
                    $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot
                    $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
                    $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
                    Write-Host "==> shard $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
                    $preflight = Get-ShardPreflightRequirements -AssignedTests $partition.AssignedTests
                    if ($preflight.NeedsOfflineMetadata) {
                        if ($hasPrecomputedFirewallGraph) {
                            Write-Host "==> using precomputed firewall graph; skipping offline cargo metadata check" -ForegroundColor Cyan
                        } else {
                            throw "Shard $CiShard/$CiShardCount received pqvcs-build-firewall tests (NeedsOfflineMetadata=True) without a precomputed firewall graph (-FirewallGraphJson / PQVCS_FIREWALL_PRECOMPUTED_GRAPH); prebuilt archive shards run without a Rust toolchain."
                        }
                    } else {
                        Write-Host "==> shard $CiShard/$CiShardCount has no pqvcs-build-firewall tests; skipping offline cargo metadata check" -ForegroundColor Cyan
                    }
                    if ($preflight.NeedsM7OfflineProbe) {
                        Invoke-M7OfflinePreflightProbe
                    } else {
                        Write-Host "==> shard $CiShard/$CiShardCount has no pqvcs-server-sim offline tests; skipping M7 offline isolation preflight probe" -ForegroundColor Cyan
                    }
                    $shardConfigPath = Join-Path $shardWorkDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    try {
                        $env:ORD_TEST_WORKERS = $shardTestWorkers
                        if ($usedPrecomputedTestList) {
                            Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
                        } else {
                            Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo-nextest nextest run --cargo-metadata $cargoMetadataPath --binaries-metadata $binariesMetadataPath --target-dir-remap $extractedTargetDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
                        }
                    } finally {
                        if ($hadOrdTestWorkers) {
                            $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                        } else {
                            Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                        }
                    }
                } else {
                    try {
                        $env:ORD_TEST_WORKERS = $shardTestWorkers
                        Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard @nextestShardPartitionArgs }
                    } finally {
                        if ($hadOrdTestWorkers) {
                            $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                        } else {
                            Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                        }
                    }
                }
            } finally {
                if ($JunitOutput -ne "") {
                    $junitCandidates = @(
                        (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard-combined") "junit.xml"),
                        (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard-combined") "junit.xml"),
                        (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard") "junit.xml"),
                        (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard") "junit.xml")
                    )
                    foreach ($junitSrc in $junitCandidates) {
                        if (Test-Path -LiteralPath $junitSrc -PathType Leaf) {
                            $junitParent = Split-Path -Parent $JunitOutput
                            if ($junitParent -and -not (Test-Path -LiteralPath $junitParent)) {
                                New-Item -ItemType Directory -Force -Path $junitParent | Out-Null
                            }
                            Copy-Item -LiteralPath $junitSrc -Destination $JunitOutput -Force
                            break
                        }
                    }
                }
                Remove-Item -LiteralPath $shardWorkDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        } else {
            $shardConfigDir = $null
            try {
                $e5ExcludeArgs = @(
                    "--exclude", "pqvcs-server-admission",
                    "--exclude", "pqvcs-server-concealment",
                    "--exclude", "pqvcs-server-foundation",
                    "--exclude", "pqvcs-server-governance",
                    "--exclude", "pqvcs-server-hosted",
                    "--exclude", "pqvcs-server-identity",
                    "--exclude", "pqvcs-server-ops",
                    "--exclude", "pqvcs-server-proofs",
                    "--exclude", "pqvcs-server-qualification",
                    "--exclude", "pqvcs-e5-test-adapter",
                    "--exclude", "pqvcs-feature-qualification-adapter"
                )
                if ($CiShardCount -eq 8) {
                    $shardConfigDir = Join-Path $extractBase ("nextest-shard-config-" + [Guid]::NewGuid().ToString("N"))
                    New-Item -ItemType Directory -Force -Path $shardConfigDir | Out-Null
                    if ($TestListJson -ne "") {
                        if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) {
                            throw "Precomputed nextest list not found: $TestListJson"
                        }
                        $listJson = [IO.File]::ReadAllText($TestListJson)
                    } else {
                        $listJson = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs --message-format json | Out-String)
                        if ($LASTEXITCODE -ne 0) {
                            Write-Host "FAILED: cargo nextest list$nextestShardSuffix" -ForegroundColor Red
                            exit $LASTEXITCODE
                        }
                    }
                    $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot
                    $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
                    $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
                    Write-Host "==> shard $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
                    $shardConfigPath = Join-Path $shardConfigDir "nextest-shard.toml"
                    New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                    $env:ORD_TEST_WORKERS = $shardTestWorkers
                    Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --config-file $shardConfigPath --profile ci-windows-shard-combined @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs }
                } else {
                    $env:ORD_TEST_WORKERS = $shardTestWorkers
                    Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --profile ci-windows-shard @cargoWrapperArgs @nextestShardPartitionArgs --workspace @e5ExcludeArgs @featureArgs }
                }
            } finally {
                if ($JunitOutput -ne "") {
                    $junitTargetBase = if ($env:CARGO_TARGET_DIR) {
                        if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path $workspaceRoot $env:CARGO_TARGET_DIR)) }
                    } else {
                        Join-Path $workspaceRoot "target"
                    }
                    $junitCandidates = @(
                        (Join-Path (Join-Path (Join-Path $junitTargetBase "nextest") "ci-windows-shard-combined") "junit.xml"),
                        (Join-Path (Join-Path (Join-Path $junitTargetBase "nextest") "ci-windows-shard") "junit.xml")
                    )
                    foreach ($junitSrc in $junitCandidates) {
                        if (Test-Path -LiteralPath $junitSrc -PathType Leaf) {
                            $junitParent = Split-Path -Parent $JunitOutput
                            if ($junitParent -and -not (Test-Path -LiteralPath $junitParent)) {
                                New-Item -ItemType Directory -Force -Path $junitParent | Out-Null
                            }
                            Copy-Item -LiteralPath $junitSrc -Destination $JunitOutput -Force
                            break
                        }
                    }
                }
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
            $e5ExcludeArgs = @(
                "--exclude", "pqvcs-server-admission",
                "--exclude", "pqvcs-server-concealment",
                "--exclude", "pqvcs-server-foundation",
                "--exclude", "pqvcs-server-governance",
                "--exclude", "pqvcs-server-hosted",
                "--exclude", "pqvcs-server-identity",
                "--exclude", "pqvcs-server-ops",
                "--exclude", "pqvcs-server-proofs",
                "--exclude", "pqvcs-server-qualification"
            )
            Step-TestRun "cargo nextest run" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs }
            if (Test-StepEnabled "E5") {
                $e5AdapterArgs = @("--workspace-build")
                $e5AdapterArgs += $nextestProfileArgs
                Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @e5AdapterArgs @cargoWrapperArgs @featureArgs }
            }
            if (Test-StepEnabled "DocTests") {
                Step "cargo test --doc" { Invoke-DocTests }
            }
            if ($Quick) {
                Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
            } else {
                # The adapter is the execution lane for the canonical default, backend,
                # fault-injection and production-refusal selectors; running those lanes
                # separately would duplicate the full test matrix.
                Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
            }
        } else {
            $prevEvidenceDir = $env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR
            $createdEvidenceDir = [string]::IsNullOrEmpty($prevEvidenceDir)
            $evidenceDir = if ($createdEvidenceDir) {
                $dir = Join-Path ([IO.Path]::GetTempPath()) ("ord-e5-evidence-{0}" -f [guid]::NewGuid())
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                $env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR = $dir
                $dir
            } else {
                $prevEvidenceDir
            }
            try {
                # The adapter is the execution lane for the canonical default, backend,
                # fault-injection and production-refusal selectors; reuse its captured
                # DefaultWorkspace streams for E5 verification instead of running the
                # nine pqvcs-server-* suites twice.
                Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
                if (Test-StepEnabled "E5") {
                    $e5ListPath = Join-Path $evidenceDir "default-workspace-list.json"
                    $e5ExecutionPath = Join-Path $evidenceDir "default-workspace-execution.jsonl"
                    Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- --from-evidence $e5ListPath $e5ExecutionPath }
                }
            } finally {
                if ($createdEvidenceDir) {
                    Remove-Item Env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR -ErrorAction SilentlyContinue
                    Remove-Item -LiteralPath $evidenceDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            if (Test-StepEnabled "DocTests") {
                Step "cargo test --doc" { Invoke-DocTests }
            }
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
            Step-TestRun "cargo test (checkout, bridge and export fault injection)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test fault_integration -- prop_checkout_safety backend_prop_git_crash export_fault_env }
        }
    }
    if (-not $isCiMode -and (Test-StepEnabled "ConformanceBinary")) {
        Invoke-BinaryConformanceSuites
    }

    if ($CiBuild) {
        Write-Host "Windows CI build checks passed." -ForegroundColor Green
    } elseif ($CiStatic) {
        Write-Host "Windows CI static checks passed." -ForegroundColor Green
    } elseif ($CiDoctests) {
        Write-Host "Windows CI doctests passed." -ForegroundColor Green
    } elseif ($CiPrCore) {
        Write-Host "Windows CI PR core checks passed." -ForegroundColor Green
    } elseif ($CiLane -ne "") {
        Write-Host "Windows CI lane $CiLane$nextestShardSuffix checks passed." -ForegroundColor Green
    } elseif ($CiShard -eq 0) {
        Write-Host "All checks passed." -ForegroundColor Green
    } else {
        Write-Host "Windows CI shard $CiShard/$CiShardCount checks passed." -ForegroundColor Green
    }
    exit 0
} finally {
    if ($startedSccache -and ($env:CI -eq "true" -or $env:ORD_STOP_SCCACHE -eq "1")) {
        try {
            & $sccacheExe --stop-server *> $null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Could not stop the sccache server started by this check."
            }
        } catch {
            Write-Warning "Could not stop the sccache server started by this check."
        }
    }
    foreach ($job in $staticJobs) {
        if ($null -ne $job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
    Stop-RunspacePoolHandles $workerPool $workerHandles
    Stop-RunspacePoolHandles $workerMetadataPool $workerMetadataHandles
    Stop-RunspacePoolHandles $localMetadataPool $localMetadataHandles
    Stop-RunspacePoolHandles $localPreClippyPool $localPreClippyHandles
    if ($staticTmpDir) { Remove-Item -LiteralPath $staticTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($localPreClippyTmpDir) { Remove-Item -LiteralPath $localPreClippyTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($localBgTmpDir) { Remove-Item -LiteralPath $localBgTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($denyMetadata) { Remove-Item -LiteralPath $denyMetadata -ErrorAction SilentlyContinue }
    if ($offlineProbeReceiptPath) { Remove-Item -LiteralPath $offlineProbeReceiptPath -Force -ErrorAction SilentlyContinue }
    $env:PATH = $originalPath
    $env:PROPTEST_CASES = $originalCases
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $originalLinker
    if ($hadWrapper) { $env:RUSTC_WRAPPER = $originalWrapper } else { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadBuildWrapper) { $env:CARGO_BUILD_RUSTC_WRAPPER = $originalBuildWrapper } else { Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadAwsLcSysCc) { $env:AWS_LC_SYS_CC = $originalAwsLcSysCc } else { Remove-Item Env:AWS_LC_SYS_CC -ErrorAction SilentlyContinue }
    $env:CARGO_INCREMENTAL = $originalIncremental
    if ($hadCargoProfileDevDebug) { $env:CARGO_PROFILE_DEV_DEBUG = $originalCargoProfileDevDebug } else { Remove-Item Env:CARGO_PROFILE_DEV_DEBUG -ErrorAction SilentlyContinue }
    if ($hadCargoProfileTestDebug) { $env:CARGO_PROFILE_TEST_DEBUG = $originalCargoProfileTestDebug } else { Remove-Item Env:CARGO_PROFILE_TEST_DEBUG -ErrorAction SilentlyContinue }
    if ($hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $originalM5OfflineRunner } else { Remove-Item Env:ORD_M5_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $originalM6OfflineRunner } else { Remove-Item Env:ORD_M6_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeReceipt) { $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $originalM7OfflineProbeReceipt } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_RECEIPT -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeNonce) { $env:ORD_M7_OFFLINE_PROBE_NONCE = $originalM7OfflineProbeNonce } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_NONCE -ErrorAction SilentlyContinue }
    if ($hadPrecomputedFirewallGraph) { $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH = $originalPrecomputedFirewallGraph } else { Remove-Item Env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH -ErrorAction SilentlyContinue }
    if ($hadPythonDontWriteBytecode) { $env:PYTHONDONTWRITEBYTECODE = $originalPythonDontWriteBytecode } else { Remove-Item Env:PYTHONDONTWRITEBYTECODE -ErrorAction SilentlyContinue }
    if ($hadOrdCargoMetadataPath) { $env:ORD_CARGO_METADATA_PATH = $originalOrdCargoMetadataPath } else { Remove-Item Env:ORD_CARGO_METADATA_PATH -ErrorAction SilentlyContinue }
    if ($hadOrdFmtParityReceipt) { $env:ORD_FMT_PARITY_RECEIPT = $originalOrdFmtParityReceipt } else { Remove-Item Env:ORD_FMT_PARITY_RECEIPT -ErrorAction SilentlyContinue }
    if ($hadOrdFmtParityRcPath) { $env:ORD_FMT_PARITY_RC_PATH = $originalOrdFmtParityRcPath } else { Remove-Item Env:ORD_FMT_PARITY_RC_PATH -ErrorAction SilentlyContinue }
}
