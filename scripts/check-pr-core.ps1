# Helper functions for Windows PR core nextest archive build and weighted shard execution.
# Dot-sourced by scripts/check.ps1.

function Invoke-WindowsPrCoreArchiveBuild {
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
}

function Invoke-WindowsPrCoreRun {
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
                $shardRunnerThreads = Resolve-WindowsShardRunnerThreads
                $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads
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
                $shardRunnerThreads = Resolve-WindowsShardRunnerThreads
                $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads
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
}
