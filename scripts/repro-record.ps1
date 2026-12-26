#requires -Version 7
<#
.SYNOPSIS
  Task 1.69: build the pinned tree in a separate directory and write a build record.
.DESCRIPTION
  Checks out HEAD into -Work (a fresh path), builds `ord` and `pqvcs-sign` with deterministic
  Rust, linker, MSVC, and CMake flags (/Brepro, /PDBALTPATH:%_PDB%, codegen-units=1, path
  remapping, /experimental:deterministic, /pathmap, and SOURCE_DATE_EPOCH), then writes key=value
  inputs and artifact digests to -Out plus lightweight PE metadata and per-section SHA-256
  summaries to -PeSummaryOut (for `ord.exe`, defaulting to `<Out-stem>.pe.txt`) and
  -SignPeSummaryOut (for `pqvcs-sign.exe`, defaulting to `<Out-stem>.pqvcs-sign.pe.txt`). Compare
  two records from separated environments with:
    cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- compare-builds [--checksums-out repro-sha256sums.txt] a.txt b.txt
#>
param(
  [Parameter(Mandatory)][string]$EnvId,
  [Parameter(Mandatory)][string]$Work,
  [Parameter(Mandatory)][string]$Out,
  [string]$PeSummaryOut,
  [string]$SignPeSummaryOut,
  [ValidateSet('release', 'release-dist')][string]$Profile = 'release-dist',
  [string]$BinOutDir = ''
)
$ErrorActionPreference = 'Stop'
$Out = [IO.Path]::GetFullPath($Out)
if ([string]::IsNullOrWhiteSpace($PeSummaryOut)) {
  $PeSummaryOut = [IO.Path]::ChangeExtension($Out, '.pe.txt')
}
$PeSummaryOut = [IO.Path]::GetFullPath($PeSummaryOut)
if ([string]::IsNullOrWhiteSpace($SignPeSummaryOut)) {
  $SignPeSummaryOut = [IO.Path]::ChangeExtension($Out, '.pqvcs-sign.pe.txt')
}
$SignPeSummaryOut = [IO.Path]::GetFullPath($SignPeSummaryOut)
$Work = [IO.Path]::GetFullPath($Work).TrimEnd('\', '/')
$repo = (git rev-parse --show-toplevel).Trim()
if (Test-Path $Work) { throw "work directory $Work already exists" }

function Write-PeSummary {
  param(
    [Parameter(Mandatory)][string]$BinaryPath,
    [Parameter(Mandatory)][string]$SummaryPath,
    [string]$WorkRoot = $Work,
    [string]$CargoHome = $cargoHome
  )
  $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
  $fileLen = [int64]$bytes.Length
  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    $hashSlice = {
      param([int64]$offset, [int64]$length)
      if ($length -le 0) {
        return [BitConverter]::ToString($sha256.ComputeHash([byte[]]@())).Replace('-', '').ToLowerInvariant()
      }
      if ($offset -lt 0 -or ($offset + $length) -gt $fileLen) {
        return 'out-of-bounds'
      }
      return [BitConverter]::ToString($sha256.ComputeHash($bytes, [int]$offset, [int]$length)).Replace('-', '').ToLowerInvariant()
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("file_size=$fileLen")
    $lines.Add("file_sha256=$(& $hashSlice 0 $fileLen)")

    if ($fileLen -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
      throw "not a valid PE file (missing MZ header): $BinaryPath"
    }
    $peOffset = [int64][BitConverter]::ToUInt32($bytes, 0x3C)
    if (($peOffset + 24) -gt $fileLen -or
        $bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
        $bytes[$peOffset + 2] -ne 0x00 -or $bytes[$peOffset + 3] -ne 0x00) {
      throw "not a valid PE file (missing PE signature): $BinaryPath"
    }

    $coffOffset = $peOffset + 4
    $machine = [BitConverter]::ToUInt16($bytes, [int]($coffOffset + 0))
    $numSections = [BitConverter]::ToUInt16($bytes, [int]($coffOffset + 2))
    $timeDateStamp = [BitConverter]::ToUInt32($bytes, [int]($coffOffset + 4))
    $ptrSymbols = [BitConverter]::ToUInt32($bytes, [int]($coffOffset + 8))
    $numSymbols = [BitConverter]::ToUInt32($bytes, [int]($coffOffset + 12))
    $optSize = [BitConverter]::ToUInt16($bytes, [int]($coffOffset + 16))
    $characteristics = [BitConverter]::ToUInt16($bytes, [int]($coffOffset + 18))

    $lines.Add(("pe_offset=0x{0:x8}" -f $peOffset))
    $lines.Add(("coff.machine=0x{0:x4}" -f $machine))
    $lines.Add("coff.number_of_sections=$numSections")
    $lines.Add(("coff.time_date_stamp=0x{0:x8}" -f $timeDateStamp))
    $lines.Add(("coff.pointer_to_symbol_table=0x{0:x8}" -f $ptrSymbols))
    $lines.Add("coff.number_of_symbols=$numSymbols")
    $lines.Add(("coff.size_of_optional_header=0x{0:x4}" -f $optSize))
    $lines.Add(("coff.characteristics=0x{0:x4}" -f $characteristics))

    $optOffset = $coffOffset + 20
    $debugRva = [uint32]0
    $debugSize = [uint32]0
    $sizeOfHeaders = [uint32]0
    if ($optSize -ge 24 -and ($optOffset + $optSize) -le $fileLen) {
      $magic = [BitConverter]::ToUInt16($bytes, [int]$optOffset)
      $majorLinker = $bytes[[int]($optOffset + 2)]
      $minorLinker = $bytes[[int]($optOffset + 3)]
      $sizeOfCode = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 4))
      $sizeOfInitData = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 8))
      $sizeOfUninitData = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 12))
      $entryPoint = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 16))

      $lines.Add(("optional.magic=0x{0:x4}" -f $magic))
      $lines.Add("optional.linker_version=$majorLinker.$minorLinker")
      $lines.Add(("optional.size_of_code=0x{0:x8}" -f $sizeOfCode))
      $lines.Add(("optional.size_of_initialized_data=0x{0:x8}" -f $sizeOfInitData))
      $lines.Add(("optional.size_of_uninitialized_data=0x{0:x8}" -f $sizeOfUninitData))
      $lines.Add(("optional.address_of_entry_point=0x{0:x8}" -f $entryPoint))

      if ($optSize -ge 72) {
        $sizeOfImage = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 56))
        $sizeOfHeaders = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 60))
        $checksum = [BitConverter]::ToUInt32($bytes, [int]($optOffset + 64))
        $subsystem = [BitConverter]::ToUInt16($bytes, [int]($optOffset + 68))
        $dllChars = [BitConverter]::ToUInt16($bytes, [int]($optOffset + 70))
        $lines.Add(("optional.size_of_image=0x{0:x8}" -f $sizeOfImage))
        $lines.Add(("optional.size_of_headers=0x{0:x8}" -f $sizeOfHeaders))
        $lines.Add(("optional.checksum=0x{0:x8}" -f $checksum))
        $lines.Add(("optional.subsystem=0x{0:x4}" -f $subsystem))
        $lines.Add(("optional.dll_characteristics=0x{0:x4}" -f $dllChars))
      }

      $lines.Add("optional.sha256=$(& $hashSlice $optOffset $optSize)")

      $dataDirOffset = if ($magic -eq 0x020B) { $optOffset + 112 } elseif ($magic -eq 0x010B) { $optOffset + 96 } else { -1 }
      $numRvaOffset = if ($magic -eq 0x020B) { $optOffset + 108 } elseif ($magic -eq 0x010B) { $optOffset + 92 } else { -1 }
      if ($dataDirOffset -gt 0 -and ($numRvaOffset + 4) -le ($optOffset + $optSize)) {
        $numDataDirs = [BitConverter]::ToUInt32($bytes, [int]$numRvaOffset)
        if ($numDataDirs -gt 6 -and ($dataDirOffset + 56) -le ($optOffset + $optSize)) {
          $debugRva = [BitConverter]::ToUInt32($bytes, [int]($dataDirOffset + 48))
          $debugSize = [BitConverter]::ToUInt32($bytes, [int]($dataDirOffset + 52))
          $lines.Add(("optional.debug_directory=rva=0x{0:x8} size=0x{1:x8}" -f $debugRva, $debugSize))
        }
      }
    }

    if ($sizeOfHeaders -gt 0) {
      $hdrLen = [Math]::Min([int64]$sizeOfHeaders, $fileLen)
      $lines.Add("headers.sha256=$(& $hashSlice 0 $hdrLen)")
    }

    $secTableOffset = $optOffset + $optSize
    $sections = [System.Collections.Generic.List[hashtable]]::new()
    $maxRawEnd = [int64]0
    for ($i = 0; $i -lt $numSections; $i++) {
      $sOff = $secTableOffset + ($i * 40)
      if (($sOff + 40) -gt $fileLen) { break }
      $rawName = [System.Text.Encoding]::ASCII.GetString($bytes, [int]$sOff, 8).TrimEnd([char]0)
      $vSize = [BitConverter]::ToUInt32($bytes, [int]($sOff + 8))
      $vAddr = [BitConverter]::ToUInt32($bytes, [int]($sOff + 12))
      $rawSize = [BitConverter]::ToUInt32($bytes, [int]($sOff + 16))
      $rawPtr = [BitConverter]::ToUInt32($bytes, [int]($sOff + 20))
      $secChars = [BitConverter]::ToUInt32($bytes, [int]($sOff + 36))
      $secHash = if ($rawSize -eq 0 -or $rawPtr -eq 0) {
        & $hashSlice 0 0
      } else {
        & $hashSlice ([int64]$rawPtr) ([int64]$rawSize)
      }
      if ($rawSize -gt 0 -and $rawPtr -gt 0) {
        $rawEnd = [int64]$rawPtr + [int64]$rawSize
        if ($rawEnd -gt $maxRawEnd) { $maxRawEnd = $rawEnd }
      }
      $sections.Add(@{
        Name = $rawName
        VirtualSize = $vSize
        VirtualAddress = $vAddr
        SizeOfRawData = $rawSize
        PointerToRawData = $rawPtr
      })
      $lines.Add(("section[{0}]={1} rva=0x{2:x8} vsize=0x{3:x8} raw_ptr=0x{4:x8} raw_size=0x{5:x8} chars=0x{6:x8} sha256={7}" -f `
        $i, $rawName, $vAddr, $vSize, $rawPtr, $rawSize, $secChars, $secHash))
    }

    if ($debugRva -gt 0 -and $debugSize -gt 0) {
      $debugFileOffset = [int64]-1
      foreach ($sec in $sections) {
        $span = [Math]::Max([int64]$sec.VirtualSize, [int64]$sec.SizeOfRawData)
        if ([int64]$debugRva -ge [int64]$sec.VirtualAddress -and [int64]$debugRva -lt ([int64]$sec.VirtualAddress + $span)) {
          $debugFileOffset = [int64]$sec.PointerToRawData + ([int64]$debugRva - [int64]$sec.VirtualAddress)
          break
        }
      }
      if ($debugFileOffset -ge 0) {
        $entryCount = [int][Math]::Floor($debugSize / 28)
        for ($d = 0; $d -lt $entryCount; $d++) {
          $eOff = $debugFileOffset + ($d * 28)
          if (($eOff + 28) -gt $fileLen) { break }
          $dTime = [BitConverter]::ToUInt32($bytes, [int]($eOff + 4))
          $dType = [BitConverter]::ToUInt32($bytes, [int]($eOff + 12))
          $dSize = [BitConverter]::ToUInt32($bytes, [int]($eOff + 16))
          $dPtr = [BitConverter]::ToUInt32($bytes, [int]($eOff + 24))
          $dHash = if ($dSize -gt 0 -and $dPtr -gt 0) {
            & $hashSlice ([int64]$dPtr) ([int64]$dSize)
          } else {
            & $hashSlice 0 0
          }
          $lines.Add(("debug[{0}]=type={1} time_date_stamp=0x{2:x8} size=0x{3:x8} raw_ptr=0x{4:x8} sha256={5}" -f `
            $d, $dType, $dTime, $dSize, $dPtr, $dHash))

          if ($dType -eq 2 -and $dSize -ge 24 -and $dPtr -gt 0 -and ([int64]$dPtr + [int64]$dSize) -le $fileLen) {
            $sig = [System.Text.Encoding]::ASCII.GetString($bytes, [int]$dPtr, 4)
            if ($sig -eq 'RSDS') {
              $guidBytes = New-Object byte[] 16
              [Array]::Copy($bytes, [int]($dPtr + 4), $guidBytes, 0, 16)
              $guidHex = [BitConverter]::ToString($guidBytes).Replace('-', '').ToLowerInvariant()
              $age = [BitConverter]::ToUInt32($bytes, [int]($dPtr + 20))
              $pdbMaxLen = [int]($dSize - 24)
              $pdbRaw = [System.Text.Encoding]::UTF8.GetString($bytes, [int]($dPtr + 24), $pdbMaxLen)
              $nulIdx = $pdbRaw.IndexOf([char]0)
              $pdbPath = if ($nulIdx -ge 0) { $pdbRaw.Substring(0, $nulIdx) } else { $pdbRaw }
              $pdbNorm = $pdbPath.Replace('\', '/')
              $workNorm = if ($WorkRoot) { $WorkRoot.Replace('\', '/').TrimEnd('/') } else { '' }
              $cargoNorm = if ($CargoHome) { $CargoHome.Replace('\', '/').TrimEnd('/') } else { '' }
              $isWorkMatch = $workNorm -and $pdbNorm.Equals($workNorm, [StringComparison]::OrdinalIgnoreCase)
              $isCargoMatch = $cargoNorm -and $pdbNorm.Equals($cargoNorm, [StringComparison]::OrdinalIgnoreCase)
              $hasWorkPrefix = $workNorm -and ($isWorkMatch -or $pdbNorm.StartsWith("$workNorm/", [StringComparison]::OrdinalIgnoreCase))
              $hasCargoPrefix = $cargoNorm -and ($isCargoMatch -or $pdbNorm.StartsWith("$cargoNorm/", [StringComparison]::OrdinalIgnoreCase))
              $isAbsolute = $pdbPath -match '^(?:[A-Za-z]:[\\/]|\\\\|/)'
              if ($isWorkMatch -or $isCargoMatch) {
                $pdbPath = '<redacted>'
              } elseif ($hasWorkPrefix -or $hasCargoPrefix -or $isAbsolute) {
                $sepIdx = $pdbNorm.LastIndexOf('/')
                $pdbPath = if ($sepIdx -ge 0 -and ($sepIdx + 1) -lt $pdbNorm.Length) {
                  $pdbNorm.Substring($sepIdx + 1)
                } else {
                  '<redacted>'
                }
              }
              $lines.Add("debug[$d].codeview_guid=$guidHex")
              $lines.Add("debug[$d].codeview_age=$age")
              $lines.Add("debug[$d].codeview_pdb=$pdbPath")
            }
          }
        }
      }
    }

    if ($maxRawEnd -gt 0 -and $fileLen -gt $maxRawEnd) {
      $overlaySize = $fileLen - $maxRawEnd
      $lines.Add(("overlay=offset=0x{0:x8} size={1} sha256={2}" -f $maxRawEnd, $overlaySize, (& $hashSlice $maxRawEnd $overlaySize)))
    } else {
      $lines.Add("overlay=size=0")
    }

    $summaryDir = Split-Path -Parent $SummaryPath
    if ($summaryDir) { New-Item -ItemType Directory -Force -Path $summaryDir | Out-Null }
    Set-Content -LiteralPath $SummaryPath -Value $lines -Encoding utf8
  } finally {
    $sha256.Dispose()
  }
}

git -C $repo worktree add --detach $Work HEAD | Out-Null

$epoch = (git -C $Work log -1 --format=%ct).Trim()
$rawCargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$cargoHome = [IO.Path]::GetFullPath($rawCargoHome).TrimEnd('\', '/')
$flags = "-C link-arg=/Brepro --remap-path-prefix=$Work=/src --remap-path-prefix=$cargoHome=/cargo -C link-arg=/PDBALTPATH:%_PDB%"
$cFlags = "/experimental:deterministic /pathmap:$Work=/src /pathmap:$cargoHome=/cargo"
# The record stores the flags with the environment-specific paths replaced by placeholders.
$flagsRecord = $flags.Replace($Work, '<work>').Replace($cargoHome, '<cargo-home>')
$cFlagsRecord = $cFlags.Replace($Work, '<work>').Replace($cargoHome, '<cargo-home>')
$env:SOURCE_DATE_EPOCH = $epoch
if ($Profile -eq 'release') {
  $env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = '1'
} else {
  $env:CARGO_PROFILE_RELEASE_DIST_CODEGEN_UNITS = '1'
}
# Pin MSVC link.exe so /Brepro builds and recorded vswhere linker_version stay
# aligned despite the lld-link default in .cargo/config.toml.
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = 'link.exe'
$env:RUSTFLAGS = $flags
$env:CFLAGS = $cFlags
$env:CXXFLAGS = $cFlags
$env:CMAKE_C_FLAGS = $cFlags
$env:CMAKE_CXX_FLAGS = $cFlags
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_TARGET_DIR = Join-Path $Work 'target'

Push-Location $Work
try {
  if ($Profile -eq 'release') {
    cargo build --release --locked -p pqvcs-cli --bin ord -p pqvcs-sign --bin pqvcs-sign
  } else {
    cargo build --profile $Profile --locked -p pqvcs-cli --bin ord -p pqvcs-sign --bin pqvcs-sign
  }
  if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
  $sha = { param($p) (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant() }
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $linker = (& $vswhere -latest -products * -property installationVersion | Select-Object -First 1)
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include'
  $sdk = (Get-ChildItem $kits -Directory | Where-Object Name -Match '^10\.' | Sort-Object { [version]$_.Name } | Select-Object -Last 1).Name
  if (-not $linker -or -not $sdk) { throw 'could not determine MSVC or Windows SDK version' }
  $ordExe = Join-Path $Work "target\$Profile\ord.exe"
  $signExe = Join-Path $Work "target\$Profile\pqvcs-sign.exe"
  if (-not [string]::IsNullOrWhiteSpace($BinOutDir)) {
    $resolvedBinOutDir = [IO.Path]::GetFullPath($BinOutDir)
    New-Item -ItemType Directory -Force -Path $resolvedBinOutDir | Out-Null
    Copy-Item -LiteralPath $ordExe -Destination (Join-Path $resolvedBinOutDir 'ord.exe') -Force
    Copy-Item -LiteralPath $signExe -Destination (Join-Path $resolvedBinOutDir 'pqvcs-sign.exe') -Force
  }
  $lines = @(
    "env_id=$EnvId",
    "source_sha256=$(git rev-parse HEAD)",
    "cargo_lock_sha256=$(& $sha 'Cargo.lock')",
    "rustc_version=$((rustc -Vv) -join ' ; ')",
    "cargo_version=$(cargo -V)",
    "target=$((rustc -vV | Select-String '^host: (.+)$').Matches[0].Groups[1].Value)",
    "linker_version=$linker",
    "sdk_version=$sdk",
    "source_date_epoch=$epoch",
    "rustflags=$flagsRecord",
    "cflags=$cFlagsRecord",
    "artifact.ord.exe=$(& $sha $ordExe)",
    "artifact.pqvcs-sign.exe=$(& $sha $signExe)"
  )
  $outDir = Split-Path -Parent $Out
  if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
  Set-Content -LiteralPath $Out -Value $lines -Encoding utf8
  Write-PeSummary -BinaryPath $ordExe -SummaryPath $PeSummaryOut -WorkRoot $Work -CargoHome $cargoHome
  Write-PeSummary -BinaryPath $signExe -SummaryPath $SignPeSummaryOut -WorkRoot $Work -CargoHome $cargoHome
} finally {
  Pop-Location
  git -C $repo worktree remove --force $Work
}
Write-Host "wrote $Out"
Write-Host "wrote $PeSummaryOut"
Write-Host "wrote $SignPeSummaryOut"
