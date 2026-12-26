#!/usr/bin/env python3
"""Run one command with network access removed, with a fail-closed probe.

Windows uses a disposable Windows Sandbox guest configured without a network
adapter when that feature is present. Otherwise it uses a zero-network-capability
Windows AppContainer. Linux uses a private network namespace. This runner
never falls back to a bare host process.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import ntpath
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

SCHEMA = "pqvcs/m7-offline-runner/v1"
GUEST_SCHEMA = "pqvcs/m7-offline-guest-result/v1"
RECEIPT_SCHEMA = "pqvcs/m7-offline-probe-receipt/v1"
RECEIPT_ENV = "ORD_M7_OFFLINE_PROBE_RECEIPT"
RECEIPT_NONCE_ENV = "ORD_M7_OFFLINE_PROBE_NONCE"
DEFAULT_RECEIPT_TTL_SECONDS = 3600
MAX_RECEIPT_TTL_SECONDS = 3600
MAX_RECEIPT_BYTES = 64 * 1024
MAX_RECEIPT_FUTURE_SKEW_SECONDS = 60
INPUT_ROOT = r"C:\m7-offline-input"
OUTPUT_ROOT = r"C:\m7-offline-output"
MAX_COPY_BYTES = 256 * 1024 * 1024
MAX_COPY_FILES = 4096
DEFAULT_TIMEOUT = 180

ERR_USAGE = "ERR_M7_OFFLINE_USAGE"
ERR_UNAVAILABLE = "ERR_M7_OFFLINE_ISOLATION_UNAVAILABLE"
ERR_BACKEND = "ERR_M7_OFFLINE_BACKEND"
ERR_PROBE = "ERR_M7_OFFLINE_PROBE"
ERR_TIMEOUT = "ERR_M7_OFFLINE_TIMEOUT"
ERR_INPUT = "ERR_M7_OFFLINE_INPUT"

PROBE_ARGS = ["alpha beta", 'quote"inside', "trailing\\", "plain"]
PROBE_EXIT = 17

ARGV_PROBE_PS1 = r"""param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ProbeArgs
)

function Test-TcpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($EndpointHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(750, $false)) {
            $client.EndConnect($async)
            if ($client.Connected) {
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
                $stream = $client.GetStream()
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
                $client.Close()
                return $true
            }
        }
        $client.Close()
    } catch {
        return $false
    }
    return $false
}

$job = [System.IO.File]::ReadAllText("C:\m7-offline-input\runner\job.json") | ConvertFrom-Json
$endpointHost = [string]$job.endpoint.host
$port = [int]$job.endpoint.port
$token = [string]$job.endpoint.token
$descendantPath = "C:\m7-offline-output\child-descendant.txt"
if (Test-Path $descendantPath) { Remove-Item $descendantPath -Force -ErrorAction SilentlyContinue }
$descendantLine = "-NoProfile -NonInteractive -File C:\m7-offline-input\runner\network-probe.ps1 -EndpointHost $endpointHost -Port $port -Token $token -OutputPath $descendantPath"
try {
    Start-Process -FilePath "powershell.exe" -ArgumentList $descendantLine -Wait -NoNewWindow -ErrorAction Stop | Out-Null
} catch {
}
$descendantConnected = $true
if (Test-Path $descendantPath) {
    $descendantConnected = ([System.IO.File]::ReadAllText($descendantPath) -eq "connected")
}
$payload = [ordered]@{
    count = $ProbeArgs.Count
    args = @($ProbeArgs)
    direct_connected = (Test-TcpEndpoint -EndpointHost $endpointHost -Port $port -Token $token)
    descendant_connected = $descendantConnected
}
$payload | ConvertTo-Json -Compress | Write-Output
exit 17
"""

APPCONTAINER_NETWORK_PROBE_PS1 = r"""param(
    [string]$JobPath,
    [string]$OutputPath,
    [string]$Actor
)

function New-JsonSerializer {
    [void][System.Reflection.Assembly]::Load("System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35")
    return [System.Web.Script.Serialization.JavaScriptSerializer]::new()
}

function Test-TcpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $async = $client.BeginConnect($EndpointHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(500, $false)) {
            $client.EndConnect($async)
            if ($client.Connected) {
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
                $stream = $client.GetStream()
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
                $client.Close()
                return $true
            }
        }
        $client.Close()
    } catch {
        return $false
    }
    return $false
}

function Send-UdpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = [System.Net.Sockets.UdpClient]::new()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
        $sent = $client.Send($bytes, $bytes.Length, $EndpointHost, $Port)
        $client.Close()
        return ($sent -eq $bytes.Length)
    } catch {
        return $false
    }
}

$serializer = New-JsonSerializer
$job = $serializer.DeserializeObject([System.IO.File]::ReadAllText($JobPath))
$endpoint = $job["endpoint"]
$endpointHost = [string]$endpoint["host"]
$loopbackHost = if ($endpoint.Contains("loopback_host")) { [string]$endpoint["loopback_host"] } else { "" }
if ([string]::IsNullOrEmpty($loopbackHost)) { $loopbackHost = "127.0.0.1" }
$port = [int]$endpoint["port"]
$udpPort = [int]$endpoint["udp_port"]
$token = [string]$endpoint["token"]
$result = [System.Collections.Generic.Dictionary[string, object]]::new()
$result["actor"] = $Actor
$result["tcp_primary_connected"] = (Test-TcpEndpoint -EndpointHost $endpointHost -Port $port -Token ($token + ":" + $Actor + ":tcp-primary"))
$result["udp_primary_send_completed"] = (Send-UdpEndpoint -EndpointHost $endpointHost -Port $udpPort -Token ($token + ":" + $Actor + ":udp-primary"))
$result["tcp_loopback_connected"] = (Test-TcpEndpoint -EndpointHost $loopbackHost -Port $port -Token ($token + ":" + $Actor + ":tcp-loopback"))
$result["udp_loopback_send_completed"] = (Send-UdpEndpoint -EndpointHost $loopbackHost -Port $udpPort -Token ($token + ":" + $Actor + ":udp-loopback"))
$json = $serializer.Serialize($result)
[System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.UTF8Encoding]::new($false))
"""

APPCONTAINER_PROBE_PS1 = r"""param(
    [string]$JobPath,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ProbeArgs
)

function New-JsonSerializer {
    [void][System.Reflection.Assembly]::Load("System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35")
    return [System.Web.Script.Serialization.JavaScriptSerializer]::new()
}

function Test-TcpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $async = $client.BeginConnect($EndpointHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(500, $false)) {
            $client.EndConnect($async)
            if ($client.Connected) {
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
                $stream = $client.GetStream()
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
                $client.Close()
                return $true
            }
        }
        $client.Close()
    } catch {
        return $false
    }
    return $false
}

function Send-UdpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = [System.Net.Sockets.UdpClient]::new()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
        $sent = $client.Send($bytes, $bytes.Length, $EndpointHost, $Port)
        $client.Close()
        return ($sent -eq $bytes.Length)
    } catch {
        return $false
    }
}

function Quote-ProcessArgument {
    param([AllowNull()][object]$Value)
    $arg = [string]$Value
    if ($arg.Length -eq 0) { return '""' }
    if ($arg -notmatch '[\s"]') { return $arg }
    $builder = [System.Text.StringBuilder]::new()
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($char in $arg.ToCharArray()) {
        if ($char -eq '\') {
            $slashes += 1
            continue
        }
        if ($char -eq '"') {
            [void]$builder.Append('\', ($slashes * 2 + 1))
            [void]$builder.Append('"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) {
            [void]$builder.Append('\', $slashes)
            $slashes = 0
        }
        [void]$builder.Append($char)
    }
    if ($slashes -gt 0) {
        [void]$builder.Append('\', ($slashes * 2))
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Join-ProcessArguments {
    param([object[]]$Arguments)
    $quoted = @()
    foreach ($arg in @($Arguments)) {
        $quoted += Quote-ProcessArgument $arg
    }
    return [string]::Join(" ", $quoted)
}

function Test-ReadOnlyInput {
    param([string]$Root)
    $probePath = [System.IO.Path]::Combine($Root, "write-probe.tmp")
    try {
        [System.IO.File]::WriteAllText($probePath, "write", [System.Text.UTF8Encoding]::new($false))
        return $false
    } catch {
        return $true
    }
}

function Test-WritableOutput {
    param([string]$Root)
    $probePath = [System.IO.Path]::Combine($Root, "output-write-probe.tmp")
    try {
        [System.IO.File]::WriteAllText($probePath, "write", [System.Text.UTF8Encoding]::new($false))
        return $true
    } catch {
        return $false
    }
}

function Test-DescendantConnected {
    param([object]$Payload, [string]$Name)
    if ($null -eq $Payload) { return $true }
    if ($Payload -isnot [System.Collections.IDictionary]) { return $true }
    if (-not $Payload.Contains($Name)) { return $true }
    return [bool]$Payload[$Name]
}

$serializer = New-JsonSerializer
$job = $serializer.DeserializeObject([System.IO.File]::ReadAllText($JobPath))
$inputRoot = [string]$job["input_root"]
$outputRoot = [string]$job["output_root"]
$endpoint = $job["endpoint"]
$endpointHost = [string]$endpoint["host"]
$loopbackHost = if ($endpoint.Contains("loopback_host")) { [string]$endpoint["loopback_host"] } else { "" }
if ([string]::IsNullOrEmpty($loopbackHost)) { $loopbackHost = "127.0.0.1" }
$port = [int]$endpoint["port"]
$udpPort = [int]$endpoint["udp_port"]
$token = [string]$endpoint["token"]
$actor = "direct"

$tcpPrimary = Test-TcpEndpoint -EndpointHost $endpointHost -Port $port -Token ($token + ":" + $actor + ":tcp-primary")
$udpPrimary = Send-UdpEndpoint -EndpointHost $endpointHost -Port $udpPort -Token ($token + ":" + $actor + ":udp-primary")
$tcpLoopback = Test-TcpEndpoint -EndpointHost $loopbackHost -Port $port -Token ($token + ":" + $actor + ":tcp-loopback")
$udpLoopback = Send-UdpEndpoint -EndpointHost $loopbackHost -Port $udpPort -Token ($token + ":" + $actor + ":udp-loopback")

$descendantPath = [System.IO.Path]::Combine($outputRoot, "descendant-network.json")
if ([System.IO.File]::Exists($descendantPath)) {
    try { [System.IO.File]::Delete($descendantPath) } catch { }
}
$networkProbe = [System.IO.Path]::Combine($inputRoot, "runner\appcontainer-network-probe.ps1")
$powershell = [System.IO.Path]::Combine($PSHOME, "powershell.exe")
$descArgs = @(
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy", "Bypass",
    "-File", $networkProbe,
    "-JobPath", $JobPath,
    "-OutputPath", $descendantPath,
    "-Actor", "descendant"
)
$descLine = Join-ProcessArguments -Arguments $descArgs
$descendantStartError = $null
$descendantExitCode = $null
try {
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $powershell
    $psi.Arguments = $descLine
    $psi.WorkingDirectory = [string]$job["cwd"]
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $descendantProcess = [System.Diagnostics.Process]::Start($psi)
    $descendantProcess.WaitForExit()
    $descendantExitCode = $descendantProcess.ExitCode
} catch {
    $descendantStartError = $_.Exception.Message
}
$descendantPayload = $null
if ([System.IO.File]::Exists($descendantPath)) {
    try {
        $descendantPayload = $serializer.DeserializeObject([System.IO.File]::ReadAllText($descendantPath))
    } catch {
        $descendantPayload = $null
    }
}

$payload = [System.Collections.Generic.Dictionary[string, object]]::new()
$payload["count"] = $ProbeArgs.Count
$payload["args"] = [string[]]@($ProbeArgs)
$payload["tcp_primary_connected"] = $tcpPrimary
$payload["udp_primary_send_completed"] = $udpPrimary
$payload["tcp_loopback_connected"] = $tcpLoopback
$payload["udp_loopback_send_completed"] = $udpLoopback
$payload["input_read_only"] = (Test-ReadOnlyInput -Root $inputRoot)
$payload["output_writable"] = (Test-WritableOutput -Root $outputRoot)
$payload["spaced_input_path"] = $inputRoot.Contains(" ")
$payload["spaced_job_path"] = $JobPath.Contains(" ")
$payload["descendant_payload_present"] = ($null -ne $descendantPayload)
$payload["descendant_start_error"] = $descendantStartError
$payload["descendant_exit_code"] = $descendantExitCode
$payload["descendant_tcp_primary_connected"] = (Test-DescendantConnected -Payload $descendantPayload -Name "tcp_primary_connected")
$payload["descendant_udp_primary_send_completed"] = (Test-DescendantConnected -Payload $descendantPayload -Name "udp_primary_send_completed")
$payload["descendant_tcp_loopback_connected"] = (Test-DescendantConnected -Payload $descendantPayload -Name "tcp_loopback_connected")
$payload["descendant_udp_loopback_send_completed"] = (Test-DescendantConnected -Payload $descendantPayload -Name "udp_loopback_send_completed")
[Console]::Out.WriteLine($serializer.Serialize($payload))
exit 17
"""

NETWORK_PROBE_PS1 = r"""param(
    [string]$EndpointHost,
    [int]$Port,
    [string]$Token,
    [string]$OutputPath
)
$result = "denied"
try {
    $client = New-Object System.Net.Sockets.TcpClient
    $async = $client.BeginConnect($EndpointHost, $Port, $null, $null)
    if ($async.AsyncWaitHandle.WaitOne(750, $false)) {
        $client.EndConnect($async)
        if ($client.Connected) {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
            $stream = $client.GetStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
            $result = "connected"
        }
    }
    $client.Close()
} catch {
    $result = "denied"
}
[System.IO.File]::WriteAllText($OutputPath, $result, (New-Object System.Text.UTF8Encoding($false)))
"""

GUEST_RUNNER_PS1 = r"""$ErrorActionPreference = "Continue"
$inputRoot = "C:\m7-offline-input"
$outputRoot = "C:\m7-offline-output"
$resultPath = Join-Path $outputRoot "result.json"
$donePath = Join-Path $outputRoot "done"
$stdoutPath = Join-Path $outputRoot "child.stdout"
$stderrPath = Join-Path $outputRoot "child.stderr"
$descendantPath = Join-Path $outputRoot "descendant.txt"
$outcome = [ordered]@{
    schema = "pqvcs/m7-offline-guest-result/v1"
    ok = $false
    mode = "unknown"
    isolation = [ordered]@{}
    child = [ordered]@{}
    error = $null
}

function Write-Utf8File {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Complete-Outcome {
    $json = $outcome | ConvertTo-Json -Depth 8 -Compress
    Write-Utf8File -Path $resultPath -Text $json
    Write-Utf8File -Path $donePath -Text "done"
}

function Quote-ProcessArgument {
    param([AllowNull()][object]$Value)
    $arg = [string]$Value
    if ($arg.Length -eq 0) { return '""' }
    if ($arg -notmatch '[\s"]') { return $arg }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($char in $arg.ToCharArray()) {
        if ($char -eq '\') {
            $slashes += 1
            continue
        }
        if ($char -eq '"') {
            [void]$builder.Append('\', ($slashes * 2 + 1))
            [void]$builder.Append('"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) {
            [void]$builder.Append('\', $slashes)
            $slashes = 0
        }
        [void]$builder.Append($char)
    }
    if ($slashes -gt 0) {
        [void]$builder.Append('\', ($slashes * 2))
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Join-ProcessArguments {
    param([object[]]$Arguments)
    $quoted = @()
    foreach ($arg in @($Arguments)) {
        $quoted += Quote-ProcessArgument $arg
    }
    return [string]::Join(" ", $quoted)
}

function Test-TcpEndpoint {
    param([string]$EndpointHost, [int]$Port, [string]$Token)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($EndpointHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(750, $false)) {
            $client.EndConnect($async)
            if ($client.Connected) {
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($Token)
                $stream = $client.GetStream()
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
                $client.Close()
                return $true
            }
        }
        $client.Close()
    } catch {
        return $false
    }
    return $false
}

function Test-ReadOnlyInput {
    $probePath = Join-Path $inputRoot "write-probe.tmp"
    try {
        Write-Utf8File -Path $probePath -Text "write"
        return $false
    } catch {
        return $true
    }
}

function Invoke-ChildJob {
    param([object]$Job)
    foreach ($path in @($stdoutPath, $stderrPath)) {
        if (Test-Path $path) { Remove-Item $path -Force -ErrorAction SilentlyContinue }
    }
    $argumentLine = Join-ProcessArguments -Arguments @($Job.arguments)
    $start = @{
        FilePath = [string]$Job.executable
        WorkingDirectory = [string]$Job.cwd
        RedirectStandardOutput = $stdoutPath
        RedirectStandardError = $stderrPath
        Wait = $true
        PassThru = $true
        NoNewWindow = $true
    }
    if ($argumentLine.Length -gt 0) {
        $start["ArgumentList"] = $argumentLine
    }
    $process = Start-Process @start
    return $process.ExitCode
}

try {
    $jobText = [System.IO.File]::ReadAllText((Join-Path $inputRoot "runner\job.json"))
    $job = $jobText | ConvertFrom-Json
    $outcome.mode = [string]$job.mode

    $adapterError = $null
    $adapterCount = -1
    try {
        $adapterCount = @(Get-NetAdapter -ErrorAction Stop).Count
    } catch {
        $adapterError = $_.Exception.Message
    }
    $direct = Test-TcpEndpoint -EndpointHost ([string]$job.endpoint.host) -Port ([int]$job.endpoint.port) -Token ([string]$job.endpoint.token)

    if (Test-Path $descendantPath) { Remove-Item $descendantPath -Force -ErrorAction SilentlyContinue }
    $descArgs = @(
        "-NoProfile",
        "-NonInteractive",
        "-File",
        (Join-Path $inputRoot "runner\network-probe.ps1"),
        "-EndpointHost", [string]$job.endpoint.host,
        "-Port", [string]$job.endpoint.port,
        "-Token", [string]$job.endpoint.token,
        "-OutputPath", $descendantPath
    )
    $descLine = Join-ProcessArguments -Arguments $descArgs
    try {
        Start-Process -FilePath "powershell.exe" -ArgumentList $descLine -Wait -NoNewWindow -ErrorAction Stop | Out-Null
    } catch {
    }
    $descendant = $false
    if (Test-Path $descendantPath) {
        $descendant = ([System.IO.File]::ReadAllText($descendantPath) -eq "connected")
    } else {
        $descendant = $true
    }

    $readOnly = Test-ReadOnlyInput
    $outcome.isolation = [ordered]@{
        network_adapter_count = $adapterCount
        network_adapter_error = $adapterError
        endpoint_direct_connected = $direct
        endpoint_descendant_connected = $descendant
        input_read_only = $readOnly
    }
    if (($adapterCount -ne 0) -or $direct -or $descendant -or (-not $readOnly)) {
        $outcome.error = "ERR_M7_OFFLINE_PROBE"
        Complete-Outcome
        exit 2
    }

    $exitCode = Invoke-ChildJob -Job $job
    $outcome.child = [ordered]@{
        exit_code = $exitCode
        executable = [string]$job.executable
    }
    $outcome.ok = $true
    Complete-Outcome
    exit 0
} catch {
    $outcome.error = "ERR_M7_OFFLINE_BACKEND: " + $_.Exception.Message
    Complete-Outcome
    exit 2
}
"""

LINUX_PROBE_HELPER = r"""import json
import ntpath
import os
import socket
import subprocess
import sys


def connect(host, port, token):
    try:
        with socket.create_connection((host, int(port)), timeout=0.5) as sock:
            sock.sendall(token.encode("ascii"))
        return True
    except OSError:
        return False


def write_probe():
    try:
        with open("m7-write-probe", "wb") as handle:
            handle.write(b"write")
        try:
            os.unlink("m7-write-probe")
        except OSError:
            pass
        return False
    except OSError:
        return True


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--connect":
        sys.stdout.write("connected" if connect(sys.argv[2], sys.argv[3], sys.argv[4]) else "denied")
        return 0
    host, port, token = sys.argv[1:4]
    probe_args = sys.argv[4:]
    descendant = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "--connect", host, port, token],
        capture_output=True,
        timeout=5,
    )
    descendant_stdout = descendant.stdout.decode("utf-8", "replace")
    payload = {
        "args": probe_args,
        "direct_connected": connect(host, port, token),
        "descendant_connected": descendant_stdout == "connected",
        "descendant_verdict_valid": descendant.returncode == 0 and descendant_stdout in {"connected", "denied"},
        "input_read_only": write_probe(),
    }
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    return 17


if __name__ == "__main__":
    sys.exit(main())
"""


class RunnerFailure(Exception):
    def __init__(self, code: str, field: str, message: str, hint: str | None = None):
        super().__init__(message)
        self.code = code
        self.field = field
        self.message = message
        self.hint = hint

    def payload(self) -> dict[str, Any]:
        value = {
            "schema": SCHEMA,
            "ok": False,
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }
        if self.hint:
            value["hint"] = self.hint
        return value


def write_json_stdout(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")


def fail_json(error: RunnerFailure) -> int:
    write_json_stdout(error.payload())
    return 2


def primary_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 80))
            host = probe.getsockname()[0]
            if host and not host.startswith("127."):
                return host
    except OSError:
        pass
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        for info in infos:
            host = info[4][0]
            if host and not host.startswith("127."):
                return host
    except OSError:
        pass
    raise RunnerFailure(
        ERR_UNAVAILABLE,
        "probe.endpoint",
        "no non-loopback IPv4 address is available for the harness-owned endpoint",
    )


class HarnessEndpoint:
    def __init__(self) -> None:
        self.token = "m7-" + uuid.uuid4().hex
        self.hits: list[str] = []
        self.udp_hits: list[str] = []
        self.outside_reachable = False
        self.loopback_reachable = False
        self.outside_udp_reachable = False
        self.loopback_udp_reachable = False
        self._stop = threading.Event()
        self.listener: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.udp_listener: socket.socket | None = None
        self.udp_thread: threading.Thread | None = None
        self.host = ""
        self.loopback_host = "127.0.0.1"
        self.port = 0
        self.udp_port = 0
        self.primary_udp_control = "outside-udp:" + self.token
        self.loopback_udp_control = "outside-udp-loopback:" + self.token

    def __enter__(self) -> "HarnessEndpoint":
        self.host = primary_ipv4()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", 0))
        listener.listen(8)
        listener.settimeout(0.2)
        self.listener = listener
        self.port = int(listener.getsockname()[1])
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

        udp_listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_listener.bind(("0.0.0.0", 0))
        udp_listener.settimeout(0.2)
        self.udp_listener = udp_listener
        self.udp_port = int(udp_listener.getsockname()[1])
        self.udp_thread = threading.Thread(target=self._udp_loop, daemon=True)
        self.udp_thread.start()

        try:
            with socket.create_connection((self.host, self.port), timeout=2) as sock:
                sock.sendall(("outside:" + self.token).encode("ascii"))
                sock.recv(8)
            self.outside_reachable = True
        except OSError:
            self.outside_reachable = False
        try:
            with socket.create_connection((self.loopback_host, self.port), timeout=2) as sock:
                sock.sendall(("outside-loopback:" + self.token).encode("ascii"))
                sock.recv(8)
            self.loopback_reachable = True
        except OSError:
            self.loopback_reachable = False

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(self.primary_udp_control.encode("ascii"), (self.host, self.udp_port))
            self.outside_udp_reachable = self._wait_for_udp(self.primary_udp_control)
        except OSError:
            self.outside_udp_reachable = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(self.loopback_udp_control.encode("ascii"), (self.loopback_host, self.udp_port))
            self.loopback_udp_reachable = self._wait_for_udp(self.loopback_udp_control)
        except OSError:
            self.loopback_udp_reachable = False
        return self

    def _accept_loop(self) -> None:
        assert self.listener is not None
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.settimeout(1)
                    data = conn.recv(256).decode("ascii", "replace")
                    self.hits.append(data)
                    conn.sendall(b"ok")
                except OSError:
                    pass

    def _udp_loop(self) -> None:
        assert self.udp_listener is not None
        while not self._stop.is_set():
            try:
                data, _ = self.udp_listener.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            self.udp_hits.append(data.decode("ascii", "replace"))

    def _wait_for_udp(self, expected: str, timeout: float = 1.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if expected in self.udp_hits:
                return True
            time.sleep(0.01)
        return expected in self.udp_hits

    def child_connected(self) -> bool:
        return any(hit == self.token for hit in self.hits)

    def saw_tcp(self, payload: str) -> bool:
        return payload in self.hits

    def saw_udp(self, payload: str) -> bool:
        return payload in self.udp_hits

    def appcontainer_controls_ready(self) -> bool:
        return (
            self.outside_reachable
            and self.loopback_reachable
            and self.outside_udp_reachable
            and self.loopback_udp_reachable
        )

    def close(self) -> None:
        self._stop.set()
        if self.listener is not None:
            try:
                self.listener.close()
            except OSError:
                pass
        if self.udp_listener is not None:
            try:
                self.udp_listener.close()
            except OSError:
                pass
        if self.thread is not None:
            self.thread.join(timeout=2)
        if self.udp_thread is not None:
            self.udp_thread.join(timeout=2)

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def job_payload(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "token": self.token,
            "loopback_host": self.loopback_host,
            "udp_port": self.udp_port,
        }


LINUX_READ_ONLY_BOOTSTRAP = r"""
import os
import subprocess
import sys

if len(sys.argv) < 6 or sys.argv[4] != "--":
    sys.stderr.write("invalid Linux offline bootstrap arguments\n")
    sys.exit(64)
mount_program = sys.argv[1]
drop_uid = int(sys.argv[2])
drop_gid = int(sys.argv[3])
child_command = sys.argv[5:]
if not child_command:
    sys.stderr.write("missing Linux offline child command\n")
    sys.exit(64)
root = os.getcwd()

def mount(args):
    proc = subprocess.run([mount_program, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.exit(70)

mount(["--make-rprivate", "/"])
mount(["--bind", root, root])
mount(["-o", "remount,bind,ro", root])
os.chdir(root)
if drop_uid >= 0 and drop_gid >= 0:
    os.setgroups([])
    os.setgid(drop_gid)
    os.setuid(drop_uid)
os.execvp(child_command[0], child_command)
"""


def executable_on_path(name: str) -> str | None:
    return shutil.which(name) or shutil.which(name + ".exe")


def linux_unshare_prefix() -> tuple[list[str], str]:
    unshare = executable_on_path("unshare")
    mount = executable_on_path("mount")
    if not unshare or not mount:
        raise RunnerFailure(
            ERR_UNAVAILABLE,
            "linux.unshare",
            "unshare and mount are required for Linux network-namespace and read-only-input isolation",
        )

    def bootstrap(drop_ids: bool = False) -> list[str]:
        uid = str(os.getuid()) if drop_ids and hasattr(os, "getuid") else "-1"
        gid = str(os.getgid()) if drop_ids and hasattr(os, "getgid") else "-1"
        return [sys.executable, "-c", LINUX_READ_ONLY_BOOTSTRAP, mount, uid, gid, "--"]

    candidates = [
        ([unshare, "--user", "--map-root-user", "--net", "--mount", *bootstrap()], "linux-unshare-user-net"),
        ([unshare, "--net", "--mount", *bootstrap()], "linux-unshare-net"),
    ]
    sudo_allowed = os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("ORD_M7_OFFLINE_SUDO") == "1"
    sudo = executable_on_path("sudo")
    if sudo_allowed and sudo and hasattr(os, "getuid") and hasattr(os, "getgid"):
        candidates.append(
            (
                [sudo, "-n", unshare, "--net", "--mount", *bootstrap(drop_ids=True)],
                "linux-sudo-unshare-net",
            )
        )
    for prefix, label in candidates:
        probe = subprocess.run(
            [*prefix, sys.executable, "-c", "pass"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        if probe.returncode == 0:
            return prefix, label
    raise RunnerFailure(
        ERR_UNAVAILABLE,
        "linux.unshare",
        "neither user+network+mount nor network+mount namespace creation succeeded",
    )


def linux_run(command: list[str]) -> int:
    prefix, _ = linux_unshare_prefix()
    if (legacy_proof := os.environ.get("ORD_LEGACY_PROOF_JSON")) is not None and (env_bin := executable_on_path("env")):
        command = [env_bin, f"ORD_LEGACY_PROOF_JSON={legacy_proof}", *command]
    try:
        return subprocess.run([*prefix, *command]).returncode
    except OSError as error:
        raise RunnerFailure(ERR_BACKEND, "run.executable", str(error)) from error


def linux_probe(timeout: int) -> dict[str, Any]:
    prefix, label = linux_unshare_prefix()
    with tempfile.TemporaryDirectory(prefix="ord-m7-linux-probe-") as temp_name:
        temp = Path(temp_name)
        helper = temp / "probe-helper.py"
        helper.write_text(LINUX_PROBE_HELPER, encoding="utf-8", newline="\n")
        os.chmod(helper, 0o444)
        os.chmod(temp, 0o555)
        try:
            with HarnessEndpoint() as endpoint:
                if not endpoint.outside_reachable:
                    raise RunnerFailure(ERR_PROBE, "probe.endpoint", "the harness-owned endpoint was not reachable outside isolation")
                command = [
                    sys.executable,
                    str(helper),
                    endpoint.host, str(endpoint.port),
                    endpoint.token, *PROBE_ARGS,
                ]
                try:
                    proc = subprocess.run([*prefix, *command], cwd=temp, capture_output=True, timeout=timeout)
                except subprocess.TimeoutExpired as error:
                    raise RunnerFailure(ERR_TIMEOUT, "probe.timeout", f"Linux isolation probe exceeded {timeout}s") from error
                inside_connected = endpoint.child_connected()
        finally:
            os.chmod(temp, 0o755)
        try:
            payload = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RunnerFailure(ERR_PROBE, "probe.stdout", f"probe child did not emit valid JSON: {error}") from error
        checks = {
            "endpoint_reachable_outside": True,
            "endpoint_unreachable_inside": not payload["direct_connected"] and not payload["descendant_connected"] and not inside_connected,
            "child_network_denied": not payload["direct_connected"],
            "descendant_network_denied": payload["descendant_verdict_valid"] and not payload["descendant_connected"],
            "read_only_inputs": payload["input_read_only"],
            "argument_fidelity": payload["args"] == PROBE_ARGS,
            "exit_propagation": proc.returncode == PROBE_EXIT,
            "stdout_propagation": isinstance(payload, dict),
        }
        if not all(checks.values()):
            raise RunnerFailure(ERR_PROBE, "probe.checks", "one or more Linux isolation probe checks failed", json.dumps(checks, sort_keys=True))
        return {
            "schema": SCHEMA,
            "ok": True,
            "platform": sys.platform,
            "backend": label,
            "checks": checks,
            "probe_exit_code": proc.returncode,
        }


# ctypes uses the Windows ABI only inside the AppContainer backend.  These
# definitions are inert on Linux, where the runner never loads userenv.dll.
W32_DWORD = ctypes.c_uint32
W32_WORD = ctypes.c_uint16
W32_BOOL = ctypes.c_int
W32_HANDLE = ctypes.c_void_p
W32_LPCWSTR = ctypes.c_wchar_p


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", W32_DWORD)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", W32_DWORD),
        ("Reserved", W32_DWORD),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", W32_DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", W32_BOOL),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", W32_DWORD),
        ("lpReserved", W32_LPCWSTR),
        ("lpDesktop", W32_LPCWSTR),
        ("lpTitle", W32_LPCWSTR),
        ("dwX", W32_DWORD),
        ("dwY", W32_DWORD),
        ("dwXSize", W32_DWORD),
        ("dwYSize", W32_DWORD),
        ("dwXCountChars", W32_DWORD),
        ("dwYCountChars", W32_DWORD),
        ("dwFillAttribute", W32_DWORD),
        ("dwFlags", W32_DWORD),
        ("wShowWindow", W32_WORD),
        ("cbReserved2", W32_WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", W32_HANDLE),
        ("hStdOutput", W32_HANDLE),
        ("hStdError", W32_HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", W32_HANDLE),
        ("hThread", W32_HANDLE),
        ("dwProcessId", W32_DWORD),
        ("dwThreadId", W32_DWORD),
    ]


class TRUSTEE_W(ctypes.Structure):
    _fields_ = [
        ("pMultipleTrustee", ctypes.c_void_p),
        ("MultipleTrusteeOperation", W32_DWORD),
        ("TrusteeForm", W32_DWORD),
        ("TrusteeType", W32_DWORD),
        ("ptstrName", ctypes.c_void_p),
    ]


class EXPLICIT_ACCESS_W(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", W32_DWORD),
        ("grfAccessMode", W32_DWORD),
        ("grfInheritance", W32_DWORD),
        ("Trustee", TRUSTEE_W),
    ]


class LARGE_INTEGER(ctypes.Union):
    _fields_ = [("QuadPart", ctypes.c_int64)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", LARGE_INTEGER),
        ("PerJobUserTimeLimit", LARGE_INTEGER),
        ("LimitFlags", W32_DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", W32_DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", W32_DWORD),
        ("SchedulingClass", W32_DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class Win32Apis:
    def __init__(self) -> None:
        self.userenv = ctypes.WinDLL("userenv", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        self.userenv.CreateAppContainerProfile.argtypes = [
            W32_LPCWSTR,
            W32_LPCWSTR,
            W32_LPCWSTR,
            ctypes.POINTER(SID_AND_ATTRIBUTES),
            W32_DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.userenv.CreateAppContainerProfile.restype = ctypes.c_int32
        self.userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [W32_LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        self.userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_int32
        self.userenv.DeleteAppContainerProfile.argtypes = [W32_LPCWSTR]
        self.userenv.DeleteAppContainerProfile.restype = ctypes.c_int32

        self.advapi32.FreeSid.argtypes = [ctypes.c_void_p]
        self.advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.advapi32.EqualSid.restype = W32_BOOL
        self.advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(W32_LPCWSTR)]
        self.advapi32.ConvertSidToStringSidW.restype = W32_BOOL
        self.advapi32.GetNamedSecurityInfoW.argtypes = [
            W32_LPCWSTR,
            W32_DWORD,
            W32_DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.advapi32.GetNamedSecurityInfoW.restype = W32_DWORD
        self.advapi32.SetEntriesInAclW.argtypes = [W32_DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        self.advapi32.SetEntriesInAclW.restype = W32_DWORD
        self.advapi32.SetNamedSecurityInfoW.argtypes = [
            W32_LPCWSTR,
            W32_DWORD,
            W32_DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.advapi32.SetNamedSecurityInfoW.restype = W32_DWORD

        self.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel32.CloseHandle.argtypes = [W32_HANDLE]
        self.kernel32.CloseHandle.restype = W32_BOOL
        self.kernel32.CreateFileW.argtypes = [
            W32_LPCWSTR,
            W32_DWORD,
            W32_DWORD,
            ctypes.POINTER(SECURITY_ATTRIBUTES),
            W32_DWORD,
            W32_DWORD,
            W32_HANDLE,
        ]
        self.kernel32.CreateFileW.restype = W32_HANDLE
        self.kernel32.InitializeProcThreadAttributeList.argtypes = [
            ctypes.c_void_p,
            W32_DWORD,
            W32_DWORD,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.kernel32.InitializeProcThreadAttributeList.restype = W32_BOOL
        self.kernel32.UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p,
            W32_DWORD,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.kernel32.UpdateProcThreadAttribute.restype = W32_BOOL
        self.kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        self.kernel32.CreateProcessW.argtypes = [
            W32_LPCWSTR,
            W32_LPCWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            W32_BOOL,
            W32_DWORD,
            ctypes.c_void_p,
            W32_LPCWSTR,
            ctypes.POINTER(STARTUPINFOEXW),
            ctypes.POINTER(PROCESS_INFORMATION),
        ]
        self.kernel32.CreateProcessW.restype = W32_BOOL
        self.kernel32.WaitForSingleObject.argtypes = [W32_HANDLE, W32_DWORD]
        self.kernel32.WaitForSingleObject.restype = W32_DWORD
        self.kernel32.GetExitCodeProcess.argtypes = [W32_HANDLE, ctypes.POINTER(W32_DWORD)]
        self.kernel32.GetExitCodeProcess.restype = W32_BOOL
        self.kernel32.ResumeThread.argtypes = [W32_HANDLE]
        self.kernel32.ResumeThread.restype = W32_DWORD
        self.kernel32.TerminateProcess.argtypes = [W32_HANDLE, W32_DWORD]
        self.kernel32.TerminateProcess.restype = W32_BOOL
        self.kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, W32_LPCWSTR]
        self.kernel32.CreateJobObjectW.restype = W32_HANDLE
        self.kernel32.SetInformationJobObject.argtypes = [W32_HANDLE, ctypes.c_int, ctypes.c_void_p, W32_DWORD]
        self.kernel32.SetInformationJobObject.restype = W32_BOOL
        self.kernel32.AssignProcessToJobObject.argtypes = [W32_HANDLE, W32_HANDLE]
        self.kernel32.AssignProcessToJobObject.restype = W32_BOOL
        self.kernel32.TerminateJobObject.argtypes = [W32_HANDLE, W32_DWORD]
        self.kernel32.TerminateJobObject.restype = W32_BOOL


_WIN32_APIS: Win32Apis | None = None

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 4
TRUSTEE_IS_SID = 0
TRUSTEE_IS_UNKNOWN = 0
NO_MULTIPLE_TRUSTEE = 0
GRANT_ACCESS = 1
DENY_ACCESS = 3
REVOKE_ACCESS = 4
ACL_INHERIT_ALL = 3

FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_EXECUTE = 0x0020
FILE_DELETE_CHILD = 0x0040
FILE_READ_ATTRIBUTES = 0x0080
FILE_WRITE_ATTRIBUTES = 0x0100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
SYNCHRONIZE = 0x00100000
FILE_GENERIC_READ = READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE
FILE_GENERIC_WRITE = READ_CONTROL | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_APPEND_DATA | SYNCHRONIZE
FILE_GENERIC_EXECUTE = READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE
APPCONTAINER_READ_EXECUTE = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
APPCONTAINER_OUTPUT_ACCESS = APPCONTAINER_READ_EXECUTE | FILE_GENERIC_WRITE | FILE_DELETE_CHILD | DELETE
APPCONTAINER_WRITE_DENY = FILE_GENERIC_WRITE | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
STARTF_USESTDHANDLES = 0x00000100
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x00000102
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
ERROR_ALREADY_EXISTS_HRESULT = 0x800700B7
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def win32_api() -> Win32Apis:
    global _WIN32_APIS
    if os.name != "nt":
        raise RunnerFailure(ERR_UNAVAILABLE, "platform", "the Windows AppContainer backend requires Windows")
    if _WIN32_APIS is None:
        try:
            _WIN32_APIS = Win32Apis()
        except (AttributeError, OSError) as error:
            raise RunnerFailure(
                ERR_UNAVAILABLE,
                "windows.appcontainer.api",
                f"the Windows AppContainer API is unavailable: {error}",
            ) from error
    return _WIN32_APIS


def win32_error_text(error: int) -> str:
    try:
        return ctypes.FormatError(error).strip()
    except (AttributeError, ValueError):
        return f"Windows error {error}"


def win32_failure(field: str, message: str, error: int) -> RunnerFailure:
    return RunnerFailure(ERR_BACKEND, field, f"{message}: {win32_error_text(error)} ({error})")


class AppContainerProfile:
    def __init__(self, api: Win32Apis, name: str, sid: ctypes.c_void_p):
        self.api = api
        self.name = name
        self.sid = sid
        self.closed = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        errors = []
        hr = self.api.userenv.DeleteAppContainerProfile(self.name)
        if hr < 0:
            errors.append(f"DeleteAppContainerProfile returned 0x{hr & 0xFFFFFFFF:08x}")
        if self.sid.value:
            self.api.advapi32.FreeSid(self.sid)
            self.sid.value = None
        if errors:
            raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.profile.delete", "; ".join(errors))


def create_appcontainer_profile() -> AppContainerProfile:
    api = win32_api()
    name = "ord-m7-" + uuid.uuid4().hex
    created_sid = ctypes.c_void_p()
    hr = api.userenv.CreateAppContainerProfile(name, name, "Ordinality M7 offline isolation", None, 0, ctypes.byref(created_sid))
    hr_unsigned = hr & 0xFFFFFFFF
    if hr < 0 and hr_unsigned != ERROR_ALREADY_EXISTS_HRESULT:
        raise RunnerFailure(
            ERR_UNAVAILABLE,
            "windows.appcontainer.profile",
            f"CreateAppContainerProfile failed with HRESULT 0x{hr_unsigned:08x}",
        )

    derived_sid = ctypes.c_void_p()
    derive_hr = api.userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(derived_sid))
    if derive_hr < 0:
        if created_sid.value:
            api.advapi32.FreeSid(created_sid)
        api.userenv.DeleteAppContainerProfile(name)
        raise RunnerFailure(
            ERR_BACKEND,
            "windows.appcontainer.profile",
            f"DeriveAppContainerSidFromAppContainerName failed with HRESULT 0x{derive_hr & 0xFFFFFFFF:08x}",
        )
    sid = created_sid if created_sid.value else derived_sid
    if created_sid.value and derived_sid.value:
        api.advapi32.FreeSid(derived_sid)
    if not sid.value:
        api.userenv.DeleteAppContainerProfile(name)
        raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.profile", "the AppContainer SID is empty")
    return AppContainerProfile(api, name, sid)


def appcontainer_sid_string(api: Win32Apis, sid: ctypes.c_void_p) -> str:
    value = W32_LPCWSTR()
    if not api.advapi32.ConvertSidToStringSidW(sid, ctypes.byref(value)):
        return "<unavailable>"
    try:
        return value.value or "<unavailable>"
    finally:
        api.kernel32.LocalFree(ctypes.cast(value, ctypes.c_void_p))


def set_acl_entry(path: Path, sid: ctypes.c_void_p, mode: int, mask: int, inheritance: int) -> None:
    api = win32_api()
    old_dacl = ctypes.c_void_p()
    security_descriptor = ctypes.c_void_p()
    new_dacl = ctypes.c_void_p()
    path_text = str(path)
    rc = api.advapi32.GetNamedSecurityInfoW(
        path_text,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        None,
        None,
        ctypes.byref(old_dacl),
        None,
        ctypes.byref(security_descriptor),
    )
    if rc:
        raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl", f"GetNamedSecurityInfo failed for {path}: {win32_error_text(rc)} ({rc})")
    try:
        trustee = TRUSTEE_W(None, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, sid)
        entry = EXPLICIT_ACCESS_W(mask, mode, inheritance, trustee)
        rc = api.advapi32.SetEntriesInAclW(1, ctypes.byref(entry), old_dacl, ctypes.byref(new_dacl))
        if rc:
            raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl", f"SetEntriesInAcl failed for {path}: {win32_error_text(rc)} ({rc})")
        try:
            rc = api.advapi32.SetNamedSecurityInfoW(
                path_text,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                new_dacl,
                None,
            )
            if rc:
                raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl", f"SetNamedSecurityInfo failed for {path}: {win32_error_text(rc)} ({rc})")
        finally:
            if new_dacl.value:
                api.kernel32.LocalFree(new_dacl)
    finally:
        if security_descriptor.value:
            api.kernel32.LocalFree(security_descriptor)


def strip_acl_sid_entries(path: Path, sid: ctypes.c_void_p) -> None:
    """Remove every ACE for sid, including inherited copies left in a tree."""
    api = win32_api()
    old_dacl = ctypes.c_void_p()
    security_descriptor = ctypes.c_void_p()
    rc = api.advapi32.GetNamedSecurityInfoW(
        str(path),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        None,
        None,
        ctypes.byref(old_dacl),
        None,
        ctypes.byref(security_descriptor),
    )
    if rc:
        raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", f"GetNamedSecurityInfo failed for {path}: {win32_error_text(rc)} ({rc})")
    try:
        if not old_dacl.value:
            return
        acl_address = int(old_dacl.value)
        acl_size = int(ctypes.c_uint16.from_address(acl_address + 2).value)
        ace_count = int(ctypes.c_uint16.from_address(acl_address + 4).value)
        if acl_size < 8:
            raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", f"invalid DACL size for {path}")
        rewritten = ctypes.create_string_buffer(acl_size)
        ctypes.memmove(rewritten, acl_address, 8)
        rewritten_size = 8
        rewritten_count = 0
        offset = 8
        for _ in range(ace_count):
            if offset + 4 > acl_size:
                raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", f"truncated DACL for {path}")
            ace_type = int(ctypes.c_ubyte.from_address(acl_address + offset).value)
            ace_size = int(ctypes.c_uint16.from_address(acl_address + offset + 2).value)
            if ace_size < 4 or offset + ace_size > acl_size:
                raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", f"invalid ACE size for {path}")
            remove = False
            if ace_type in {0, 1} and ace_size >= 8:
                ace_sid = ctypes.c_void_p(acl_address + offset + 8)
                remove = bool(api.advapi32.EqualSid(sid, ace_sid))
            if not remove:
                ctypes.memmove(ctypes.addressof(rewritten) + rewritten_size, acl_address + offset, ace_size)
                rewritten_size += ace_size
                rewritten_count += 1
            offset += ace_size
        struct.pack_into("<H", rewritten, 2, rewritten_size)
        struct.pack_into("<H", rewritten, 4, rewritten_count)
        rc = api.advapi32.SetNamedSecurityInfoW(
            str(path),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            rewritten,
            None,
        )
        if rc:
            raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", f"SetNamedSecurityInfo failed for {path}: {win32_error_text(rc)} ({rc})")
    finally:
        if security_descriptor.value:
            api.kernel32.LocalFree(security_descriptor)


def tree_paths(root: Path) -> list[Path]:
    paths = [root]
    for base, dirs, files in os.walk(root):
        base_path = Path(base)
        paths.extend(base_path / name for name in dirs)
        paths.extend(base_path / name for name in files)
    return paths


def grant_appcontainer_acls(input_root: Path, output_root: Path, sid: ctypes.c_void_p) -> None:
    for path in tree_paths(input_root):
        set_acl_entry(path, sid, DENY_ACCESS, APPCONTAINER_WRITE_DENY, 0)
        set_acl_entry(path, sid, GRANT_ACCESS, APPCONTAINER_READ_EXECUTE, 0)
    for path in tree_paths(output_root):
        inheritance = ACL_INHERIT_ALL if path.is_dir() else 0
        set_acl_entry(path, sid, GRANT_ACCESS, APPCONTAINER_OUTPUT_ACCESS, inheritance)


def revoke_appcontainer_acls(input_root: Path, output_root: Path, sid: ctypes.c_void_p) -> None:
    errors = []
    for root in (input_root, output_root):
        if not root.exists():
            continue
        for path in reversed(tree_paths(root)):
            try:
                strip_acl_sid_entries(path, sid)
            except RunnerFailure as error:
                errors.append(error.message)
    if errors:
        raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.acl.cleanup", "; ".join(errors[:4]))


class AppContainerIsolation:
    def __init__(self, input_root: Path, output_root: Path):
        self.input_root = input_root
        self.output_root = output_root
        self.profile: AppContainerProfile | None = None

    def __enter__(self) -> "AppContainerIsolation":
        self.profile = create_appcontainer_profile()
        try:
            grant_appcontainer_acls(self.input_root, self.output_root, self.profile.sid)
        except Exception:
            self.profile.close()
            self.profile = None
            raise
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        errors = []
        if self.profile is not None:
            try:
                revoke_appcontainer_acls(self.input_root, self.output_root, self.profile.sid)
            except RunnerFailure as error:
                errors.append(error.message)
            try:
                self.profile.close()
            except RunnerFailure as error:
                errors.append(error.message)
            self.profile = None
        if errors:
            raise RunnerFailure(ERR_BACKEND, "windows.appcontainer.cleanup", "; ".join(errors))


def open_inheritable_file(api: Win32Apis, path: str, access: int, creation: int) -> int:
    security = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
    handle = api.kernel32.CreateFileW(
        path,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ctypes.byref(security),
        creation,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise win32_failure("windows.appcontainer.stdout", f"CreateFile failed for {path}", ctypes.get_last_error())
    return int(handle)


def close_kernel_handle(api: Win32Apis, handle: int | None) -> None:
    if handle and handle != INVALID_HANDLE_VALUE:
        api.kernel32.CloseHandle(handle)


def terminate_suspended_process(api: Win32Apis, process: int | None) -> None:
    if process:
        api.kernel32.TerminateProcess(process, 2)
        api.kernel32.WaitForSingleObject(process, 2000)


def launch_appcontainer_process(
    profile: AppContainerProfile,
    executable: str,
    arguments: list[str],
    cwd: str,
    stdout_path: Path,
    stderr_path: Path,
    timeout: int,
) -> int:
    api = profile.api
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    std_in = None
    std_out = None
    std_err = None
    process = None
    thread = None
    job = None
    attribute_buffer = None
    attribute_ready = False
    try:
        std_in = open_inheritable_file(api, "NUL", GENERIC_READ, OPEN_EXISTING)
        std_out = open_inheritable_file(api, str(stdout_path), GENERIC_WRITE, CREATE_ALWAYS)
        std_err = open_inheritable_file(api, str(stderr_path), GENERIC_WRITE, CREATE_ALWAYS)

        attribute_size = ctypes.c_size_t()
        api.kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(attribute_size))
        if not attribute_size.value:
            raise win32_failure("windows.appcontainer.attributes", "InitializeProcThreadAttributeList did not return a size", ctypes.get_last_error())
        attribute_buffer = ctypes.create_string_buffer(attribute_size.value)
        if not api.kernel32.InitializeProcThreadAttributeList(attribute_buffer, 2, 0, ctypes.byref(attribute_size)):
            raise win32_failure("windows.appcontainer.attributes", "InitializeProcThreadAttributeList failed", ctypes.get_last_error())
        attribute_ready = True
        capabilities = SECURITY_CAPABILITIES(profile.sid, None, 0, 0)
        if not api.kernel32.UpdateProcThreadAttribute(
            ctypes.addressof(attribute_buffer),
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(capabilities),
            ctypes.sizeof(capabilities),
            None,
            None,
        ):
            raise win32_failure("windows.appcontainer.attributes", "UpdateProcThreadAttribute failed for zero network capabilities", ctypes.get_last_error())
        handle_array = (W32_HANDLE * 3)(std_in, std_out, std_err)
        if not api.kernel32.UpdateProcThreadAttribute(
            ctypes.addressof(attribute_buffer),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            ctypes.cast(handle_array, ctypes.c_void_p),
            ctypes.sizeof(handle_array),
            None,
            None,
        ):
            raise win32_failure("windows.appcontainer.attributes", "UpdateProcThreadAttribute failed for the handle list", ctypes.get_last_error())

        startup = STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        startup.StartupInfo.hStdInput = std_in
        startup.StartupInfo.hStdOutput = std_out
        startup.StartupInfo.hStdError = std_err
        startup.lpAttributeList = ctypes.addressof(attribute_buffer)
        process_info = PROCESS_INFORMATION()
        argv = [str(executable), *[str(argument) for argument in arguments]]
        command_line = subprocess.list2cmdline(argv)
        command_buffer = ctypes.create_unicode_buffer(command_line)
        if not api.kernel32.CreateProcessW(
            str(executable),
            command_buffer,
            None,
            None,
            True,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
            None,
            cwd,
            ctypes.byref(startup),
            ctypes.byref(process_info),
        ):
            raise win32_failure("windows.appcontainer.create", f"CreateProcess failed for {executable}", ctypes.get_last_error())
        process = int(process_info.hProcess)
        thread = int(process_info.hThread)

        job = api.kernel32.CreateJobObjectW(None, None)
        if not job or job == INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            terminate_suspended_process(api, process)
            raise win32_failure("windows.appcontainer.job", "CreateJobObject failed", error)
        job_info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        job_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not api.kernel32.SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(job_info),
            ctypes.sizeof(job_info),
        ):
            error = ctypes.get_last_error()
            terminate_suspended_process(api, process)
            raise win32_failure("windows.appcontainer.job", "SetInformationJobObject failed", error)
        if not api.kernel32.AssignProcessToJobObject(job, process):
            error = ctypes.get_last_error()
            terminate_suspended_process(api, process)
            raise win32_failure("windows.appcontainer.job", "AssignProcessToJobObject failed", error)
        if api.kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            error = ctypes.get_last_error()
            terminate_suspended_process(api, process)
            raise win32_failure("windows.appcontainer.create", "ResumeThread failed", error)

        wait_result = api.kernel32.WaitForSingleObject(process, max(1, int(timeout * 1000)))
        if wait_result == WAIT_TIMEOUT:
            api.kernel32.TerminateJobObject(job, 2)
            api.kernel32.WaitForSingleObject(process, 2000)
            raise RunnerFailure(ERR_TIMEOUT, "windows.appcontainer.timeout", f"the AppContainer process did not finish within {timeout}s")
        if wait_result != WAIT_OBJECT_0:
            raise win32_failure("windows.appcontainer.wait", "WaitForSingleObject failed", ctypes.get_last_error())
        exit_code = W32_DWORD()
        if not api.kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code)):
            raise win32_failure("windows.appcontainer.wait", "GetExitCodeProcess failed", ctypes.get_last_error())
        return int(exit_code.value)
    finally:
        close_kernel_handle(api, thread)
        close_kernel_handle(api, process)
        close_kernel_handle(api, job)
        close_kernel_handle(api, std_in)
        close_kernel_handle(api, std_out)
        close_kernel_handle(api, std_err)
        if attribute_ready and attribute_buffer is not None:
            api.kernel32.DeleteProcThreadAttributeList(ctypes.addressof(attribute_buffer))


def prepare_appcontainer_stage(
    command: list[str] | None,
    endpoint: HarnessEndpoint | None,
    mode: str,
    probe_job: bool,
    skip_preflight: bool = False,
) -> tuple[tempfile.TemporaryDirectory[str], Path, Path, Path, dict[str, Any]]:
    stage = tempfile.TemporaryDirectory(prefix="ord m7 appcontainer ")
    root = Path(stage.name)
    input_host = root / "input"
    output_host = root / "output"
    runner_host = input_host / "runner"
    work_host = input_host / "work"
    bin_host = input_host / "bin"
    for directory in (runner_host, work_host, bin_host, output_host):
        directory.mkdir(parents=True, exist_ok=True)

    copied = {"bytes": 0, "files": 0}
    executable = ""
    arguments: list[str] = []
    if not probe_job:
        assert command is not None
        cwd = Path.cwd().resolve()
        copied = copy_readonly_worktree(cwd, work_host)
        executable_path = resolve_windows_executable(command[0], cwd)
        system_executable = windows_system_executable(executable_path)
        if system_executable:
            executable = system_executable
        else:
            target = bin_host / executable_path.name
            shutil.copyfile(executable_path, target)
            executable = str(target.resolve())
        arguments = [translate_windows_argument(str(arg), cwd) for arg in command[1:]]

    input_text = str(input_host.resolve())
    output_text = str(output_host.resolve())
    job = {
        "schema": SCHEMA,
        "mode": mode,
        "input_root": input_text,
        "output_root": output_text,
        "executable": executable,
        "arguments": arguments,
        "cwd": str(work_host.resolve()),
        "endpoint": endpoint.job_payload() if endpoint is not None else None,
        "copied_input": copied,
    }
    job_path = runner_host / "job.json"
    if probe_job or not skip_preflight:
        for name, text in (
            ("appcontainer-probe.ps1", APPCONTAINER_PROBE_PS1),
            ("appcontainer-network-probe.ps1", APPCONTAINER_NETWORK_PROBE_PS1),
        ):
            (runner_host / name).write_text(text, encoding="utf-8", newline="\n")
        job_path.write_text(json.dumps(job, separators=(",", ":")), encoding="utf-8", newline="\n")

    for path in input_host.rglob("*"):
        if path.is_dir():
            os.chmod(path, 0o555)
        else:
            os.chmod(path, 0o444)
    os.chmod(input_host, 0o555)
    return stage, input_host, output_host, job_path, job


def appcontainer_probe_token(endpoint: HarnessEndpoint, actor: str, kind: str) -> str:
    return f"{endpoint.token}:{actor}:{kind}"


def extract_probe_payload(stdout: bytes) -> dict[str, Any]:
    decoded = decode_redirected_output(stdout)
    for line in reversed([line for line in decoded.splitlines() if line.strip()]):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def validate_appcontainer_probe(payload: dict[str, Any], stdout: bytes, endpoint: HarnessEndpoint, exit_code: int) -> dict[str, bool]:
    del stdout
    direct_tcp_primary = payload.get("tcp_primary_connected") is False and not endpoint.saw_tcp(
        appcontainer_probe_token(endpoint, "direct", "tcp-primary")
    )
    direct_udp_primary = not endpoint.saw_udp(appcontainer_probe_token(endpoint, "direct", "udp-primary"))
    direct_tcp_loopback = payload.get("tcp_loopback_connected") is False and not endpoint.saw_tcp(
        appcontainer_probe_token(endpoint, "direct", "tcp-loopback")
    )
    direct_udp_loopback = not endpoint.saw_udp(appcontainer_probe_token(endpoint, "direct", "udp-loopback"))
    descendant_tcp_primary = payload.get("descendant_tcp_primary_connected") is False and not endpoint.saw_tcp(
        appcontainer_probe_token(endpoint, "descendant", "tcp-primary")
    )
    descendant_udp_primary = not endpoint.saw_udp(appcontainer_probe_token(endpoint, "descendant", "udp-primary"))
    descendant_tcp_loopback = payload.get("descendant_tcp_loopback_connected") is False and not endpoint.saw_tcp(
        appcontainer_probe_token(endpoint, "descendant", "tcp-loopback")
    )
    descendant_udp_loopback = not endpoint.saw_udp(appcontainer_probe_token(endpoint, "descendant", "udp-loopback"))
    child_network_denied = direct_tcp_primary and direct_udp_primary
    loopback_network_denied = direct_tcp_loopback and direct_udp_loopback
    descendant_network_denied = (
        payload.get("descendant_payload_present") is True
        and descendant_tcp_primary
        and descendant_udp_primary
        and descendant_tcp_loopback
        and descendant_udp_loopback
    )
    checks = {
        "endpoint_reachable_outside": endpoint.appcontainer_controls_ready(),
        "endpoint_unreachable_inside": child_network_denied and loopback_network_denied and descendant_network_denied,
        "child_network_denied": child_network_denied,
        "loopback_network_denied": loopback_network_denied,
        "descendant_network_denied": descendant_network_denied,
        "descendant_zero_network_inherited": descendant_network_denied,
        "child_tcp_primary_denied": direct_tcp_primary,
        "child_udp_primary_denied": direct_udp_primary,
        "child_tcp_loopback_denied": direct_tcp_loopback,
        "child_udp_loopback_denied": direct_udp_loopback,
        "descendant_tcp_primary_denied": descendant_tcp_primary,
        "descendant_udp_primary_denied": descendant_udp_primary,
        "descendant_tcp_loopback_denied": descendant_tcp_loopback,
        "descendant_udp_loopback_denied": descendant_udp_loopback,
        "read_only_inputs": payload.get("input_read_only") is True,
        "output_writable": payload.get("output_writable") is True,
        "spaced_paths": payload.get("spaced_input_path") is True and payload.get("spaced_job_path") is True,
        "argument_fidelity": payload.get("args") == PROBE_ARGS,
        "exit_propagation": exit_code == PROBE_EXIT,
        "stdout_propagation": bool(payload),
    }
    return checks


def windows_powershell_path() -> str:
    path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not path.is_file():
        raise RunnerFailure(ERR_UNAVAILABLE, "windows.appcontainer.powershell", f"Windows PowerShell is unavailable: {path}")
    return str(path.resolve())


def current_host_identity() -> str:
    hostname = socket.gethostname().strip().lower()
    return f"{sys.platform}|{hostname}"


def write_probe_receipt(
    receipt_path: Path,
    payload: dict[str, Any],
    nonce: str | None = None,
    ttl_seconds: int = DEFAULT_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    if payload.get("ok") is not True:
        raise RunnerFailure(ERR_PROBE, "probe.receipt_out", "cannot write a probe receipt for a failed probe")
    checks = payload.get("checks")
    if not isinstance(checks, dict) or not checks or not all(value is True for value in checks.values()):
        raise RunnerFailure(ERR_PROBE, "probe.receipt_out", "cannot write a probe receipt without passing checks")
    if ttl_seconds <= 0 or ttl_seconds > MAX_RECEIPT_TTL_SECONDS:
        raise RunnerFailure(ERR_USAGE, "probe.receipt_out", f"receipt TTL must be between 1 and {MAX_RECEIPT_TTL_SECONDS}s")
    if receipt_path.exists() and is_junction_or_symlink(receipt_path):
        raise RunnerFailure(ERR_INPUT, "probe.receipt_out", f"receipt path must not be a link: {receipt_path}")
    resolved_nonce = (nonce or os.environ.get(RECEIPT_NONCE_ENV) or "").strip() or uuid.uuid4().hex
    now = time.time()
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "ok": True,
        "platform": str(payload.get("platform") or sys.platform),
        "backend": str(payload.get("backend") or ""),
        "host_identity": current_host_identity(),
        "nonce": resolved_nonce,
        "created_at": now,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "ttl_seconds": int(ttl_seconds),
        "checks": dict(checks),
    }
    try:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = receipt_path.parent / f".{receipt_path.name}.{uuid.uuid4().hex}.tmp"
        temp_path.write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        os.replace(temp_path, receipt_path)
    except OSError as error:
        raise RunnerFailure(ERR_INPUT, "probe.receipt_out", f"could not write probe receipt: {error}") from error
    return receipt


def validate_probe_receipt(
    receipt_path: Path,
    expected_backend: str,
    expected_nonce: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    if is_junction_or_symlink(receipt_path) or not receipt_path.is_file():
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt is missing or not a regular file: {receipt_path}")
    try:
        size = receipt_path.stat().st_size
        if size <= 0 or size > MAX_RECEIPT_BYTES:
            raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt has invalid size: {size}")
        raw = receipt_path.read_text(encoding="utf-8")
    except OSError as error:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt could not be read: {error}") from error
    try:
        receipt = json.loads(raw)
    except json.JSONDecodeError as error:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt is not valid JSON: {error}") from error
    if not isinstance(receipt, dict):
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt must be a JSON object")
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"unexpected probe receipt schema: {receipt.get('schema')}")
    if receipt.get("ok") is not True:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt does not record a passing probe")
    if receipt.get("platform") != sys.platform:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt platform mismatch: {receipt.get('platform')}")
    if receipt.get("backend") != expected_backend:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt backend mismatch: {receipt.get('backend')}")
    if receipt.get("host_identity") != current_host_identity():
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt host identity does not match this host")
    receipt_nonce = receipt.get("nonce")
    if not isinstance(receipt_nonce, str) or not receipt_nonce.strip():
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt is missing a valid process-tree nonce")
    required_nonce = (expected_nonce if expected_nonce is not None else os.environ.get(RECEIPT_NONCE_ENV, "")).strip()
    if not required_nonce or receipt_nonce != required_nonce:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt nonce does not match the active process tree")
    checks = receipt.get("checks")
    if not isinstance(checks, dict) or not checks or not all(value is True for value in checks.values()):
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt checks are incomplete or failed")
    created_at = receipt.get("created_at")
    ttl_seconds = receipt.get("ttl_seconds")
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt created_at timestamp is invalid")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt ttl_seconds is invalid")
    if ttl_seconds <= 0 or ttl_seconds > MAX_RECEIPT_TTL_SECONDS:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", f"probe receipt ttl_seconds is out of bounds: {ttl_seconds}")
    current_time = time.time() if now is None else now
    if created_at > current_time + MAX_RECEIPT_FUTURE_SKEW_SECONDS:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt timestamp is in the future")
    if current_time - created_at > ttl_seconds:
        raise RunnerFailure(ERR_PROBE, "run.probe_receipt", "probe receipt has expired")
    return receipt


def resolve_appcontainer_probe_receipt() -> dict[str, Any] | None:
    raw_path = os.environ.get(RECEIPT_ENV, "").strip()
    if not raw_path:
        return None
    return validate_probe_receipt(Path(raw_path), expected_backend="windows-appcontainer")


def run_appcontainer_job(
    command: list[str] | None,
    endpoint: HarnessEndpoint | None,
    timeout: int,
    probe_job: bool,
    probe_receipt: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, bytes, str]:
    mode = "probe" if probe_job else "run"
    validated_receipt = None
    if not probe_job:
        validated_receipt = probe_receipt if probe_receipt is not None else resolve_appcontainer_probe_receipt()
    skip_preflight = (not probe_job) and (validated_receipt is not None)
    if not skip_preflight and endpoint is None:
        raise RunnerFailure(ERR_PROBE, "windows.appcontainer.endpoint", "preflight probe requires a harness endpoint")
    stage, input_host, output_host, job_path, job = prepare_appcontainer_stage(
        command,
        endpoint,
        mode,
        probe_job,
        skip_preflight=skip_preflight,
    )
    with stage:
        deadline = time.monotonic() + timeout
        with AppContainerIsolation(input_host, output_host) as isolation:
            assert isolation.profile is not None
            if skip_preflight:
                assert validated_receipt is not None
                result: dict[str, Any] = {
                    "schema": GUEST_SCHEMA,
                    "ok": True,
                    "mode": mode,
                    "isolation": {
                        "probe_receipt_verified": True,
                        "receipt_nonce": validated_receipt["nonce"],
                        "checks": dict(validated_receipt["checks"]),
                    },
                    "child": {},
                    "error": None,
                }
            else:
                assert endpoint is not None
                powershell = windows_powershell_path()
                probe_stdout_path = output_host / "preflight.stdout"
                probe_stderr_path = output_host / "preflight.stderr"
                probe_arguments = [
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str((input_host / "runner" / "appcontainer-probe.ps1").resolve()),
                    "-JobPath",
                    str(job_path.resolve()),
                    *PROBE_ARGS,
                ]
                probe_timeout = max(1, min(timeout, 30))
                probe_exit = launch_appcontainer_process(
                    isolation.profile,
                    powershell,
                    probe_arguments,
                    job["cwd"],
                    probe_stdout_path,
                    probe_stderr_path,
                    probe_timeout,
                )
                probe_stdout = probe_stdout_path.read_bytes() if probe_stdout_path.is_file() else b""
                probe_stderr = probe_stderr_path.read_bytes() if probe_stderr_path.is_file() else b""
                payload = extract_probe_payload(probe_stdout)
                checks = validate_appcontainer_probe(payload, probe_stdout, endpoint, probe_exit)
                isolation_payload: dict[str, Any] = dict(payload)
                isolation_payload["checks"] = checks
                result = {
                    "schema": GUEST_SCHEMA,
                    "ok": all(checks.values()),
                    "mode": mode,
                    "isolation": isolation_payload,
                    "child": {},
                    "error": None if all(checks.values()) else "ERR_M7_OFFLINE_PROBE",
                }
                if probe_job:
                    result["child"] = {"exit_code": probe_exit, "executable": powershell}
                    return result, probe_stdout, probe_stderr, "windows-appcontainer"
                if not result["ok"]:
                    isolation_payload["probe_exit_code"] = probe_exit
                    result["child"] = {"exit_code": 2, "executable": job["executable"]}
                    return result, b"", probe_stderr, "windows-appcontainer"

            remaining = int(deadline - time.monotonic())
            if remaining <= 0:
                raise RunnerFailure(ERR_TIMEOUT, "windows.appcontainer.timeout", f"the AppContainer job did not finish within {timeout}s")
            child_stdout_path = output_host / "child.stdout"
            child_stderr_path = output_host / "child.stderr"
            child_exit = launch_appcontainer_process(
                isolation.profile,
                job["executable"],
                job["arguments"],
                job["cwd"],
                child_stdout_path,
                child_stderr_path,
                remaining,
            )
            stdout = child_stdout_path.read_bytes() if child_stdout_path.is_file() else b""
            stderr = child_stderr_path.read_bytes() if child_stderr_path.is_file() else b""
            result["child"] = {"exit_code": child_exit, "executable": job["executable"]}
            return result, stdout, stderr, "windows-appcontainer"


def is_junction_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(path))


def copy_readonly_worktree(source: Path, target: Path) -> dict[str, int]:
    if not source.is_dir():
        raise RunnerFailure(ERR_INPUT, "run.cwd", f"working directory does not exist: {source}")
    total = 0
    count = 0
    for root, dirs, files in os.walk(source):
        root_path = Path(root)
        relative = root_path.relative_to(source)
        destination_root = target / relative
        destination_root.mkdir(parents=True, exist_ok=True)
        for name in list(dirs):
            path = root_path / name
            if is_junction_or_symlink(path):
                raise RunnerFailure(ERR_INPUT, "run.cwd", f"links are not accepted in read-only inputs: {path}")
        for name in files:
            source_file = root_path / name
            if is_junction_or_symlink(source_file) or not source_file.is_file():
                raise RunnerFailure(ERR_INPUT, "run.cwd", f"only regular files are accepted in read-only inputs: {source_file}")
            size = source_file.stat().st_size
            total += size
            count += 1
            if total > MAX_COPY_BYTES or count > MAX_COPY_FILES:
                raise RunnerFailure(
                    ERR_INPUT,
                    "run.cwd",
                    "working directory exceeds the runner input cap",
                    f"caps are {MAX_COPY_FILES} files and {MAX_COPY_BYTES} bytes",
                )
            destination = destination_root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source_file, destination)
    for root, dirs, files in os.walk(target):
        for name in dirs:
            os.chmod(Path(root) / name, 0o555)
        for name in files:
            os.chmod(Path(root) / name, 0o444)
    os.chmod(target, 0o555)
    return {"bytes": total, "files": count}


def resolve_windows_executable(raw: str, cwd: Path) -> Path:
    has_separator = "/" in raw or "\\" in raw
    if has_separator or re.match(r"^[A-Za-z]:", raw):
        path = Path(raw)
        if not path.is_absolute():
            path = cwd / path
    else:
        found = shutil.which(raw)
        if not found:
            raise RunnerFailure(ERR_INPUT, "run.executable", f"executable was not found on PATH: {raw}")
        path = Path(found)
    path = path.resolve()
    if not path.is_file():
        raise RunnerFailure(ERR_INPUT, "run.executable", f"executable does not exist: {path}")
    return path


def canonicalize_windows_path(raw: str) -> str:
    resolved = os.path.realpath(raw) if os.name == "nt" else ntpath.abspath(raw)
    if resolved.startswith("\\\\?\\UNC\\"):
        resolved = "\\\\" + resolved[8:]
    elif resolved.startswith("\\\\?\\") and re.match(r"^[A-Za-z]:[\\/]", resolved[4:]):
        resolved = resolved[4:]
    return ntpath.normcase(ntpath.normpath(resolved))


def translate_windows_argument(argument: str, cwd: Path | str) -> str:
    if not re.match(r"^[A-Za-z]:[\\/]", argument) and not argument.startswith(("\\\\", "//")):
        return argument
    normalized_arg = canonicalize_windows_path(argument)
    normalized_cwd = canonicalize_windows_path(str(cwd))
    try:
        relative = ntpath.relpath(normalized_arg, normalized_cwd)
    except ValueError as error:
        raise RunnerFailure(ERR_INPUT, "run.arguments", f"path argument uses a different drive: {argument}") from error
    if relative == ".":
        return "."
    if relative.startswith(".." + ntpath.sep) or relative == "..":
        raise RunnerFailure(
            ERR_INPUT,
            "run.arguments",
            f"path argument is outside the staged working directory: {argument}",
        )
    return relative.replace("/", "\\")


def windows_system_executable(path: Path) -> str | None:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
    try:
        relative = path.resolve().relative_to(system_root)
    except ValueError:
        return None
    return str(system_root / relative).replace("/", "\\")


def build_wsb_config(input_host: Path, output_host: Path) -> str:
    command = (
        "powershell.exe -ExecutionPolicy Bypass -NoProfile -NonInteractive "
        fr"-File {INPUT_ROOT}\runner\m7-guest.ps1"
    )
    return f"""<Configuration>
  <Networking>Disable</Networking>
  <vGPU>Disable</vGPU>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <ProtectedClient>Enable</ProtectedClient>
  <MemoryInMB>2048</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{xml_escape(str(input_host))}</HostFolder>
      <SandboxFolder>{INPUT_ROOT}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{xml_escape(str(output_host))}</HostFolder>
      <SandboxFolder>{OUTPUT_ROOT}</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{xml_escape(command)}</Command>
  </LogonCommand>
</Configuration>
"""


def parse_sandbox_id(text: str) -> str | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = None

    def search(node: Any) -> str | None:
        if isinstance(node, dict):
            for key, item in node.items():
                if key.lower() in {"id", "sandboxid", "sandbox_id"} and isinstance(item, str):
                    return item
                found = search(item)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = search(item)
                if found:
                    return found
        return None

    found = search(value) if value is not None else None
    if found:
        return found
    match = re.search(r"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b", text)
    return match.group(0) if match else None


def windows_backend_paths() -> tuple[str | None, str | None]:
    wsb = executable_on_path("wsb")
    sandbox = executable_on_path("WindowsSandbox")
    if not sandbox:
        candidate = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
        if candidate.is_file():
            sandbox = str(candidate)
    return wsb, sandbox


def require_windows_backend() -> tuple[str | None, str]:
    if os.environ.get("ORD_M7_OFFLINE_BACKEND") == "unavailable":
        raise RunnerFailure(ERR_UNAVAILABLE, "windows.sandbox", "Windows Sandbox was disabled for this probe")
    if os.name != "nt":
        raise RunnerFailure(ERR_UNAVAILABLE, "platform", "the Windows guest backend requires Windows")
    wsb, sandbox = windows_backend_paths()
    if not wsb and not sandbox:
        raise RunnerFailure(
            ERR_UNAVAILABLE,
            "windows.sandbox",
            "Windows Sandbox is not installed or is not supported on this Windows edition",
            "enable the Containers-DisposableClientVM optional feature on Windows Pro, Enterprise, or Education",
        )
    return wsb, sandbox or ""


def appcontainer_backend_available() -> bool:
    try:
        win32_api()
    except RunnerFailure:
        return False
    return True


def windows_backend_order() -> list[str]:
    if os.name != "nt":
        raise RunnerFailure(ERR_UNAVAILABLE, "platform", "the Windows isolation backends require Windows")
    setting = os.environ.get("ORD_M7_OFFLINE_BACKEND", "auto").strip().lower()
    if setting == "unavailable":
        raise RunnerFailure(ERR_UNAVAILABLE, "windows.backend", "Windows isolation backends were disabled for this probe")
    wsb, sandbox = windows_backend_paths()
    sandbox_available = bool(wsb or sandbox)
    appcontainer_available = appcontainer_backend_available()
    if setting in {"sandbox", "windows-sandbox"}:
        if not sandbox_available:
            raise RunnerFailure(
                ERR_UNAVAILABLE,
                "windows.sandbox",
                "Windows Sandbox is not installed or is not supported on this Windows edition",
                "enable the Containers-DisposableClientVM optional feature on Windows Pro, Enterprise, or Education",
            )
        return ["sandbox"]
    if setting in {"appcontainer", "windows-appcontainer"}:
        if not appcontainer_available:
            raise RunnerFailure(ERR_UNAVAILABLE, "windows.appcontainer", "the Windows AppContainer API is unavailable")
        return ["appcontainer"]
    if setting not in {"", "auto"}:
        raise RunnerFailure(
            ERR_USAGE,
            "windows.backend",
            f"unsupported ORD_M7_OFFLINE_BACKEND value: {setting}",
            "use auto, sandbox, appcontainer, or unavailable",
        )
    backends = []
    if sandbox_available:
        backends.append("sandbox")
    if appcontainer_available:
        backends.append("appcontainer")
    if not backends:
        raise RunnerFailure(
            ERR_UNAVAILABLE,
            "windows.backend",
            "neither Windows Sandbox nor the Windows AppContainer API can isolate network access",
            "Windows Sandbox requires Pro, Enterprise, or Education; AppContainer requires Windows 8 or later",
        )
    return backends


def endpoint_ready_for_backend(endpoint: HarnessEndpoint, backend: str) -> bool:
    if backend == "appcontainer":
        return endpoint.appcontainer_controls_ready()
    return endpoint.outside_reachable


def prepare_windows_stage(command: list[str] | None, endpoint: HarnessEndpoint, mode: str, probe_job: bool) -> tuple[tempfile.TemporaryDirectory[str], Path, Path]:
    stage = tempfile.TemporaryDirectory(prefix="ord-m7-offline-")
    root = Path(stage.name)
    input_host = root / "input"
    output_host = root / "output"
    runner_host = input_host / "runner"
    work_host = input_host / "work"
    bin_host = input_host / "bin"
    for directory in (runner_host, work_host, bin_host, output_host):
        directory.mkdir(parents=True, exist_ok=True)

    copied = {"bytes": 0, "files": 0}
    if probe_job:
        executable = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        arguments = [
            "-NoProfile",
            "-NonInteractive",
            "-File",
            INPUT_ROOT + r"\runner\argv-probe.ps1",
            *PROBE_ARGS,
        ]
    else:
        assert command is not None
        cwd = Path.cwd().resolve()
        copied = copy_readonly_worktree(cwd, work_host)
        executable_path = resolve_windows_executable(command[0], cwd)
        system_executable = windows_system_executable(executable_path)
        if system_executable:
            executable = system_executable
        else:
            target = bin_host / executable_path.name
            shutil.copyfile(executable_path, target)
            executable = INPUT_ROOT + "\\bin\\" + executable_path.name
        arguments = [translate_windows_argument(str(arg), cwd) for arg in command[1:]]

    job = {
        "schema": SCHEMA,
        "mode": mode,
        "executable": executable,
        "arguments": arguments,
        "cwd": INPUT_ROOT + r"\work",
        "endpoint": endpoint.job_payload(),
        "copied_input": copied,
    }
    for name, text in (
        ("m7-guest.ps1", GUEST_RUNNER_PS1),
        ("network-probe.ps1", NETWORK_PROBE_PS1),
        ("argv-probe.ps1", ARGV_PROBE_PS1),
    ):
        (runner_host / name).write_text(text, encoding="utf-8", newline="\n")
    (runner_host / "job.json").write_text(json.dumps(job, separators=(",", ":")), encoding="utf-8", newline="\n")

    for path in input_host.rglob("*"):
        if path.is_dir():
            os.chmod(path, 0o555)
        else:
            os.chmod(path, 0o444)
    os.chmod(input_host, 0o555)
    config = build_wsb_config(input_host.resolve(), output_host.resolve())
    config_path = root / "job.wsb"
    config_path.write_text(config, encoding="utf-8", newline="\n")
    return stage, config_path, output_host


def start_windows_sandbox(config_text: str, config_path: Path, wsb: str | None, sandbox: str) -> tuple[str | None, subprocess.Popen[bytes] | None, str]:
    if wsb:
        attempts = (
            [wsb, "start", "--raw", "--config", config_text],
            [wsb, "start", "--config", config_text],
        )
        errors = []
        for argv in attempts:
            try:
                proc = subprocess.run(argv, capture_output=True, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as error:
                errors.append(str(error))
                continue
            output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
            if proc.returncode == 0:
                sandbox_id = parse_sandbox_id(output)
                if sandbox_id:
                    return sandbox_id, None, "windows-sandbox-wsb"
                errors.append("wsb start did not report a sandbox id: " + output.strip())
            else:
                errors.append(output.strip() or f"wsb exited {proc.returncode}")
        if not sandbox:
            raise RunnerFailure(ERR_BACKEND, "windows.sandbox.start", "; ".join(errors))
    if not sandbox:
        raise RunnerFailure(ERR_BACKEND, "windows.sandbox.start", "no Windows Sandbox launcher is available")
    try:
        process = subprocess.Popen([sandbox, str(config_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as error:
        raise RunnerFailure(ERR_BACKEND, "windows.sandbox.start", str(error)) from error
    return None, process, "windows-sandbox-legacy"


def stop_windows_sandbox(wsb: str | None, sandbox_id: str | None, process: subprocess.Popen[bytes] | None) -> None:
    if wsb and sandbox_id:
        subprocess.run([wsb, "stop", "--id", sandbox_id], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        return
    if process is not None and process.poll() is None:
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def decode_redirected_output(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace").lstrip("\ufeff")
    if len(data) >= 4 and data[1::2].count(0) > len(data) // 4:
        return data.decode("utf-16-le", "replace").lstrip("\ufeff")
    return data.decode("utf-8-sig", "replace")


def run_windows_job(command: list[str] | None, endpoint: HarnessEndpoint, timeout: int, probe_job: bool) -> tuple[dict[str, Any], bytes, bytes, str]:
    wsb, sandbox = require_windows_backend()
    mode = "probe" if probe_job else "run"
    stage, config_path, output_host = prepare_windows_stage(command, endpoint, mode, probe_job)
    with stage:
        config_text = config_path.read_text(encoding="utf-8")
        sandbox_id = None
        process = None
        backend = "windows-sandbox"
        try:
            sandbox_id, process, backend = start_windows_sandbox(config_text, config_path, wsb, sandbox)
            deadline = time.monotonic() + timeout
            result_path = output_host / "result.json"
            done_path = output_host / "done"
            while time.monotonic() < deadline:
                if result_path.is_file() and done_path.is_file():
                    break
                time.sleep(0.5)
            else:
                raise RunnerFailure(ERR_TIMEOUT, "windows.sandbox.timeout", f"Windows Sandbox did not finish within {timeout}s")
            try:
                result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise RunnerFailure(ERR_BACKEND, "windows.sandbox.result", f"invalid guest result: {error}") from error
            stdout = (output_host / "child.stdout").read_bytes() if (output_host / "child.stdout").is_file() else b""
            stderr = (output_host / "child.stderr").read_bytes() if (output_host / "child.stderr").is_file() else b""
            return result, stdout, stderr, backend
        finally:
            try:
                stop_windows_sandbox(wsb, sandbox_id, process)
            except (OSError, subprocess.TimeoutExpired):
                pass


def run_windows_backend_job(
    backend: str,
    command: list[str] | None,
    endpoint: HarnessEndpoint | None,
    timeout: int,
    probe_job: bool,
    probe_receipt: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, bytes, str]:
    if backend == "sandbox":
        assert endpoint is not None
        return run_windows_job(command, endpoint, timeout, probe_job)
    if backend == "appcontainer":
        return run_appcontainer_job(command, endpoint, timeout, probe_job, probe_receipt=probe_receipt)
    raise RunnerFailure(ERR_USAGE, "windows.backend", f"unsupported Windows backend: {backend}")


def validate_windows_probe(result: dict[str, Any], stdout: bytes, endpoint: HarnessEndpoint) -> dict[str, bool]:
    isolation = result.get("isolation") if isinstance(result.get("isolation"), dict) else {}
    child = result.get("child") if isinstance(result.get("child"), dict) else {}
    decoded = decode_redirected_output(stdout)
    probe_payload: dict[str, Any] = {}
    for line in reversed([line for line in decoded.splitlines() if line.strip()]):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            probe_payload = value
            break
    checks = {
        "endpoint_reachable_outside": endpoint.outside_reachable,
        "endpoint_unreachable_inside": probe_payload.get("direct_connected") is False
        and probe_payload.get("descendant_connected") is False
        and not endpoint.child_connected(),
        "child_network_denied": probe_payload.get("direct_connected") is False,
        "descendant_network_denied": probe_payload.get("descendant_connected") is False,
        "no_network_adapter": isolation.get("network_adapter_count") == 0,
        "read_only_inputs": isolation.get("input_read_only") is True,
        "argument_fidelity": probe_payload.get("args") == PROBE_ARGS,
        "exit_propagation": child.get("exit_code") == PROBE_EXIT,
        "stdout_propagation": bool(probe_payload),
    }
    return checks


def windows_probe(timeout: int) -> dict[str, Any]:
    backend_errors: list[RunnerFailure] = []
    for backend in windows_backend_order():
        try:
            with HarnessEndpoint() as endpoint:
                if not endpoint_ready_for_backend(endpoint, backend):
                    raise RunnerFailure(ERR_PROBE, "probe.endpoint", f"the harness-owned endpoints were not reachable outside isolation for {backend}")
                result, stdout, _, used_backend = run_windows_backend_job(backend, None, endpoint, timeout, probe_job=True)
                if used_backend == "windows-appcontainer":
                    payload = extract_probe_payload(stdout)
                    exit_code = int(result.get("child", {}).get("exit_code", 2))
                    checks = validate_appcontainer_probe(payload, stdout, endpoint, exit_code)
                else:
                    checks = validate_windows_probe(result, stdout, endpoint)
            if result.get("ok") and all(checks.values()):
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "platform": sys.platform,
                    "backend": used_backend,
                    "checks": checks,
                    "probe_exit_code": result.get("child", {}).get("exit_code"),
                }
            raise RunnerFailure(ERR_PROBE, "probe.checks", "one or more Windows isolation probe checks failed", json.dumps(checks, sort_keys=True))
        except RunnerFailure as error:
            backend_errors.append(error)
    if len(backend_errors) == 1:
        raise backend_errors[0]
    detail = "; ".join(f"{error.field}: {error.message}" for error in backend_errors)
    raise RunnerFailure(ERR_PROBE, "probe.backends", f"no Windows isolation backend passed the probe: {detail}")


def windows_run(command: list[str], timeout: int) -> int:
    retryable_errors: list[RunnerFailure] = []
    backends = windows_backend_order()
    for index, backend in enumerate(backends):
        more_backends = index + 1 < len(backends)
        try:
            probe_receipt = resolve_appcontainer_probe_receipt() if backend == "appcontainer" else None
            if probe_receipt is not None:
                result, stdout, stderr, _ = run_windows_backend_job(
                    backend,
                    command,
                    None,
                    timeout,
                    probe_job=False,
                    probe_receipt=probe_receipt,
                )
            else:
                with HarnessEndpoint() as endpoint:
                    if not endpoint_ready_for_backend(endpoint, backend):
                        raise RunnerFailure(ERR_UNAVAILABLE, "run.endpoint", f"the harness-owned endpoints were not reachable outside isolation for {backend}")
                    result, stdout, stderr, _ = run_windows_backend_job(backend, command, endpoint, timeout, probe_job=False)
        except RunnerFailure as error:
            startup_only = error.code == ERR_UNAVAILABLE or error.field == "windows.sandbox.start"
            if more_backends and startup_only:
                retryable_errors.append(error)
                continue
            raise
        if result.get("ok"):
            sys.stdout.buffer.write(stdout)
            sys.stdout.buffer.flush()
            sys.stderr.buffer.write(stderr)
            sys.stderr.buffer.flush()
            return int(result.get("child", {}).get("exit_code", 2))
        isolation = result.get("isolation") if isinstance(result.get("isolation"), dict) else {}
        checks = isolation.get("checks") if isinstance(isolation.get("checks"), dict) else {}
        failed_checks = sorted(name for name, passed in checks.items() if passed is not True)
        diag: dict[str, Any] = {}
        if failed_checks:
            diag["failed_checks"] = failed_checks
        for key in ("probe_exit_code", "descendant_payload_present", "descendant_start_error", "descendant_exit_code"):
            if key in isolation:
                diag[key] = isolation[key]
        if stderr:
            stderr_text = decode_redirected_output(stderr).strip()
            if stderr_text:
                diag["stderr"] = stderr_text[-300:]
        detail = str(result.get("error") or "probe failed")
        if diag:
            detail = f"{detail} {json.dumps(diag, sort_keys=True)}"
        hint = json.dumps(isolation, sort_keys=True) if isolation else None
        failure = RunnerFailure(ERR_PROBE, "run.isolation", f"the Windows isolation preflight failed: {detail}", hint)
        if more_backends:
            retryable_errors.append(failure)
            continue
        raise failure
    detail = "; ".join(f"{error.field}: {error.message}" for error in retryable_errors)
    raise RunnerFailure(ERR_UNAVAILABLE, "run.backends", f"no Windows isolation backend could run the command: {detail}")


def normalize_command(parts: list[str]) -> list[str]:
    if parts and parts[0] == "--":
        parts = parts[1:]
    if not parts:
        raise RunnerFailure(ERR_USAGE, "run.command", "run requires a command after the run mode")
    return [str(part) for part in parts]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="probe or run a command with network access removed")
    parser.add_argument("--timeout", type=positive_timeout, default=int(os.environ.get("ORD_M7_OFFLINE_TIMEOUT", str(DEFAULT_TIMEOUT))))
    subparsers = parser.add_subparsers(dest="mode", required=True)
    probe = subparsers.add_parser("probe", help="prove endpoint, descendant, input, argument, exit and stdout behavior")
    probe.add_argument("--receipt-out", type=Path, default=None, help="write a shard-scoped JSON probe receipt after all probe checks pass")
    probe.add_argument("--nonce", type=str, default=None, help="process-tree nonce to record in the probe receipt")
    run = subparsers.add_parser("run", help="run one command in the isolated environment")
    run.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def positive_timeout(value: str) -> int:
    try:
        timeout = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a positive integer") from error
    if timeout <= 0:
        raise argparse.ArgumentTypeError("timeout must be a positive integer")
    return timeout


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.mode == "probe":
            if sys.platform.startswith("linux"):
                payload = linux_probe(args.timeout)
            elif os.name == "nt":
                payload = windows_probe(args.timeout)
            else:
                raise RunnerFailure(ERR_UNAVAILABLE, "platform", f"unsupported platform: {sys.platform}")
            if args.receipt_out is not None:
                write_probe_receipt(args.receipt_out, payload, nonce=args.nonce)
            write_json_stdout(payload)
            return 0
        command = normalize_command(args.command)
        if sys.platform.startswith("linux"):
            return linux_run(command)
        if os.name == "nt":
            return windows_run(command, args.timeout)
        raise RunnerFailure(ERR_UNAVAILABLE, "platform", f"unsupported platform: {sys.platform}")
    except RunnerFailure as error:
        return fail_json(error)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
