# Check Entrox raw-output behavior on a native Windows console (T-04).
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $Binary)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'This harness requires Windows; see check_tty.py for POSIX.'
}

$executable = (Resolve-Path -LiteralPath $Binary).ProviderPath
$directory = Join-Path ([IO.Path]::GetTempPath()) ('entrox-tty-' + [Guid]::NewGuid().ToString('N'))
# cmd.exe expands percent expressions even inside quoted path arguments.
if ($executable.Contains('%') -or $directory.Contains('%')) {
    throw 'Console test paths must not contain percent signs.'
}
$inputPath = Join-Path $directory 'input.txt'
$errorPath = Join-Path $directory 'stderr.txt'

function Invoke-Console([string] $Arguments) {
    # Create a fresh, hidden console. Redirect stderr inside cmd so stdout
    # remains attached to that console rather than the caller's output pipe.
    $line = '/d /v:off /s /c ""{0}" {1} -i "{2}" 2>"{3}""' -f $executable, $Arguments, $inputPath, $errorPath
    $process = Start-Process -FilePath $env:ComSpec -ArgumentList $line -WindowStyle Hidden -PassThru -Wait
    [pscustomobject]@{
        ExitCode = $process.ExitCode
        Diagnostic = Get-Content -LiteralPath $errorPath -Raw
    }
}

[IO.Directory]::CreateDirectory($directory) | Out-Null
try {
    [IO.File]::WriteAllText($inputPath, '4142', [Text.Encoding]::ASCII)
    foreach ($arguments in @('decode -a hex', 'encode -a utf8')) {
        $result = Invoke-Console $arguments
        if ($result.ExitCode -ne 1 -or $result.Diagnostic -notmatch 'refusing raw output to a terminal') {
            throw "Expected an attached-console refusal for $arguments; got $($result.ExitCode): $($result.Diagnostic)"
        }
    }
    foreach ($arguments in @('decode -a hex --force', 'encode -a hex')) {
        $result = Invoke-Console $arguments
        if ($result.ExitCode -ne 0 -or $result.Diagnostic) {
            throw "Expected attached-console success for $arguments; got $($result.ExitCode): $($result.Diagnostic)"
        }
    }
    Write-Output 'Entrox Windows console checks passed'
} finally {
    [IO.Directory]::Delete($directory, $true)
}
