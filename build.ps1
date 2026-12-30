param(
    [string]$Output = (Join-Path $PSScriptRoot 'dist\NetworkTrafficLight.exe')
)

$ErrorActionPreference = 'Stop'

$candidates = @(
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $csc) {
    throw 'csc.exe was not found. Install the .NET Framework developer tools or compile src\NetworkTrafficLight.cs with a C# 5 compiler.'
}

$source = Join-Path $PSScriptRoot 'src\NetworkTrafficLight.cs'
$icon = Join-Path $PSScriptRoot 'assets\app.ico'
$traceDir = Join-Path $PSScriptRoot 'lib\TraceEvent'
$traceEvent = Join-Path $traceDir 'Microsoft.Diagnostics.Tracing.TraceEvent.dll'
$traceUnsafe = Join-Path $traceDir 'System.Runtime.CompilerServices.Unsafe.dll'
if (-not (Test-Path -LiteralPath $traceEvent)) {
    throw "TraceEvent library is missing: $traceEvent"
}
$outputDirectory = Split-Path -Parent $Output
if (-not (Test-Path -LiteralPath $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}

$arguments = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/platform:anycpu',
    '/codepage:65001',
    "/out:$Output",
    '/reference:System.dll',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll',
    "/reference:$traceEvent",
    "/reference:$traceUnsafe"
)
if (Test-Path -LiteralPath $icon) {
    $arguments += "/win32icon:$icon"
}
$arguments += $source

& $csc @arguments
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Get-ChildItem -LiteralPath $traceDir -File -Filter '*.dll' | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $outputDirectory -Force
}
$notices = Join-Path $PSScriptRoot 'THIRD-PARTY-NOTICES.md'
if (Test-Path -LiteralPath $notices) {
    Copy-Item -LiteralPath $notices -Destination $outputDirectory -Force
}
Write-Output "wrote $Output"
