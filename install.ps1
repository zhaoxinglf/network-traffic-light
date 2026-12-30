param(
    [string]$SourceExe = (Join-Path $PSScriptRoot 'dist\NetworkTrafficLight.exe'),
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Network Traffic Light'),
    [switch]$Start
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $SourceExe)) {
    throw "Source executable not found: $SourceExe"
}

$installedExe = Join-Path $InstallDir 'NetworkTrafficLight.exe'

# Stop an existing installation through its quit event before replacing files.
if (Test-Path -LiteralPath $installedExe) {
    $running = @(Get-CimInstance Win32_Process -Filter "Name = 'NetworkTrafficLight.exe'" -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        $signalled = $false
        try {
            $quitEvent = [System.Threading.EventWaitHandle]::OpenExisting('Local\NetworkTrafficLightStandaloneQuit')
            $quitEvent.Set()
            $quitEvent.Dispose()
            $signalled = $true
        } catch {
        }
        if (-not $signalled) {
            try {
                [System.Diagnostics.Process]::Start($installedExe, '--quit') | Out-Null
            } catch {
            }
        }

        $deadline = (Get-Date).AddSeconds(12)
        while ((@(Get-CimInstance Win32_Process -Filter "Name = 'NetworkTrafficLight.exe'" -ErrorAction SilentlyContinue).Count -gt 0) -and ((Get-Date) -lt $deadline)) {
            Start-Sleep -Milliseconds 200
        }
        $remaining = @(Get-CimInstance Win32_Process -Filter "Name = 'NetworkTrafficLight.exe'" -ErrorAction SilentlyContinue)
        if ($remaining.Count -gt 0) {
            $remaining | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Milliseconds 500
        }
    }
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -LiteralPath $SourceExe -Destination $installedExe -Force
$sourceDirectory = Split-Path -Parent $SourceExe
Get-ChildItem -LiteralPath $sourceDirectory -File -Filter '*.dll' | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $InstallDir $_.Name) -Force
}
$readme = Join-Path $PSScriptRoot 'README.md'
if (Test-Path -LiteralPath $readme) {
    Copy-Item -LiteralPath $readme -Destination (Join-Path $InstallDir 'README.md') -Force
}
$notices = Join-Path $sourceDirectory 'THIRD-PARTY-NOTICES.md'
if (Test-Path -LiteralPath $notices) {
    Copy-Item -LiteralPath $notices -Destination (Join-Path $InstallDir 'THIRD-PARTY-NOTICES.md') -Force
}

$shell = New-Object -ComObject WScript.Shell
function New-Shortcut {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [string]$Arguments = '',
        [string]$Description = 'Network Traffic Light'
    )
    $shortcut = $shell.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $TargetPath
    $shortcut.Arguments = $Arguments
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.IconLocation = "$installedExe,0"
    $shortcut.Description = $Description
    $shortcut.Save()
}

$startupDirectory = [Environment]::GetFolderPath('Startup')
New-Shortcut `
    -ShortcutPath (Join-Path $startupDirectory 'Network Traffic Light.lnk') `
    -TargetPath $installedExe `
    -Description 'Start Network Traffic Light when signing in'

$programsDirectory = [Environment]::GetFolderPath('Programs')
$shortcutDirectory = Join-Path $programsDirectory 'Network Traffic Light'
New-Item -ItemType Directory -Path $shortcutDirectory -Force | Out-Null
New-Shortcut `
    -ShortcutPath (Join-Path $shortcutDirectory 'Start Network Traffic Light.lnk') `
    -TargetPath $installedExe `
    -Description 'Start Network Traffic Light'
New-Shortcut `
    -ShortcutPath (Join-Path $shortcutDirectory 'Stop Network Traffic Light.lnk') `
    -TargetPath $installedExe `
    -Arguments '--quit' `
    -Description 'Stop Network Traffic Light'

Write-Output "installed $installedExe"
Write-Output "startup shortcut: $(Join-Path $startupDirectory 'Network Traffic Light.lnk')"
Write-Output "start menu folder: $shortcutDirectory"

if ($Start) {
    Start-Process -FilePath $installedExe -WindowStyle Hidden | Out-Null
    Write-Output 'started'
}
