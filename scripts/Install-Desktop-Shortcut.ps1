# Creates "SIEM Simulator" shortcuts on your Desktop and in the Start menu that launch start.bat.
# Run once:  right-click this file > "Run with PowerShell"
#   (or from a terminal:  powershell -ExecutionPolicy Bypass -File scripts\Install-Desktop-Shortcut.ps1)
$ErrorActionPreference = "Stop"

$repo   = Split-Path -Parent $PSScriptRoot
$target = Join-Path $repo "start.bat"
if (-not (Test-Path $target)) { throw "start.bat was not found at $target" }

$shell  = New-Object -ComObject WScript.Shell
$places = @(
    [Environment]::GetFolderPath("Desktop"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
)
foreach ($dir in $places) {
    $path = Join-Path $dir "SIEM Simulator.lnk"
    $link = $shell.CreateShortcut($path)
    $link.TargetPath       = $target
    $link.WorkingDirectory = $repo
    $link.IconLocation     = "$env:SystemRoot\System32\shell32.dll,18"
    $link.Description       = "Start the SIEM simulator and open the console"
    $link.Save()
    Write-Host "Created: $path"
}
Write-Host ""
Write-Host "Done. Double-click 'SIEM Simulator' on your Desktop or in the Start menu to launch."
