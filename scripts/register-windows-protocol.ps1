# Registers the `deskdive://` custom URL protocol handler for the current Windows user (no admin rights required).
param(
  [string]$ExePath = "$env:LOCALAPPDATA\DeskDive\deskdive.exe"
)

if (-not (Test-Path $ExePath)) {
  Write-Error "deskdive.exe not found at $ExePath. Pass -ExePath <path-to-deskdive.exe>."
  exit 1
}

$base = "HKCU:\Software\Classes\deskdive"
New-Item -Path $base -Force | Out-Null
Set-ItemProperty -Path $base -Name "(Default)" -Value "URL:DeskDive Companion Protocol"
Set-ItemProperty -Path $base -Name "URL Protocol" -Value ""

$cmdKey = "$base\shell\open\command"
New-Item -Path $cmdKey -Force | Out-Null
Set-ItemProperty -Path $cmdKey -Name "(Default)" -Value "`"$ExePath`" rayne open-url `"%1`""

Write-Host "Registered deskdive:// protocol handler -> $ExePath"
