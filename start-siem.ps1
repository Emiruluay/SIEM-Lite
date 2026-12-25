$ErrorActionPreference = "Stop"
$dotnet = if (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe") { "$env:USERPROFILE\.dotnet\dotnet.exe" } else { "dotnet" }
$projectPath = Join-Path $PSScriptRoot "src\SiemLite.Web\SiemLite.Web.csproj"

Write-Host "SIEM Lite başlatılıyor..." -ForegroundColor Cyan
Write-Host "Panel Adresi: http://localhost:5180" -ForegroundColor Green
Write-Host "Not: Windows 'Security' log kanalını canlı okumak için PowerShell'i Yönetici olarak çalıştırın." -ForegroundColor Yellow

& $dotnet run --project $projectPath --urls "http://localhost:5180"
