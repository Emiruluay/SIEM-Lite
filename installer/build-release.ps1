<#
.SYNOPSIS
    SIEM Lite için win-x64 tek dosya .exe ve Inno Setup kurulum sihirbazı (Setup.exe) üretir.
#>
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src\SiemLite.Web\SiemLite.Web.csproj"
$publishDir = Join-Path $root "publish\win-x64"
$issFile = Join-Path $PSScriptRoot "SiemLite.iss"
$dotnet = if (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe") { "$env:USERPROFILE\.dotnet\dotnet.exe" } else { "dotnet" }

Write-Host "[1/2] win-x64 tek dosya self-contained SiemLite.exe yayınlanıyor..." -ForegroundColor Cyan
if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }

& $dotnet publish $project `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none `
    -p:DebugSymbols=false `
    -o $publishDir

if ($LASTEXITCODE -ne 0) { throw "dotnet publish başarısız oldu." }

$exePath = Join-Path $publishDir "SiemLite.exe"
$sizeMb = [math]::Round((Get-Item $exePath).Length / 1MB, 2)
Write-Host "Hazır: $exePath ($sizeMb MB)" -ForegroundColor Green

Write-Host "[2/2] Inno Setup derleyicisi (ISCC.exe) aranıyor..." -ForegroundColor Cyan
$isccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    Write-Host "Inno Setup bulundu: $iscc" -ForegroundColor Cyan
    & $iscc $issFile
    if ($LASTEXITCODE -ne 0) { throw "ISCC kurulum paketi derlemesi başarısız oldu." }
    Write-Host "Kurulum sihirbazı hazır: $(Join-Path $PSScriptRoot 'output')" -ForegroundColor Green
} else {
    Write-Host "Inno Setup 6 sistemde kurulu değil." -ForegroundColor Yellow
    Write-Host "Kurmak için: winget install JRSoftware.InnoSetup" -ForegroundColor Yellow
    Write-Host "Ardından bu betiği yeniden çalıştırın veya Inno Setup ile '$issFile' dosyasını derleyin." -ForegroundColor Yellow
}
