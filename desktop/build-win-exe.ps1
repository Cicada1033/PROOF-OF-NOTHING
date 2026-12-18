# Builds and optionally Authenticode-signs the native Windows windowed desktop executable
# with bundled assets\app-icon.ico.
# Usage: pwsh -File desktop/build-win-exe.ps1

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$SourceFile = Join-Path $RepoRoot "desktop\native\WinDesktopShell.cs"
$IconFile = Join-Path $RepoRoot "assets\app-icon.ico"
$OutDir = Join-Path $RepoRoot "releases"
$OutExe = Join-Path $OutDir "proof-of-nothing-win-x64.exe"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if (-not (Test-Path $IconFile)) {
    throw "Missing icon file: $IconFile. Run 'npx tsx scripts/generate-app-icon.ts' first."
}

$CscCandidates = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$CscPath = $CscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $CscPath) {
    throw "Unable to locate csc.exe (.NET Framework compiler) on Windows."
}

& $CscPath /nologo /optimize+ /platform:x64 /target:winexe `
    "/win32icon:$IconFile" `
    "/out:$OutExe" `
    /r:System.Windows.Forms.dll /r:System.Drawing.dll `
    "$SourceFile"

if ($LASTEXITCODE -ne 0) {
    throw "csc.exe compilation failed with exit code $LASTEXITCODE"
}

if ($env:CODESIGN_PFX_PATH -and (Test-Path $env:CODESIGN_PFX_PATH)) {
    $SignTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($SignTool) {
        & $SignTool.Source sign /f $env:CODESIGN_PFX_PATH /p $env:CODESIGN_PFX_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "$OutExe"
        Write-Host "[SIGNED] Authenticode SHA-256 signature applied to $OutExe"
    }
}

$Hash = (Get-FileHash -Algorithm SHA256 "$OutExe").Hash.ToLower()
Write-Host "[BUILT] $OutExe (SHA-256: $Hash)"
