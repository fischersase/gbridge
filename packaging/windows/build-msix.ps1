param(
    [string]$Version = "7.0.0.0",
    [string]$Publisher = "CN=GBRIDGE_PARTNER_CENTER_PUBLISHER",
    [string]$IdentityName = "gbridge.PixelCompanion",
    [string]$DesktopExePath = "..\..\desktop-ui\src-tauri\target\x86_64-pc-windows-msvc\release\gbridge-desktop.exe",
    [string]$OutMsix = "..\..\dist\gbridge-$Version-x64.msix",
    [string]$SignThumbprint = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

if (-not (Test-Path $DesktopExePath)) {
    throw "gbridge-desktop.exe not found at '$DesktopExePath'. Build release target first."
}

$StageDir = Join-Path $ScriptDir "..\..\dist\msix-stage"
if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Path (Join-Path $StageDir "Assets") -Force | Out-Null

# Pure Store Package: ONLY gbridge-desktop.exe + AppxManifest.xml + Assets (0% adb.exe / scrcpy.exe / winfsp.msi!)
Copy-Item $DesktopExePath (Join-Path $StageDir "gbridge-desktop.exe") -Force
Copy-Item (Join-Path $ScriptDir "msix-assets\*.png") (Join-Path $StageDir "Assets\") -Force

$ManifestContent = Get-Content (Join-Path $ScriptDir "AppxManifest.xml") -Raw -Encoding UTF8
$ManifestContent = $ManifestContent -replace 'Version="[^"]+"', "Version=`"$Version`""
$ManifestContent = $ManifestContent -replace 'Publisher="[^"]+"', "Publisher=`"$Publisher`""
$ManifestContent = $ManifestContent -replace 'Name="gbridge\.PixelCompanion"', "Name=`"$IdentityName`""
Set-Content -Path (Join-Path $StageDir "AppxManifest.xml") -Value $ManifestContent -Encoding UTF8

# Locate makeappx.exe from Windows 10/11 SDK
$SdkBin = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1

if (-not $SdkBin) {
    throw "makeappx.exe not found. Please install the Windows 11 SDK (Desktop development with C++ / MSIX Packaging Tools)."
}

$OutDir = Split-Path -Parent (Join-Path $ScriptDir $OutMsix)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$ResolvedOut = Join-Path $ScriptDir $OutMsix
if (Test-Path $ResolvedOut) {
    Remove-Item -Force $ResolvedOut
}

& $SdkBin.FullName pack /d $StageDir /p $ResolvedOut /o
if ($LASTEXITCODE -ne 0) {
    throw "makeappx.exe failed with exit code $LASTEXITCODE"
}

if ($SignThumbprint -ne "") {
    $SignTool = Join-Path $SdkBin.DirectoryName "signtool.exe"
    & $SignTool sign /fd SHA256 /sha1 $SignThumbprint $ResolvedOut
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed with exit code $LASTEXITCODE"
    }
}

Write-Host "Successfully packaged Microsoft Store MSIX: $ResolvedOut"
