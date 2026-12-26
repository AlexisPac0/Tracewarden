# Makes the installer of what is compiled, in target\setup, with the list of the libraries in it. Needs Inno Setup 6. No need to be an administrator.
#
#   packaging\windows\setup\build.ps1 -Compile        compiles first
#   packaging\windows\setup\build.ps1 0.0.1           that version, instead of the one that TRACEWARDEN_VERSION says, or of a build of this commit
param([string]$Version = $env:TRACEWARDEN_VERSION, [switch]$Compile)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..\..\..')

function Run {
    $program, $rest = $args
    & $program @rest
    if ($LASTEXITCODE -ne 0) { throw "$program failed ($LASTEXITCODE)" }
}

if ($Compile) {
    # With the C library inside: most PCs do not have it.
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    Run cargo build --release --locked -p tw-core -p tw-sensor -p tw-act -p tw-cli
    Run npm --prefix app ci
    Run npm --prefix app run app
}
$programs = @('tw-core', 'tw-sensor', 'tw-act', 'tracewarden', 'tracewarden-notify' | ForEach-Object { "target\release\$_.exe" }) + 'app\src-tauri\target\release\tracewarden-app.exe'
foreach ($path in $programs) {
    if (-not (Test-Path $path)) { throw "$path is missing: run it with -Compile" }
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Resolve-Path $path)))
    if ($text -match 'VCRUNTIME140') { throw "$path needs the C library of Microsoft, that most PCs do not have: run it with -Compile" }
}
$count = Run git rev-list --count HEAD
if (-not $Version) {
    $next = [regex]::Match((Get-Content -Raw Cargo.toml), '(?m)^version = "(.*)"').Groups[1].Value
    $Version = "$next-git$count.$(Run git rev-parse --short=7 HEAD)"
}
$numbers = ($Version -replace '-.*') + ".$count"
$compiler = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (-not (Test-Path $compiler)) { throw 'Inno Setup 6 is missing: winget install JRSoftware.InnoSetup' }
Run cargo xtask third-party x86_64-pc-windows-msvc $Version target\third-party
Run $compiler /Qp "/DVersion=$Version" "/DNumbers=$numbers" packaging\windows\setup\tracewarden.iss
Move-Item target\third-party\components.cdx.json "target\setup\tracewarden-$Version-windows.cdx.json" -Force
Get-ChildItem target\setup | ForEach-Object { "$($_.FullName) $([math]::Round($_.Length / 1MB, 1)) MB" }
