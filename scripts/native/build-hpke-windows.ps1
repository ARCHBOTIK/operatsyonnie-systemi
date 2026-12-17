param(
    [Parameter(Mandatory=$true)][string]$Archive,
    [Parameter(Mandatory=$true)][string]$PerlDirectory,
    [Parameter(Mandatory=$true)][string]$NasmDirectory,
    [Parameter(Mandatory=$true)][string]$VcVars,
    [Parameter(Mandatory=$true)][string]$Output
)
$ErrorActionPreference = 'Stop'
# UTC build time embedded in the reviewed stage 4 DLL.
$sourceDateEpoch = 1797096462
$sourceHash = '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03'
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$PerlDirectory = (Resolve-Path -LiteralPath $PerlDirectory).Path
$NasmDirectory = (Resolve-Path -LiteralPath $NasmDirectory).Path
$VcVars = (Resolve-Path -LiteralPath $VcVars).Path
$Output = [IO.Path]::GetFullPath($Output)
if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sourceHash) { throw 'OpenSSL archive hash mismatch' }
if (Test-Path -LiteralPath $Output) { throw 'Use a fresh output directory; existing results are never overwritten' }
if ((& "$NasmDirectory/nasm.exe" -v) -notmatch '^NASM version 3\.01 ') { throw 'NASM 3.01 required' }
New-Item -ItemType Directory -Path $Output | Out-Null
& tar -xf $Archive -C $Output
if ($LASTEXITCODE) { throw 'Extraction failed' }
$source = Join-Path $Output 'openssl-3.5.10'
# Only OpenSSL's release configuration, with ASM enabled. No source patches.
# Commands run in one native toolchain environment. No file removal/move is delegated to cmd.
$commands = @"
@echo off
call "$VcVars" >nul
if errorlevel 1 exit /b 1
set "PATH=$PerlDirectory;$NasmDirectory;%PATH%"
set "SOURCE_DATE_EPOCH=$sourceDateEpoch"
cd /d "$source"
perl Configure VC-WIN64A --release no-filenames no-makedepend no-autoload-config no-module no-engine no-apps no-tests no-docs "CFLAGS=/O2 /MD /GS /sdl /guard:cf" "LDFLAGS=/DYNAMICBASE /NXCOMPAT /guard:cf /CETCOMPAT /Brepro"
if errorlevel 1 exit /b 1
nmake /nologo build_generated
if errorlevel 1 exit /b 1
nmake /nologo libcrypto-3-x64.dll
if errorlevel 1 exit /b 1
dumpbin /headers libcrypto-3-x64.dll > "$Output/headers.txt"
if errorlevel 1 exit /b 1
dumpbin /dependents libcrypto-3-x64.dll > "$Output/dependents.txt"
if errorlevel 1 exit /b 1
dumpbin /loadconfig libcrypto-3-x64.dll > "$Output/loadconfig.txt"
if errorlevel 1 exit /b 1
perl configdata.pm --dump > "$Output/configuration.txt"
"@
$batch = Join-Path $Output 'build.cmd'
[IO.File]::WriteAllText($batch,$commands,[Text.Encoding]::ASCII)
& $env:ComSpec /d /c $batch
if ($LASTEXITCODE) { throw 'Native Release build failed' }
$dll = Join-Path $source 'libcrypto-3-x64.dll'
$headers = Get-Content -LiteralPath "$Output/headers.txt" -Raw
$load = Get-Content -LiteralPath "$Output/loadconfig.txt" -Raw
$config = Get-Content -LiteralPath "$Output/configuration.txt" -Raw
$config = $config.Replace($PerlDirectory,'<PERL_BIN>').Replace($source,'<OPENSSL_SOURCE>')
if ($config -match '(?i)[a-z]:[\\/](users|home)[\\/]') { throw 'Local profile in build metadata' }
[IO.File]::WriteAllText("$Output/configuration.txt",$config)
$bytes = [IO.File]::ReadAllBytes($dll)
foreach ($encoding in [Text.Encoding]::ASCII,[Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes) -match '(?i)[a-z]:[\\/](users|home)[\\/]') { throw 'Local profile in binary' }
}
foreach ($flag in @('Dynamic base','NX compatible','Control Flow Guard')) { if (!$headers.Contains($flag)) { throw "Missing PE security flag: $flag" } }
if ($load -notmatch 'CF instrumented') { throw 'Missing compiler CFG instrumentation' }
if ($config -match '(?m)^\s+asm\s+\[') { throw 'ASM unexpectedly disabled' }
Copy-Item -LiteralPath "$source/LICENSE.txt" -Destination "$Output/LICENSE-OpenSSL.txt"
$manifest = [ordered]@{runtime='win-x64';version='3.5.10';file='libcrypto-3-x64.dll';
  sha256=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant();
  source='https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz';
  sourceSha256=$sourceHash;sourceDateEpoch=$sourceDateEpoch;license='Apache-2.0';target='VC-WIN64A';asm=$true;
  nasm='3.01';configuration='configuration.txt';acceptance='pending vectors, dependencies and package checks'}
$manifest | ConvertTo-Json | Set-Content -LiteralPath "$Output/provenance.json" -Encoding utf8
