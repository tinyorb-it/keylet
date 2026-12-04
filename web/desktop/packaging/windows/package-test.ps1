# Assembles a shareable Windows test build in <repo>/release/keylet-<version>-windows:
#   Keylet_<version>_x64-setup.exe   the NSIS installer (unsigned)
#   keylet-extension-<version>.zip   the unpacked extension for "Load unpacked"
#   TESTERS.txt                      install and connect steps for testers
#   SHA256SUMS.txt
# Build first: release keylet-nm copied to src-tauri/binaries, `pnpm exec tauri build --bundles nsis`
# in web/desktop, `pnpm run build` in web/extension.
$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')
$desktop = Join-Path $repo 'web\desktop'
$ext = Join-Path $repo 'web\extension'
$version = (Get-Content (Join-Path $desktop 'src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json).version
$extVersion = (Get-Content (Join-Path $ext 'dist\manifest.json') -Raw | ConvertFrom-Json).version
$setup = Join-Path $repo "core\target\release\bundle\nsis\Keylet_${version}_x64-setup.exe"
if (-not (Test-Path $setup)) { throw "No installer at $setup. Run the Tauri build first." }

$out = Join-Path $repo "release\keylet-$version-windows"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item $setup $out

# The extension: dist plus the icon licence, zipped with manifest.json at the top.
$stage = Join-Path $env:TEMP "keylet-ext-stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
Copy-Item (Join-Path $ext 'dist') $stage -Recurse
Copy-Item (Join-Path $ext 'LUCIDE-LICENSE.txt') $stage
$zip = Join-Path $out "keylet-extension-$extVersion.zip"
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
Remove-Item $stage -Recurse -Force

Copy-Item (Join-Path $PSScriptRoot 'TESTERS.txt') $out
Get-ChildItem $out -File | Where-Object Name -ne 'SHA256SUMS.txt' | ForEach-Object {
  "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
} | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
Get-ChildItem $out | Select-Object Name, Length
