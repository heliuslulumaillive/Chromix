<#
  Package the native Windows Chromix build into a portable chromix bundle,
  zip archive, and SHA256 manifest.
#>
param(
  [Parameter(Mandatory)] [string]$Out,
  [Parameter(Mandatory)] [string]$Dest,
  [ValidateSet("x64", "arm64")]
  [string]$Arch = $(if ($env:CHROMIX_TARGET_ARCH) { $env:CHROMIX_TARGET_ARCH } else { "x64" }),
  [switch]$SkipArchive,
  [switch]$ArchiveOnly,
  [string]$ExpectedBuildRecordSHA256 = ''
)
$ErrorActionPreference = "Stop"
if ($Arch -cnotin @("x64", "arm64")) { throw "Arch/CHROMIX_TARGET_ARCH must be x64 or arm64" }
if ($SkipArchive -and $ArchiveOnly) { throw 'SkipArchive and ArchiveOnly are mutually exclusive' }
$Dest = [IO.Path]::GetFullPath($Dest)
$Bundle = [IO.Path]::GetFullPath((Join-Path $Dest "chromix"))
$Repo = (Resolve-Path "$PSScriptRoot\..\..").Path
function Write-BundleArchive {
  $assetName = if ($Arch -eq 'arm64') { 'chromix-win-arm64.zip' } else { 'chromix-win-x64.zip' }
  $asset = Join-Path $Dest $assetName
  if (Test-Path -LiteralPath $asset) { Remove-Item -LiteralPath $asset -Force }
  Compress-Archive -Path $Bundle -DestinationPath $asset
  $hash = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
  "$hash  $assetName" | Set-Content -Encoding ASCII (Join-Path $Dest 'SHA256SUMS')
  Write-Host "==> $asset  sha256=$hash"
}
if ($ArchiveOnly) {
  # Validate the pre-test inventory instead of silently rebaselining a bundle
  # that might have been changed by a smoke test.
  if ((Get-Item -LiteralPath $Bundle -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Staged bundle redirects' }
  $recordPath = Join-Path $Bundle 'google-services-build.json'
  if ($ExpectedBuildRecordSHA256 -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $recordPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedBuildRecordSHA256) { throw 'Pre-test build receipt changed during validation' }
  $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
  $items = @(Get-ChildItem -LiteralPath $Bundle -Recurse -Force)
  if ($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) { throw 'Bundle contains a reparse point' }
  $files = @($items | Where-Object { -not $_.PSIsContainer -and $_.FullName -ne (Join-Path $Bundle 'google-services-build.json') })
  if ($files.Count -ne @($record.files.PSObject.Properties).Count) { throw 'Staged bundle inventory changed during validation' }
  foreach ($file in $files) {
    $name = $file.FullName.Substring($Bundle.Length + 1).Replace('\','/')
    if (-not $record.files.$name -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $record.files.$name) {
      throw "Staged bundle changed during validation: $name"
    }
  }
  Write-BundleArchive
  return
}
if ([IO.Path]::GetDirectoryName($Bundle).TrimEnd('\','/') -cne $Dest.TrimEnd('\','/') -or [IO.Path]::GetFileName($Bundle) -cne 'chromix') { throw 'Unexpected packaging directory' }
if (Test-Path -LiteralPath $Bundle) {
  if ((Get-Item -LiteralPath $Bundle -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Packaging target redirects' }
  Remove-Item -LiteralPath $Bundle -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $Bundle | Out-Null
Copy-Item (Join-Path $Repo "LICENSE") (Join-Path $Bundle "LICENSE.chromix")
$chromiumLicense = Join-Path (Split-Path (Split-Path $Out -Parent) -Parent) "LICENSE"
if (-not (Test-Path $chromiumLicense)) {
  throw "Chromium license is missing: $chromiumLicense"
}
Copy-Item $chromiumLicense (Join-Path $Bundle "LICENSE.chromium")
$serviceMetadata = Join-Path (Split-Path (Split-Path (Split-Path $Out -Parent) -Parent) -Parent) "google-services-source.json"
if (Test-Path -LiteralPath $serviceMetadata -PathType Leaf) {
  $serviceVariant = Get-Content -LiteralPath $serviceMetadata -Raw | ConvertFrom-Json
  if ($serviceVariant.variant -cne 'google-services-self-use') { throw 'Unsupported Google-service metadata' }
  Copy-Item -LiteralPath $serviceMetadata -Destination (Join-Path $Bundle 'google-services-source.json')
  if ($serviceVariant.build_variant -cin @('fingerprint-modes-win155', 'fingerprint-modes-win156', 'fingerprint-modes-win157', 'fingerprint-modes-win158', 'fingerprint-modes-win159')) {
    # Include the contract before the immutable pre-validation inventory is made.
    $capabilities = Join-Path $Repo 'build/fingerprint-modes-capabilities.json'
    $contract = Get-Content -LiteralPath $capabilities -Raw | ConvertFrom-Json
    if ($contract.build_variant -cne $serviceVariant.build_variant -or $contract.schema_version -ne 1 -or $contract.chromium_version -cne $serviceVariant.chromium_version) {
      throw 'Fingerprint-mode capability contract does not match this build'
    }
    Copy-Item -LiteralPath $capabilities -Destination (Join-Path $Bundle 'fingerprint-modes-capabilities.json')
    $nativeKey = 'build/native-browser-capabilities.json'
    $expectedNative = $serviceVariant.preparation_inputs.$nativeKey
    if ($expectedNative) {
      $nativePath = Join-Path $Repo $nativeKey
      if ($expectedNative -cnotmatch '^[0-9a-f]{64}$' -or
          (Get-FileHash -LiteralPath $nativePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedNative) {
        throw 'Native browser contract differs from the prepared source receipt'
      }
      $native = Get-Content -LiteralPath $nativePath -Raw | ConvertFrom-Json
      if ($native.schema_version -ne 1 -or $native.contract -cne 'shardx-native-browser-v1' -or
          $native.chromium_version -cne $serviceVariant.chromium_version) {
        throw 'Native browser contract does not match this kernel'
      }
      Copy-Item -LiteralPath $nativePath -Destination (Join-Path $Bundle 'native-browser-capabilities.json')
    }
    $cookieKey = 'build/native-cookie-capabilities.json'
    $expectedCookie = $serviceVariant.preparation_inputs.$cookieKey
    if ($expectedCookie) {
      $cookiePath = Join-Path $Repo $cookieKey
      if ($expectedCookie -cnotmatch '^[0-9a-f]{64}$' -or
          (Get-FileHash -LiteralPath $cookiePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedCookie) {
        throw 'Native cookie contract differs from the prepared source receipt'
      }
      $cookie = Get-Content -LiteralPath $cookiePath -Raw | ConvertFrom-Json
      if ($cookie.schema_version -ne 1 -or $cookie.contract -cne 'shardx-native-cookie-v1' -or
          $cookie.chromium_version -cne $serviceVariant.chromium_version -or
          $cookie.build_variant -cne $serviceVariant.build_variant) {
        throw 'Native cookie contract does not match this kernel'
      }
      Copy-Item -LiteralPath $cookiePath -Destination (Join-Path $Bundle 'native-cookie-capabilities.json')
    }
    if ($contract.lite_retirement) {
      if ($contract.lite_retirement.manifest -cne 'retirement-manifest.json') { throw 'Unexpected retirement manifest path' }
      $retirementKey = 'patches/lite-win156/retirement-manifest.json'
      $retirement = Join-Path $Repo $retirementKey
      $expectedRetirement = $serviceVariant.preparation_inputs.$retirementKey
      if ($expectedRetirement -notmatch '^[0-9a-f]{64}$' -or
          (Get-FileHash -LiteralPath $retirement -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedRetirement) {
        throw 'Retirement contract does not match the prepared source receipt'
      }
      Copy-Item -LiteralPath $retirement -Destination (Join-Path $Bundle 'retirement-manifest.json')
    }
    $gpuBinding = Join-Path $Repo 'build/gpu-binding-capabilities.json'
    $catalogKey = 'build/font-catalog-key.json'
    if ($serviceVariant.preparation_inputs.PSObject.Properties.Name -contains $catalogKey) {
      $catalogPath = Join-Path $Repo $catalogKey
      if ((Get-FileHash -LiteralPath $catalogPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $serviceVariant.preparation_inputs.$catalogKey) { throw 'External font catalog trust anchor changed after source preparation' }
      Copy-Item -LiteralPath $catalogPath -Destination (Join-Path $Bundle 'font-catalog-key.json')
    }
    if (Test-Path -LiteralPath $gpuBinding -PathType Leaf) {
      Copy-Item -LiteralPath $gpuBinding -Destination (Join-Path $Bundle 'gpu-binding-capabilities.json')
    }
  }
}

# Additional font assets are explicit engine fixtures, not an evidenced Windows
# country installation. They are not staged into the default candidate bundle.

$required = @(
  "chrome.exe", "chrome.dll", "chrome_elf.dll",
  "chrome_100_percent.pak", "chrome_200_percent.pak", "resources.pak",
  "icudtl.dat", "libEGL.dll", "libGLESv2.dll"
)
foreach ($name in $required) {
  $source = Join-Path $Out $name
  if (-not (Test-Path $source)) { throw "required runtime file is missing: $source" }
  Copy-Item $source (Join-Path $Bundle $name)
}

$snapshot = @("v8_context_snapshot.bin", "snapshot_blob.bin") |
  Where-Object { Test-Path (Join-Path $Out $_) } |
  Select-Object -First 1
if (-not $snapshot) { throw "no V8 snapshot blob found in $Out" }
Copy-Item (Join-Path $Out $snapshot) (Join-Path $Bundle $snapshot)

$locales = Join-Path $Out "locales"
if (-not (Test-Path $locales)) { throw "required locales directory is missing: $locales" }
Copy-Item $locales (Join-Path $Bundle "locales") -Recurse

foreach ($name in @(
  "chrome_proxy.exe", "chrome_wer.dll", "chrome_crashpad_handler.exe",
  "d3dcompiler_47.dll", "dxcompiler.dll", "dxil.dll",
  "vk_swiftshader.dll", "vk_swiftshader_icd.json", "vulkan-1.dll"
)) {
  $source = Join-Path $Out $name
  if (Test-Path $source) { Copy-Item $source (Join-Path $Bundle $name) }
}

$manifests = @(Get-ChildItem $Out -File -Filter "*.manifest" -ErrorAction SilentlyContinue)
if ($manifests.Count -eq 0) { throw "required side-by-side manifest is missing from $Out" }
foreach ($manifest in $manifests) { Copy-Item $manifest.FullName (Join-Path $Bundle $manifest.Name) }
Get-ChildItem $Out -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
  ForEach-Object { Copy-Item $_.FullName (Join-Path $Bundle $_.Name) -Recurse }

$runtimeCandidates = @(
  (Join-Path $Out "msvcp140.dll"),
  (Join-Path $Out "vcruntime140.dll"),
  (Join-Path $Out "vcruntime140_1.dll"),
  (Join-Path $Out "concrt140.dll")
)
foreach ($source in $runtimeCandidates) {
  if (Test-Path $source) { Copy-Item $source (Join-Path $Bundle (Split-Path $source -Leaf)) }
}

if ($Arch -eq "arm64") {
  foreach ($name in @("msvcp140.dll", "vcruntime140.dll", "msvcp140_atomic_wait.dll", "vccorlib140.dll")) {
    $source = Join-Path $Out $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "ARM64 VC143 runtime is missing: $source" }
    Copy-Item $source (Join-Path $Bundle $name) -Force
  }
}

@'
@echo off
"%~dp0chrome.exe" %*
'@ | Set-Content -Encoding ASCII (Join-Path $Bundle "chromix.cmd")

$dll = Join-Path $Bundle "chrome.dll"
$bytes = [IO.File]::ReadAllBytes($dll)
$ascii = [Text.Encoding]::ASCII.GetString($bytes)
$utf16 = [Text.Encoding]::Unicode.GetString($bytes)
$requiredMarkers = @("uxr-webgl-vendor", "uxr-webgl-renderer")
# Desktop x86 GPU personas are not an ARM64 build identity requirement.
if ($Arch -eq "x64") { $requiredMarkers += @(
  "Google Inc. (Intel)",
  "ANGLE (Intel, Intel(R) UHD Graphics 770",
  "Google Inc. (NVIDIA)",
  "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
  "Google Inc. (AMD)",
  "ANGLE (AMD, AMD Radeon(TM) Graphics"
) }
foreach ($marker in $requiredMarkers) {
  if ($ascii.Contains($marker) -or $utf16.Contains($marker)) {
    continue
  }
  if ($marker.StartsWith("ANGLE (NVIDIA,")) {
    throw "chrome.dll contains forbidden WebGL identity marker: $marker"
  }
  throw "chrome.dll is missing required WebGL persona marker: $marker"
}
Write-Host "==> chrome.dll WebGL persona marker scan passed"

if ($Arch -eq "arm64") {
  python (Join-Path $Repo "tools\verify_windows_bundle.py") --bundle $Bundle --arch $Arch
  if ($LASTEXITCODE -ne 0) { throw "Windows ARM64 bundle metadata verification failed" }
}
if (Test-Path -LiteralPath $serviceMetadata -PathType Leaf) {
  python -B (Join-Path $Repo 'tools\write_google_services_build_record.py') --bundle $Bundle --work (Split-Path $serviceMetadata -Parent) --gn-args (Join-Path $Out 'args.gn')
  if ($LASTEXITCODE -ne 0) { throw 'Google-service build receipt generation failed' }
}
if (-not $SkipArchive) { Write-BundleArchive }
