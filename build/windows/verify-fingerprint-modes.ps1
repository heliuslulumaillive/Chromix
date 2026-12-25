#Requires -Version 7.0
param(
  [Parameter(Mandatory)][string]$Out,
  [Parameter(Mandatory)][string]$Bundle,
  [Parameter(Mandatory)][string]$Report
)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$outPath = (Resolve-Path -LiteralPath $Out).Path
$bundlePath = (Resolve-Path -LiteralPath $Bundle).Path
$reportPath = [IO.Path]::GetFullPath($Report)
$destination = [IO.Path]::GetDirectoryName($reportPath)
$null = New-Item -ItemType Directory -Force -Path $destination
$nativePath = Join-Path $destination 'modes-native.json'
$runtimePath = Join-Path $destination 'modes-runtime.json'
$capabilitiesPath = Join-Path $destination 'fingerprint-modes-capabilities.json'
$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Json([string]$Path, $Value, [switch]$Compact) {
  $json = if ($Compact) { $Value | ConvertTo-Json -Depth 50 -Compress } else { $Value | ConvertTo-Json -Depth 50 }
  # Keep every field and the existing consumer's 512 KiB bound. Large formatted
  # unavailable-condition lists must not turn a passing runtime into a receipt
  # rejection merely because indentation inflated the summary.
  $text = $json + "`n"
  if ($Compact -and $utf8.GetByteCount($text) -gt 512KB) {
    throw 'Fingerprint summary exceeds the unchanged 512 KiB metadata budget'
  }
  [IO.File]::WriteAllText($Path, $text, $utf8)
}
function Test-PositiveGroups($Coverage) {
  $expected = @(
    'legacy_canvas', 'shard_canvas', 'cloak_canvas', 'shard_webgl', 'cloak_webgl',
    'shard_audio', 'shard_rects', 'shard_text', 'shard_sensors', 'shard_media',
    'memory_custom', 'hardware_profile', 'webgl_resource_limits', 'webgpu_capabilities',
    'hardware_gpu_identity', 'masked_webgl', 'native_fonts', 'font_allowlists',
    'cloak_voices', 'cloak_offset', 'cloak_text', 'native_audio', 'audio_defaults',
    'audio_channels', 'headless_screen'
  )
  if ($null -eq $Coverage) { return $false }
  $actual = @($Coverage.PSObject.Properties.Name)
  if ($actual.Count -ne $expected.Count) { return $false }
  foreach ($name in $expected) {
    if ($actual -cnotcontains $name) { return $false }
  }
  return $true
}

function File-Hash([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Use an owned hidden process, exact argument boundaries and a bounded lifetime.
# Only this process tree is terminated on timeout. No process-name cleanup.
function Invoke-OwnedCheck([string]$Executable, [string[]]$Arguments,
                           [string]$WorkingDirectory, [string]$Label,
                           [int]$TimeoutSeconds) {
  $start = [Diagnostics.ProcessStartInfo]::new()
  $start.FileName = $Executable
  $start.WorkingDirectory = $WorkingDirectory
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $start.StandardOutputEncoding = $utf8
  $start.StandardErrorEncoding = $utf8
  foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
  foreach ($key in @($start.Environment.Keys)) {
    if ($key -match '^(GH_|GITHUB_|GOOGLE_|CLOAK|OPENAI_|ANTHROPIC_|CODEX_|AWS_|AZURE_)' -or
        $key -match '(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)') {
      $null = $start.Environment.Remove($key)
    }
  }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $start
  $watch = [Diagnostics.Stopwatch]::StartNew()
  $timedOut = $false
  try {
    if (-not $process.Start()) { throw "Cannot start owned check $Label" }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    while (-not $process.WaitForExit(1000)) {
      if ($watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
        $timedOut = $true
        $process.Kill($true)
        $process.WaitForExit()
        break
      }
    }
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($stdout.Length -gt 8MB -or $stderr.Length -gt 8MB) { throw 'Owned check produced oversized evidence' }
    $stdoutPath = Join-Path $evidence "$Label.stdout.log"
    $stderrPath = Join-Path $evidence "$Label.stderr.log"
    [IO.File]::WriteAllText($stdoutPath, $stdout, $utf8)
    [IO.File]::WriteAllText($stderrPath, $stderr, $utf8)
    return [ordered]@{
      label = $Label; executable_sha256 = File-Hash $Executable
      arguments = $Arguments; exit_code = $process.ExitCode; timed_out = $timedOut
      seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 3)
      stdout_file = $stdoutPath; stdout_sha256 = File-Hash $stdoutPath
      stderr_file = $stderrPath; stderr_sha256 = File-Hash $stderrPath
      # Inline the small native output so the uploaded receipt is self-contained.
      stdout = $stdout; stderr = $stderr
      credential_environment_removed = $true
    }
  } finally { $process.Dispose() }
}

function Read-NativeGroups($Execution, [string[]]$RequiredFields) {
  if ($Execution.exit_code -ne 0 -or $Execution.timed_out) {
    throw "Native check failed: $($Execution.label)"
  }
  $records = @()
  foreach ($line in ($Execution.stdout -split "`r?`n")) {
    if (-not $line.TrimStart().StartsWith('{')) { continue }
    try { $value = $line | ConvertFrom-Json } catch { throw 'Malformed native JSON result' }
    if (-not $value.PSObject.Properties['failures'] -or
        ($value.failures -isnot [int] -and $value.failures -isnot [long]) -or
        $value.failures -ne 0) {
      throw 'Native JSON contains a failure or lacks an explicit failure count'
    }
    if ($value.PSObject.Properties['status'] -and $value.status -cne 'passed') {
      throw 'Native JSON status did not pass'
    }
    $records += $value
  }
  foreach ($name in $RequiredFields) {
    $matching = @($records | Where-Object { $_.PSObject.Properties[$name] })
    if ($matching.Count -ne 1) { throw "Native coverage group is missing or ambiguous: $name" }
    $rawCount = $matching[0].$name
    if ($rawCount -isnot [int] -and $rawCount -isnot [long]) {
      throw "Native coverage count must be an integer: $name"
    }
    $count = [double]$rawCount
    if (-not [double]::IsFinite($count) -or $count -le 0 -or $count % 1 -ne 0) {
      throw "Native coverage group did not execute: $name"
    }
  }
  if (-not @($records | Where-Object { $_.status -ceq 'passed' -and $_.configuration_checks -gt 0 }).Count) {
    throw 'Native configuration acceptance is missing'
  }
  return $records
}

foreach ($path in @($nativePath, $runtimePath, $reportPath)) {
  if (Test-Path -LiteralPath $path) { throw 'Fingerprint evidence must be fresh for this execution' }
}
function Assert-MaskFirstEquivalence($Records, $GraphicsRecord) {
  $equivalenceRecords = @($Records | Where-Object { $_.PSObject.Properties['mask_first_equivalence_cases'] })
  if ($equivalenceRecords.Count -ne 1) { throw 'Native mask-first equivalence evidence is missing or duplicated' }
  $equivalent = $equivalenceRecords[0]
  if ($equivalent.mask_first_oracle_revision -isnot [string] -or
      $equivalent.mask_first_oracle_sha256 -isnot [string] -or
      $equivalent.mask_first_oracle_revision -cne '9a06334258ed6039c597360038183f8693347e45' -or
      $equivalent.mask_first_oracle_sha256 -cne '2bcefcc4b7b8ab34b070b964a4fdd81c643e88052b48fd0c3a75cf18d8965465') {
    throw 'Native mask-first oracle identity does not match the frozen baseline'
  }
  $expected = [ordered]@{
    mask_first_equivalence_cases = 93941
    mask_first_equivalence_bytes = 439779036
    mask_first_corpus_records = 3
    mask_first_mutation_controls = 8
    mask_first_mutation_rejections = 8
    failures = 0
  }
  foreach ($name in $expected.Keys) {
    if (-not $equivalent.PSObject.Properties[$name]) { throw "Missing mask-first field: $name" }
    $value = $equivalent.$name
    if (($value -isnot [int] -and $value -isnot [long]) -or $value -ne $expected[$name]) {
      throw "Incomplete mask-first matrix or negative control: $name"
    }
  }
  if (-not $GraphicsRecord.PSObject.Properties['groups'] -or
      -not $GraphicsRecord.groups.PSObject.Properties['pixel_mask_first_equivalence']) {
    throw 'Native graphics test did not execute mask-first equivalence'
  }
  $count = $GraphicsRecord.groups.pixel_mask_first_equivalence
  if (($count -isnot [int] -and $count -isnot [long]) -or $count -ne 93941) {
    throw 'Native graphics mask-first matrix is incomplete'
  }
}

$main = [ordered]@{
  schema_version = 1; status = 'failed'; started_at = [DateTimeOffset]::UtcNow.ToString('o')
  browser_sha256 = $null; chrome_dll_sha256 = $null; files = @{}
  qualification = 'Required native and bounded loopback runtime acceptance; capability and GPU coverage limits are reported separately'
}
$native = [ordered]@{ schema_version = 1; status = 'failed'; processes = @(); groups = @{} }
$hostProcess = [Diagnostics.Process]::GetCurrentProcess()
$originalPriority = $hostProcess.PriorityClass
try {
  $evidence = Join-Path $destination ("modes-native-evidence-" + [Guid]::NewGuid().ToString('N'))
  $null = New-Item -ItemType Directory -Path $evidence
  $executable = Join-Path $outPath 'uxr_surface_modes_tests.exe'
  $browser = Join-Path $bundlePath 'chrome.exe'
  $dll = Join-Path $bundlePath 'chrome.dll'
  $node = $env:FINGERPRINT_TEST_NODE
  if (-not $node -or -not (Test-Path -LiteralPath $node -PathType Leaf)) {
    throw 'FINGERPRINT_TEST_NODE must name the pinned Node 24 interpreter'
  }
  foreach ($path in @($executable, $browser, $dll)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'A compiled mode test or candidate payload is missing' }
  }
  $main.browser_sha256 = File-Hash $browser
  $main.chrome_dll_sha256 = File-Hash $dll
  foreach ($name in @('chrome.exe', 'chrome.dll')) {
    if ((File-Hash (Join-Path $outPath $name)) -cne (File-Hash (Join-Path $bundlePath $name))) {
      throw 'Native test output and packaged browser payload do not match'
    }
  }
  $native['browser_sha256'] = $main.browser_sha256
  $native['chrome_dll_sha256'] = $main.chrome_dll_sha256
  $sourceCapabilities = Join-Path $repo 'build\fingerprint-modes-capabilities.json'
  $null = Get-Content -LiteralPath $sourceCapabilities -Raw | ConvertFrom-Json
  Copy-Item -LiteralPath $sourceCapabilities -Destination $capabilitiesPath -Force
  $capabilitiesHash = File-Hash $sourceCapabilities
  $packagedCapabilities = Join-Path $bundlePath 'fingerprint-modes-capabilities.json'
  if (-not (Test-Path -LiteralPath $packagedCapabilities -PathType Leaf) -or
      (File-Hash $packagedCapabilities) -cne $capabilitiesHash) {
    throw 'Packaged capabilities do not match the checked-out source contract'
  }
  $fixtureRoot = Join-Path $repo 'tools\tests\fixtures'
  if (-not (Test-Path -LiteralPath $fixtureRoot -PathType Container)) { throw 'Independent golden fixtures are missing' }
  $hostProcess.PriorityClass = [Diagnostics.ProcessPriorityClass]::Normal
  $hostProcess.Refresh()
  if ($hostProcess.PriorityClass -ne [Diagnostics.ProcessPriorityClass]::Normal) {
    throw 'Cannot establish normal test-host priority'
  }
  $legacy = Invoke-OwnedCheck $executable @('--config-legacy') $outPath 'config-legacy' 120
  $native.processes += $legacy
  $native.groups['legacy'] = @(Read-NativeGroups $legacy @('configuration_checks'))
  $chromix = Invoke-OwnedCheck $executable @('--config-chromix') $outPath 'config-chromix' 120
  $native.processes += $chromix
  $native.groups['chromix'] = @(Read-NativeGroups $chromix @('configuration_checks'))
  $helpers = Invoke-OwnedCheck $executable @($fixtureRoot) $outPath 'production-helpers-and-config' 180
  $native.processes += $helpers
  $native.groups['production'] = @(Read-NativeGroups $helpers @(
      'graphics_cases', 'checks', 'gpu_checks', 'hardware_checks',
      'font_allowlist_checks', 'audio_default_checks', 'voice_compat_checks',
      'pixel_semantic_corpus_records', 'configuration_checks',
      'mask_first_equivalence_cases', 'mask_first_equivalence_bytes',
      'mask_first_corpus_records', 'mask_first_mutation_controls', 'mask_first_mutation_rejections'))
  $graphicsRecords = @($native.groups['production'] | Where-Object {
      $_.PSObject.Properties['graphics_cases'] })
  if ($graphicsRecords.Count -ne 1 -or
      -not $graphicsRecords[0].PSObject.Properties['groups'] -or
      -not $graphicsRecords[0].groups.PSObject.Properties['pixel_semantic_properties']) {
    throw 'Executed pixel semantic property coverage is missing'
  }
  $semanticChecks = $graphicsRecords[0].groups.pixel_semantic_properties
  if (($semanticChecks -isnot [int] -and $semanticChecks -isnot [long]) -or
      $semanticChecks -le 0) {
    throw 'Pixel semantic property coverage must be a positive integer'
  }
  Assert-MaskFirstEquivalence $native.groups['production'] $graphicsRecords[0]
  $native.status = 'passed'
  Write-Json $nativePath $native
  $runtime = Invoke-OwnedCheck $node @(
      (Join-Path $repo 'tools\verify_fingerprint_modes_runtime.mjs'),
      '--browser', $browser, '--report', $runtimePath, '--capabilities', $capabilitiesPath
    ) $repo 'raw-cdp-runtime' 1800
  $main['runtime_process'] = $runtime
  if ($runtime.exit_code -ne 0 -or $runtime.timed_out -or
      -not (Test-Path -LiteralPath $runtimePath -PathType Leaf)) {
    throw 'Fingerprint runtime acceptance failed; see runtime evidence'
  }
  $result = Get-Content -LiteralPath $runtimePath -Raw | ConvertFrom-Json
  if ($result.status -cne 'passed' -or $result.baseline_only -or
      $result.browser_sha256 -cne $main.browser_sha256 -or
      $result.chrome_dll_sha256 -cne $main.chrome_dll_sha256 -or
      -not @($result.checks).Count -or @($result.failed).Count -ne 0 -or
      @($result.checks | Where-Object { $_.passed -ne $true }).Count -or
      $result.full_strategy_acceptance -isnot [bool] -or $result.partial -isnot [bool] -or
      $result.partial -eq $result.full_strategy_acceptance -or
      -not $result.positive_acceptance -or
      -not (Test-PositiveGroups $result.positive_acceptance) -or
      $result.positive_acceptance.headless_screen.status -cne 'observed_pass' -or
      @($result.positive_acceptance.PSObject.Properties | Where-Object {
          $_.Value.status -notin @('observed_pass', 'not_tested')
        }).Count) {
    throw 'Runtime report is incomplete, failed, or bound to another browser'
  }
  if ((File-Hash $sourceCapabilities) -cne $capabilitiesHash -or
      (File-Hash $capabilitiesPath) -cne $capabilitiesHash -or
      (File-Hash $packagedCapabilities) -cne $capabilitiesHash) {
    throw 'Capabilities manifest changed during validation'
  }
  if ((File-Hash $browser) -cne $main.browser_sha256 -or
      (File-Hash $dll) -cne $main.chrome_dll_sha256) {
    throw 'Candidate bytes changed during fingerprint validation'
  }
  foreach ($name in @('modes-native.json', 'modes-runtime.json', 'fingerprint-modes-capabilities.json')) {
    $main.files[$name] = File-Hash (Join-Path $destination $name)
  }
  $main['required_runtime_checks'] = @($result.checks).Count
  $main['not_tested'] = $result.not_tested
  $main['coverage_limits'] = $result.coverage_limits
  $main['positive_acceptance'] = $result.positive_acceptance
  $main['full_strategy_acceptance'] = $result.full_strategy_acceptance
  $main['partial'] = $result.partial
  $main.status = 'passed'
} catch {
  $main['error'] = $_.Exception.Message
  $native['completed_at'] = [DateTimeOffset]::UtcNow.ToString('o')
  if ($native.status -ne 'passed') { $native['error'] = $_.Exception.Message }
  if (-not (Test-Path -LiteralPath $nativePath)) { Write-Json $nativePath $native }
  throw
} finally {
  try { $hostProcess.PriorityClass = $originalPriority } catch {
    $main.status = 'failed'; $main['priority_restore_error'] = $_.Exception.Message
  }
  $hostProcess.Dispose()
  $main['completed_at'] = [DateTimeOffset]::UtcNow.ToString('o')
  Write-Json $reportPath $main -Compact
}
