#Requires -Version 7.0
param(
  [ValidateSet('Build','Acquire','Extract','Prepare','Configure','Compile','Bundle','Verify','Archive','Diagnose','Checkpoint','Result')][string]$Phase = 'Build',
  [ValidateSet('fresh','resume','upgrade')][string]$Operation = 'fresh',
  [ValidateRange(1,99)][int]$Stage = 1,
  [string]$SourceRun = '',
  [ValidateRange(0,99)][int]$SourceStage = 0
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Security build requires a disposable GitHub-hosted Windows runner; local builds are forbidden.'
}
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$root = 'C:\c'
$work = 'C:\c\chromix'
$src = Join-Path $work 'src'
$out = Join-Path $src 'out\Default'
$evidence = 'C:\security-evidence'
$parts = 'C:\security-parts'
$restore = 'C:\security-restore'
$upstreamCache = 'C:\security-upstream'
$statePath = Join-Path $evidence 'stage-state.json'
$preflight = Join-Path $evidence 'checkpoint-preflight.json'
$version = '159.0.8154.112'
$utf8 = [Text.UTF8Encoding]::new($false)
$seven = (Get-Command 7z.exe -ErrorAction Stop).Source
$python = (Get-Command python.exe -ErrorAction Stop).Source
$pwsh = (Get-Command pwsh.exe -ErrorAction Stop).Source
function Output([string]$Name,[string]$Value) {
  if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "$Name=$Value" }
}
function Json([string]$Path,$Data) {
  [IO.File]::WriteAllText($Path, ($Data | ConvertTo-Json -Depth 30) + "`n", $utf8)
}
function Assert-Plain([string]$Path) {
  $cursor = [IO.Path]::GetFullPath($Path)
  while ($cursor) {
    if (Test-Path -LiteralPath $cursor) {
      if ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'CI path redirects' }
    }
    $cursor = [IO.Path]::GetDirectoryName($cursor)
  }
}
function Checked([scriptblock]$Command) {
  & $Command
  if ($LASTEXITCODE -ne 0) { throw "Checked command failed: $LASTEXITCODE" }
}
function Select-WindowsRustCompiler(
  [string]$SourceRoot,
  [string]$WindowsSha256 = 'd95b555f69bdd5e4e65be8dea8354a32881908b10a3d4e8744049453a96b859c',
  [string]$LinuxSha256 = '8cc6609131114d5dc33834ddd6d48f86a4954e43d835cfc05c9a057e791bcd6c'
) {
  $toolchain = Join-Path $SourceRoot 'third_party\rust-toolchain'
  $native = Join-Path $toolchain 'bin\rustc.exe'
  $shadow = Join-Path $toolchain 'bin\rustc'
  $stored = Join-Path $toolchain 'rustc.linux-x64'
  foreach ($path in @($native,$shadow,$stored)) { Assert-Plain $path }

  # These are the driver bytes from the pinned Windows Rust package and the
  # original Chromium 159 source archive. Windows CreateProcess tries a bare
  # filename before appending .exe when Chromium's stdlib action starts rustc.
  $windowsHash = (Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($windowsHash -cne $WindowsSha256) {
    throw 'Unexpected Windows Rust compiler'
  }
  $active = Test-Path -LiteralPath $shadow
  $saved = Test-Path -LiteralPath $stored
  if ($active -and $saved) { throw 'Ambiguous Linux Rust compiler copies' }
  $linuxHash = $null
  if ($active -or $saved) {
    $original = if ($active) { $shadow } else { $stored }
    $linuxHash = (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($linuxHash -cne $LinuxSha256) {
      throw 'Unexpected extensionless Rust compiler'
    }
    if ($active) { Move-Item -LiteralPath $shadow -Destination $stored -ErrorAction Stop }
  }
  return @{windows_compiler_sha256=$windowsHash;archived_linux_compiler_sha256=$linuxHash}
}
function Write-MetagenHostArgs([string]$SourceRoot,[string]$OutputPath) {
  $library = Join-Path $SourceRoot 'third_party\llvm-build\Release+Asserts\bin\libclang.dll'
  $bindings = Join-Path $SourceRoot 'third_party\llvm-libclang\bindings\python'
  Assert-Plain $library
  Assert-Plain $bindings
  if (-not (Test-Path -LiteralPath $library -PathType Leaf) -or -not (Test-Path -LiteralPath $bindings -PathType Container)) {
    throw 'The Windows LLVM shared library and metagen bindings location are required'
  }
  # V8 requires both absolute GN arguments to select native libclang. The
  # metagen preflight provisions the matching Python bytes and probes the
  # library actually selected by Ninja before any browser compilation.
  $pair = @(
    ('v8_metagen_libclang_so = "' + [IO.Path]::GetFullPath($library).Replace('\','/') + '"')
    ('v8_metagen_libclang_bindings_dir = "' + [IO.Path]::GetFullPath($bindings).Replace('\','/') + '"')
  )
  [IO.File]::WriteAllText($OutputPath, ($pair -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
}
foreach ($path in @($root,$work,$src,$out,$evidence,$parts,$restore,$upstreamCache)) { Assert-Plain $path }
$null = New-Item -ItemType Directory -Path $evidence -Force

# These transition helpers are tested independently without running the CI entry point.
function Assert-PhasePredecessor([System.Collections.IDictionary]$State,[string]$NextPhase) {
  $order = @('Acquire','Extract','Prepare','Configure','Compile','Bundle','Verify','Archive')
  $index = [Array]::IndexOf($order, $NextPhase)
  if ($index -lt 0) { throw 'Unknown phase' }
  if ($State.status -in @('failed','budget-stop','candidate-created')) { throw 'Stage is already terminal' }
  $completed = @($State.completed)
  if ($completed.Count -ne $index) { throw 'Phase skipped or repeated' }
  for ($i = 0; $i -lt $index; $i++) {
    if ($completed[$i] -cne $order[$i]) { throw 'Phase completion order is invalid' }
  }
}
function Get-StageContinuation([System.Collections.IDictionary]$State,[bool]$CandidateDelivered,[bool]$ManifestDelivered,[bool]$RetainCheckpoint=$false) {
  $finished = $CandidateDelivered -and $State.status -ceq 'candidate-created' -and $State.finished -eq $true -and @($State.completed)[-1] -ceq 'Archive'
  $resume = -not $finished -and $State.status -ceq 'budget-stop' -and $State.resume_safe -eq $true -and $ManifestDelivered
  return @{ finished=$finished; resume_needed=$resume; checkpoint_ready=$ManifestDelivered; retention_failed=($finished -and $RetainCheckpoint -and -not $ManifestDelivered) }
}
function Get-CheckpointDiskBudget([System.Collections.IDictionary]$Manifest,[object[]]$VolumeArtifacts=@()) {
  [long]$transferBytes = 0
  foreach ($part in @($Manifest.parts)) {
    if ([long]$part.bytes -le 0) { throw 'Invalid transfer volume size' }
    $transferBytes += [long]$part.bytes
  }
  $knownTree = $Manifest.Contains('tree_bytes')
  [long]$treeBytes = if ($knownTree) { $Manifest.tree_bytes } else { 0 }
  if ($transferBytes -le 0 -or $knownTree -and $treeBytes -le 0) { throw 'Invalid checkpoint disk budget' }
  [long]$downloadBytes = 0
  foreach ($artifact in $VolumeArtifacts) {
    if ([long]$artifact.size_in_bytes -le 0) { throw 'Invalid checkpoint artifact size' }
    $downloadBytes += [long]$artifact.size_in_bytes
  }
  if ($VolumeArtifacts.Count -and $VolumeArtifacts.Count -ne @($Manifest.parts).Count) { throw 'Incomplete checkpoint artifact sizes' }
  # gh may temporarily spool the signed ZIP downloads. They are on C: and
  # are released before the tree is extracted. Keep the full build reserve.
  return @{ compressed_bytes=$transferBytes; uncompressed_bytes=$treeBytes; tree_size_known=$knownTree;
    required_free_bytes=($transferBytes + $treeBytes + 24GB);
    download_artifact_bytes=$downloadBytes; split_build_required_bytes=([Math]::Max($treeBytes,$downloadBytes) + 24GB);
    split_transfer_required_bytes=($transferBytes + 1MB) }
}
function Test-SecondaryBuildVolume($BuildVolume,$TransferVolume) {
  if (@($BuildVolume).Count -ne 1 -or @($TransferVolume).Count -ne 1 -or
      -not $BuildVolume.UniqueId -or -not $TransferVolume.UniqueId -or
      $BuildVolume.UniqueId -ieq $TransferVolume.UniqueId -or
      $BuildVolume.DriveLetter -ine 'C' -or $TransferVolume.DriveLetter -ine 'D' -or
      $TransferVolume.DriveType -ine 'Fixed' -or $TransferVolume.FileSystem -notin @('NTFS','ReFS')) { return $false }
  return $true
}
function Select-CheckpointOutputRoot([long]$MinimumFree,[long]$Free,$BuildVolume,$TransferVolume) {
  if ($MinimumFree -lt 24GB) { throw 'Invalid checkpoint reserve' }
  if ($Free -ge $MinimumFree) { return 'C:\security-parts' }
  if ((Test-SecondaryBuildVolume $BuildVolume $TransferVolume) -and
      [long]$TransferVolume.SizeRemaining -ge $MinimumFree) { return 'D:\security-parts' }
}
function Select-CheckpointTransferRoot([System.Collections.IDictionary]$Budget,$BuildVolume,$TransferVolume) {
  if ($Budget.available_bytes -ge $Budget.required_free_bytes) { return 'C:\security-restore' }
  if (-not $Budget.tree_size_known -or -not $Budget.download_artifact_bytes -or
      -not (Test-SecondaryBuildVolume $BuildVolume $TransferVolume)) { return }
  # D: holds the verified 7z volumes, their ownership and manifest receipts.
  if ($Budget.available_bytes -ge $Budget.split_build_required_bytes -and
      [long]$TransferVolume.SizeRemaining -ge $Budget.split_transfer_required_bytes) { return 'D:\security-restore' }
}
function Clear-HostedToolSpace([switch]$ForLargerCheckpoint) {
  # This allowlist is only reached behind the hosted-runner guard; never use
  # pipeline output or user input to construct recursive removal targets.
  $targets = if ($ForLargerCheckpoint) {
    # Both directories are preinstalled by windows-2022. Neither toolchain
    # is used by the Windows x64 Chromium build or its native tests.
    @('C:\Julia','C:\mingw32')
  } else {
    @('C:\Android','C:\Program Files\Android','C:\ghcup','C:\Miniconda3','C:\Program Files\LLVM')
  }
  foreach ($literal in $targets) {
    if (Test-Path -LiteralPath $literal) {
      Assert-Plain $literal
      $resolved = (Resolve-Path -LiteralPath $literal).Path.TrimEnd('\')
      if ($resolved -cne $literal) { throw 'Unexpected hosted-runner cleanup resolution' }
      Remove-Item -LiteralPath $resolved -Recurse -Force
    }
  }
}
function Save-State {
  $temporary = $statePath + '.tmp'
  Json $temporary $state
  Move-Item -LiteralPath $temporary -Destination $statePath -Force
}
function Read-State {
  if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { throw 'Prior phase state is missing' }
  $saved = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json -AsHashtable
  if ($saved.schema_version -ne 2 -or $saved.stage -ne $Stage -or
      $saved.run_id -cne $env:GITHUB_RUN_ID -or $saved.source_commit -cne $env:GITHUB_SHA) {
    throw 'Phase state belongs to another job or source'
  }
  return $saved
}
if ($Phase -eq 'Result') {
  $result = @{ finished=$false; resume_needed=$false; checkpoint_ready=$false; retention_failed=$false }
  if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    $saved = Read-State
    $result = Get-StageContinuation $saved ($env:CANDIDATE_OUTCOME -ceq 'success') ($env:MANIFEST_OUTCOME -ceq 'success') ($env:RETAIN_CHECKPOINT -ceq 'true')
  }
  Output finished ($result.finished.ToString().ToLowerInvariant())
  Output resume_needed ($result.resume_needed.ToString().ToLowerInvariant())
  Output checkpoint_ready ($result.checkpoint_ready.ToString().ToLowerInvariant())
  if ($result.retention_failed) { throw 'Candidate delivered, but the requested reusable checkpoint is incomplete; retained-cache requirement failed.' }
  return
}
if ($Phase -eq 'Diagnose') {
  Output diagnostic 'false'
  $saved = Read-State
  # This path never advances state, sets finished, or creates an accepted asset.
  # The helper checks the pre-verification inventory and source identity again.
  $diagnosticOutput = Join-Path 'C:\unaccepted-runtime' ("s$Stage")
  Assert-Plain $diagnosticOutput
  Checked { & $python -B -X utf8 (Join-Path $repo 'tools\stage_unaccepted_runtime.py') `
    --repo $repo --bundle 'C:\c\dist\chromix' --evidence $evidence `
    --state $statePath --output $diagnosticOutput }
  $diagnostic = Get-Content -LiteralPath (Join-Path $diagnosticOutput 'diagnostic.json') -Raw | ConvertFrom-Json
  if ($diagnostic.accepted -ne $false -or $diagnostic.not_for_activation -ne $true) { throw 'Diagnostic acceptance marker is invalid' }
  Output diagnostic 'true'
  return
}
if ($Phase -eq 'Checkpoint') {
  Output checkpoint 'false'
  Output parts '0'
  Output resume_safe 'false'
  if (-not (Test-Path -LiteralPath $statePath) -or -not (Test-Path -LiteralPath $work)) { return }
  $saved = Read-State
  # Incomplete extraction/migration is reproducible from the original donor;
  # its small diagnostics are useful, a giant non-resumable archive is not.
  if ($saved.resume_safe -ne $true) {
    Json (Join-Path $evidence 'checkpoint-skipped.json') @{ reason='source-not-resume-safe'; status=$saved.status; phase=$saved.phase }
    Write-Host 'Retaining diagnostics and the original donor; partial source is not resume-safe.'
    return
  }
  Json (Join-Path $work 'security-phase-state.json') $saved
  $treeBytes = (Get-ChildItem -LiteralPath $work -File -Force -Recurse | Measure-Object Length -Sum).Sum
  $minimumFree = [Math]::Max(24GB, [Math]::Ceiling($treeBytes * 0.25 + 5GB))
  $free = (Get-PSDrive C).Free
  $buildVolume = $null
  $transferVolume = $null
  if ($free -lt $minimumFree) {
    $buildVolume = Get-Volume -DriveLetter C -ErrorAction SilentlyContinue
    $transferVolume = Get-Volume -DriveLetter D -ErrorAction SilentlyContinue
  }
  $parts = Select-CheckpointOutputRoot $minimumFree $free $buildVolume $transferVolume
  Json (Join-Path $evidence 'checkpoint-disk-budget.json') @{
    tree_bytes=$treeBytes; required_free_bytes=$minimumFree; available_bytes=$free
    secondary_available_bytes=$transferVolume.SizeRemaining; destination=$parts
  }
  if (-not $parts) { throw 'Insufficient free space to preserve the complete checkpoint' }
  Assert-Plain $parts
  if (Test-Path -LiteralPath $parts) { throw 'Checkpoint destination already exists; refusing duplicate compression' }
  $null = New-Item -ItemType Directory -Path $parts
  Push-Location $root
  try {
    Checked { & $seven a -v8g -mx=1 -mtc=on (Join-Path $parts 'tree.7z') chromix -bsp0 | Select-Object -Last 8 }
  } finally { Pop-Location }
  $manifestArgs = @('-B','-X','utf8',(Join-Path $repo 'tools\security_checkpoint.py'),'create',
    '--repo',$repo,'--work',$work,'--parts',$parts,'--stage',"$Stage",'--output',(Join-Path $parts 'checkpoint.json'),
    '--tree-bytes',"$([long]$treeBytes)")
  $manifestArgs += '--resume-safe'
  Checked { & $python @manifestArgs }
  $count = @(Get-ChildItem -LiteralPath $parts -Filter 'tree.7z.*' -File).Count
  Output parts_root ($parts.Replace('\','/'))
  Output parts "$count"
  Output checkpoint 'true'
  Output resume_safe 'true'
  return
}

if (-not $env:SECURITY_JOB_STARTED) { throw 'The worker must record the total job budget before checkout' }
$started = [DateTimeOffset]::Parse($env:SECURITY_JOB_STARTED)
$deadline = $started.AddMinutes(300) # 55 minutes remain for checkpoint compression/upload.
if ($Phase -in @('Build','Acquire')) {
  if (Test-Path -LiteralPath $statePath) { throw 'Acquisition cannot overwrite existing phase state' }
  $state = [ordered]@{ schema_version=2; stage=$Stage; run_id=$env:GITHUB_RUN_ID; source_commit=$env:GITHUB_SHA;
    operation=$Operation; source_run=$SourceRun; source_stage=$SourceStage; status='running'; phase='Acquire';
    resume_safe=$false; finished=$false; completed=@(); timings=@{}; command_number=0 }
  Save-State
} else {
  $state = Read-State
  if ($state.operation -cne $Operation -or $state.source_run -cne $SourceRun -or $state.source_stage -ne $SourceStage) {
    throw 'Phase operation or donor changed within the runner'
  }
}
Output finished 'false'
Output proceed 'false'
function Get-OwnedCommandStatus([int]$ExitCode,[System.Collections.IDictionary]$Receipt) {
  if (-not $Receipt -or -not $Receipt.Contains('cleanup_errors') -or
      $Receipt.cleanup_errors -isnot [array] -or $Receipt.timed_out -isnot [bool]) { return 'unsafe' }
  if (@($Receipt.cleanup_errors).Count -gt 0) { return 'unsafe' }
  if ($ExitCode -eq 124 -and $Receipt.timed_out -eq $true -and $null -eq $Receipt.exit_code) { return 'budget-stop' }
  if ($Receipt.timed_out -eq $true) { return 'unsafe' }
  if ($ExitCode -eq 0 -and $Receipt.exit_code -eq 0) { return 'success' }
  return 'failed'
}
function Get-NinjaFailureSummary([string]$Log) {
  $failures = [Collections.Generic.List[object]]::new()
  $diagnostics = [Collections.Generic.List[object]]::new()
  $lineNumber = 0
  foreach ($line in [IO.File]::ReadLines($Log)) {
    $lineNumber++
    $plainLine = [regex]::Replace($line, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    if ($plainLine.StartsWith('FAILED:')) {
      $failures.Add(@{ line=$lineNumber; target=$plainLine.Substring(7).Trim() })
    }
    if ($diagnostics.Count -lt 8 -and $plainLine -match '(?:^|:\s+)(?:fatal\s+)?error(?:\s+[A-Z]+[0-9]+)?:') {
      $diagnostics.Add(@{ line=$lineNumber; message=$plainLine.Substring(0,[Math]::Min(1200,$plainLine.Length)) })
    }
  }
  return @{ count=$failures.Count; failures=@($failures.ToArray()); diagnostics=@($diagnostics.ToArray());
    log_sha256=(Get-FileHash -LiteralPath $Log -Algorithm SHA256).Hash.ToLowerInvariant();
    needs_source_fix=($failures.Count -gt 0) }
}
function Get-OwnedFailureSummary([string]$Label,[int]$ExitCode,$Receipt,[string]$Log) {
  $safeLabel = if ($Label -cmatch '^[a-z0-9-]{1,64}$') { $Label } else { 'owned-command' }
  $failedChecks = [Collections.Generic.List[string]]::new()
  $exceptionType = ''
  $trustedSummary = $safeLabel -cin @('native-browser-runtime','native-cookie-runtime','native-session-runtime','security-runtime',
    'google-runtime','accept-native-browser-tests','accept-native-cookie-tests','accept-native-passkey','accept-fingerprint')
  if (Test-Path -LiteralPath $Log -PathType Leaf) {
    foreach ($line in @(Get-Content -LiteralPath $Log -Tail 24 -ErrorAction SilentlyContinue)) {
      if ($line.Length -gt 16384) { continue }
      if ($line -cmatch '^([A-Za-z_][A-Za-z0-9_.]{0,63}(?:Error|Exception))(?::|$)') { $exceptionType=$Matches[1] }
      if (-not $trustedSummary) { continue }
      try { $summary = $line | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { continue }
      if ($summary -isnot [Collections.IDictionary]) { continue }
      foreach ($name in @($summary.failed)) {
        if ($failedChecks.Count -lt 8 -and $name -is [string] -and $name -cmatch '^[A-Za-z0-9_.:/-]{1,100}$') {
          if (-not $failedChecks.Contains($name)) { $failedChecks.Add($name) }
        }
      }
    }
  }
  $hasReceipt = $Receipt -is [Collections.IDictionary]
  return @{ label=$safeLabel; exit_code=$ExitCode; timed_out=($hasReceipt -and $Receipt.timed_out -eq $true);
    cleanup_error_count=$(if ($hasReceipt) {@($Receipt.cleanup_errors).Count} else {0});
    exception_type=$exceptionType; failed_checks=@($failedChecks.ToArray()) }
}
function Write-OwnedFailureAnnotation([string]$Label,[string]$Status,[int]$ExitCode,$Receipt,[string]$Log) {
  $summary=Get-OwnedFailureSummary $Label $ExitCode $Receipt $Log
  $logName=[IO.Path]::GetFileName($Log)
  if ($logName -cnotmatch '^[0-9]{3}-[a-z0-9-]{1,64}\.log$') { $logName='owned-command.log' }
  # Never forward arbitrary exception messages, URLs, cookie values, or protocol
  # payloads. Full original evidence remains in the separately retained log.
  $message="step=$($summary.label); status=$Status; exit=$ExitCode; timed_out=$($summary.timed_out); cleanup_errors=$($summary.cleanup_error_count); log=$logName"
  if ($summary.exception_type) { $message += "; exception=$($summary.exception_type)" }
  if ($summary.failed_checks.Count) { $message += '; failed_checks=' + ($summary.failed_checks -join ',') }
  $message=$message.Substring(0,[Math]::Min(1200,$message.Length)).Replace('%','%25').Replace("`r",'%0D').Replace("`n",'%0A')
  Write-Output "::error title=Owned verification command::$message"
}
function Invoke-Owned([string]$Label,[string[]]$Command,[int]$LimitSeconds=18000,[string]$WorkingDirectory=$repo,[switch]$GitHubReadToken) {
  $remaining = [int]($deadline - [DateTimeOffset]::UtcNow).TotalSeconds
  if ($remaining -lt 30) { throw 'SECURITY_BUDGET_STOP' }
  $limit = [Math]::Min($LimitSeconds, $remaining)
  $state.command_number++
  Save-State
  $stem = '{0:D3}-{1}' -f $state.command_number,$Label
  $log = Join-Path $evidence "$stem.log"
  $report = Join-Path $evidence "$stem.json"
  $tokenOption = @()
  if ($GitHubReadToken) { $tokenOption += '--github-read-token' }
  & $python -B -X utf8 (Join-Path $repo 'tools\security_run.py') --cwd $WorkingDirectory --timeout $limit --log $log --report $report @tokenOption -- @Command
  $rc = $LASTEXITCODE
  $receipt = $null
  try { $receipt = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json -AsHashtable } catch { }
  $commandStatus = Get-OwnedCommandStatus $rc $receipt
  if ($commandStatus -eq 'unsafe') {
    $state.resume_safe = $false
    Save-State
    Write-OwnedFailureAnnotation $Label $commandStatus $rc $receipt $log
    throw "Owned command cleanup or receipt is unverified: $Label"
  }
  if ($Label -ceq 'ninja') {
    # -k20 deliberately compiles other useful targets after a failed edge.
    # A later timeout must not hide that failure and loop the same source.
    $ninjaFailures = Get-NinjaFailureSummary $log
    Json (Join-Path $evidence 'ninja-failures.json') $ninjaFailures
    if ($ninjaFailures.needs_source_fix) {
      $state.needs_source_fix = $true
      $state.failed_targets = $ninjaFailures.failures
      Save-State
      $commandStatus = 'failed'
    }
    if ($commandStatus -eq 'failed') {
      # Later useful compiles can push the actual error out of the log tail.
      # Publish bounded, escaped diagnostics before slow checkpoint retention.
      # Keep the complete original log and digest as the authoritative evidence.
      foreach ($diagnostic in $ninjaFailures.diagnostics) {
        $message=([string]$diagnostic.message).Replace('%','%25').Replace("`r",'%0D').Replace("`n",'%0A')
        Write-Output "::error title=Native compiler::$message"
      }
    }
  }
  if ($commandStatus -eq 'budget-stop') { throw 'SECURITY_BUDGET_STOP' }
  if ($commandStatus -ne 'success') {
    Write-OwnedFailureAnnotation $Label $commandStatus $rc $receipt $log
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 35 }
    throw "Security stage command failed: $Label ($rc)"
  }
}

function Invoke-VerificationPlan([object[]]$Steps) {
  if (-not $Steps -or $Steps.Count -lt 1) { throw 'Empty verification step inventory' }
  $results = [ordered]@{}
  $failures = [Collections.Generic.List[string]]::new()
  $stopped = ''
  foreach ($step in $Steps) {
    $label = [string]$step.label
    if ($label -cnotmatch '^[a-z0-9-]+$' -or $results.Contains($label)) { throw 'Invalid verification step inventory' }
    if ($stopped) {
      $results[$label] = @{label=$label;status='skipped';reason=$stopped}
      continue
    }
    $blocked = @(foreach ($dependency in $step.depends) {
      if (-not $results.Contains($dependency) -or $results[$dependency].status -cne 'passed') { $dependency }
    })
    if ($blocked.Count) {
      $results[$label] = @{label=$label;status='skipped';reason='dependency-failed';dependencies=$blocked}
      continue
    }
    try {
      Invoke-Owned $label $step.command
      $results[$label] = @{label=$label;status='passed'}
    } catch {
      if ($_.Exception.Message -ceq 'SECURITY_BUDGET_STOP') {
        $results[$label] = @{label=$label;status='budget-stop'}
        $stopped = 'budget-exhausted'
      } else {
        $failures.Add($label)
        # Detailed command logs already exist; do not echo untrusted exception
        # text or Cookie values into this orchestration receipt.
        $results[$label] = @{label=$label;status='failed';errorType=$_.Exception.GetType().Name}
        if ($state.resume_safe -eq $false) { $stopped = 'cleanup-unverified' }
      }
    }
  }
  $incomplete = @($results.Values | Where-Object status -ne 'passed').Count
  $status = if ($failures.Count) {'failed'} elseif ($stopped) {'budget-stop'} elseif ($incomplete) {'failed'} else {'passed'}
  Json (Join-Path $evidence 'verification-results.json') @{schema_version=1;status=$status;checks=@($results.Values)}
  # A known test failure must never turn into an automatic budget continuation.
  if ($failures.Count) { throw ('SECURITY_VERIFICATION_FAILED: ' + ($failures -join ', ')) }
  if ($stopped) { throw 'SECURITY_BUDGET_STOP' }
  if ($incomplete) { throw 'SECURITY_VERIFICATION_INCOMPLETE' }
}

function Confirm-HostedCompilerPrerequisites {
  # Fail on missing host prerequisites before transferring a multi-GB tree.
  # Cleanup precedes this call, so installation also has its real disk budget.
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'Visual Studio discovery tool is missing' }
  $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if ($LASTEXITCODE -ne 0 -or -not $vs) { throw 'Visual Studio x64 C++ toolchain is missing' }
  Invoke-Owned 'sdk-prerequisite' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\ensure-windows-sdk.ps1",'-Arch','x64','-ChromiumVersion',$version,'-Install')
}

function Set-CompilerEnvironment([switch]$WithoutSourceTools) {
  $env:DEPOT_TOOLS_WIN_TOOLCHAIN = '0'
  $env:DEPOT_TOOLS_METRICS = '0'
  $env:DEPOT_TOOLS_COLLECT_METRICS = '0'
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (-not $vs) { throw 'Visual Studio x64 C++ toolchain is missing' }
  $devcmd = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
  $vsenv = & $env:ComSpec /d /s /c "`"$devcmd`" -arch=x64 -host_arch=x64 -winsdk=10.0.28000.0 >nul && set"
  if ($LASTEXITCODE -ne 0) { throw 'Visual Studio environment failed' }
  foreach ($line in $vsenv) { if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process') } }
  if (-not $WithoutSourceTools) {
    $env:PATH = "$(Join-Path $src 'third_party\llvm-build\Release+Asserts\bin');$(Join-Path $src 'third_party\ninja');$(Join-Path $src 'third_party\node\win');$env:PATH"
    & "$PSScriptRoot\configure-node.ps1" -NodePath (Join-Path $src 'third_party\node\win\node.exe')
    if ($state.ninja) { $env:NINJA = $state.ninja }
  }
}
function Invoke-SecurityPhase([string]$CurrentPhase) {
  Assert-PhasePredecessor $state $CurrentPhase
  $phaseStarted = [DateTimeOffset]::UtcNow
  $state.phase = $CurrentPhase
  Save-State
  if ([int]($deadline - $phaseStarted).TotalSeconds -lt 30) { throw 'SECURITY_BUDGET_STOP' }
  switch ($CurrentPhase) {
    'Acquire' {
      $pins = & "$PSScriptRoot\read-platform-pins.ps1" -Repo $repo
      if ($pins.ChromiumVersion -cne $version -or
          $pins.UngoogledCommit -cne 'f14b2da7fafc8546ae2b303fcbb5df360ecb04a3' -or
          $pins.UngoogledWindowsCommit -cne '605b889833622c8886334b148c7719ddaef1b856') { throw 'Security lane target pins differ' }
      if (Test-Path -LiteralPath $work) { throw 'Acquisition requires a fresh runner work path' }
      if ($Operation -in @('resume','upgrade')) {
        if (-not $SourceRun) { throw 'Checkpoint acquisition requires a numeric donor run' }
        $checkpointArgs = @('--repo',$repo,'--run',$SourceRun,'--stage',"$Stage",'--source-stage',"$SourceStage")
        if ($Operation -eq 'upgrade') { $checkpointArgs += '--allow-migration' }
        Invoke-Owned 'checkpoint-preflight' (@($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_checkpoint.py'),'preflight') + $checkpointArgs + @('--output',$preflight)) -GitHubReadToken
        Clear-HostedToolSpace
        Confirm-HostedCompilerPrerequisites
        $admitted = Get-Content -LiteralPath $preflight -Raw | ConvertFrom-Json -AsHashtable
        $diskBudget = Get-CheckpointDiskBudget $admitted.manifest $admitted.volume_artifacts
        $diskBudget.available_bytes = (Get-PSDrive C).Free
        $buildVolume = $null
        $transferVolume = $null
        if ($diskBudget.available_bytes -lt $diskBudget.required_free_bytes) {
          $buildVolume = Get-Volume -DriveLetter C -ErrorAction SilentlyContinue
          $transferVolume = Get-Volume -DriveLetter D -ErrorAction SilentlyContinue
        }
        $diskBudget.secondary_available_bytes = [long]$transferVolume.SizeRemaining
        $diskBudget.secondary_filesystem = [string]$transferVolume.FileSystem
        $diskBudget.secondary_volume_distinct = [bool]($buildVolume.UniqueId -and $transferVolume.UniqueId -and $buildVolume.UniqueId -ine $transferVolume.UniqueId)
        $restore = Select-CheckpointTransferRoot $diskBudget $buildVolume $transferVolume
        if (-not $restore) {
          $diskBudget.available_before_extra_cleanup_bytes = $diskBudget.available_bytes
          Clear-HostedToolSpace -ForLargerCheckpoint
          $diskBudget.available_bytes = (Get-PSDrive C).Free
          $restore = Select-CheckpointTransferRoot $diskBudget $buildVolume $transferVolume
        }
        $diskBudget.transfer_root = $restore
        Json (Join-Path $evidence 'download-disk-budget.json') $diskBudget
        if (-not $restore) { throw 'Insufficient free disk space for checkpoint transfer, known source size and build reserve' }
        Assert-Plain $restore
        $state.checkpoint_transfer_root = $restore
        Save-State
        $priorTemp = $env:TEMP
        $priorTmp = $env:TMP
        try {
          if ($restore -ceq 'D:\security-restore') {
            $downloadTemp = 'C:\security-transfer-temp'
            Assert-Plain $downloadTemp
            $null = New-Item -ItemType Directory -Path $downloadTemp -Force
            $env:TEMP = $downloadTemp
            $env:TMP = $downloadTemp
          }
          Invoke-Owned 'checkpoint-download' (@($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_checkpoint.py'),'restore') + $checkpointArgs + @('--destination',$restore,'--preflight-file',$preflight)) -GitHubReadToken
        } finally {
          $env:TEMP = $priorTemp
          $env:TMP = $priorTmp
        }
      } else {
        if ($SourceRun -or $SourceStage -ne 0) { throw 'A fresh native source cannot adopt a checkpoint donor' }
        Clear-HostedToolSpace
        Confirm-HostedCompilerPrerequisites
      }
    }
    'Extract' {
      if ($Operation -in @('resume','upgrade')) {
        $restore = $state.checkpoint_transfer_root
        if ($restore -cnotin @('C:\security-restore','D:\security-restore')) { throw 'Unexpected checkpoint transfer root' }
        Assert-Plain $restore
        $layoutPath = Join-Path $evidence 'checkpoint-archive-layout.json'
        Invoke-Owned 'checkpoint-archive-list' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_checkpoint.py'),'verify-archive','--archive',(Join-Path $restore 'tree.7z.001'),'--sevenzip',$seven,'--output',$layoutPath)
        $layout = Get-Content -LiteralPath $layoutPath -Raw | ConvertFrom-Json
        if ([long]$layout.uncompressed_bytes -le 0) { throw 'Checkpoint archive does not declare a positive source size' }
        [long]$requiredExtractionSpace = [long]$layout.uncompressed_bytes + 24GB
        $availableExtractionSpace = (Get-PSDrive C).Free
        Json (Join-Path $evidence 'extract-disk-budget.json') @{ required_free_bytes=$requiredExtractionSpace; available_bytes=$availableExtractionSpace; uncompressed_bytes=$layout.uncompressed_bytes }
        if ($availableExtractionSpace -lt $requiredExtractionSpace) { throw 'Insufficient free disk space to extract the source and retain build reserve' }
        $null = New-Item -ItemType Directory -Path $root -Force
        Invoke-Owned 'checkpoint-extract' @($seven,'x',(Join-Path $restore 'tree.7z.001'),"-o$root",'-y','-bsp0')
        Invoke-Owned 'checkpoint-tree' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_checkpoint.py'),'verify-tree','--work',$work,'--manifest',(Join-Path $restore 'checkpoint.json'))
        if ($Operation -eq 'upgrade') {
          Invoke-Owned 'migration-source' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_migration.py'),'verify-source','--repo',$repo,'--work',$work,'--manifest',(Join-Path $restore 'checkpoint.json'))
        }
        $origin = Join-Path $work '.security-origin'
        $null = New-Item -ItemType Directory -Path $origin -Force
        Copy-Item -LiteralPath (Join-Path $restore 'checkpoint.json') -Destination (Join-Path $origin "checkpoint-$SourceRun-s$SourceStage.json")
        Assert-Plain $restore
        if ((Resolve-Path -LiteralPath $restore).Path -cne $restore) { throw 'Unexpected restore cleanup path' }
        Remove-Item -LiteralPath $restore -Recurse -Force
      } else {
        $null = New-Item -ItemType Directory -Path $work -Force
      }
    }
    'Prepare' {
      # The environment inspection must see the same SDK/VS inputs as GN and
      # Ninja. Install once, after the donor transfer has already been admitted.
      Invoke-Owned 'sdk' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\ensure-windows-sdk.ps1",'-Arch','x64','-ChromiumVersion',$version,'-Install')
      Set-CompilerEnvironment -WithoutSourceTools
      $state.sdk_ready = $true
      Save-State
      if ($Operation -eq 'fresh') {
        Invoke-Owned 'base-prepare' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\prepare-ungoogled.ps1",'-Root',$work,'-Repo',$repo,'-Arch','x64',
          '-Profile','lite','-DeadlineEpoch',"$($deadline.ToUnixTimeSeconds())",'-ReserveMinutes','10')
      }
      if ($Operation -eq 'fresh') {
        $core = Join-Path $work 'tooling\ungoogled-chromium'
        $windows = Join-Path $work 'tooling\ungoogled-chromium-windows'
        Invoke-Owned 'domain-substitution' @($python,'-B','-X','utf8',(Join-Path $core 'utils\domain_substitution.py'),'apply',
          '-r',(Join-Path $core 'domain_regex.list'),'-f',(Join-Path $windows 'domain_substitution.list'),
          '-c',(Join-Path $work 'domain_substitution_cache.tar.gz'),$src)
      }
      $patch = Join-Path $src 'third_party\git\usr\bin\patch.exe'
      # Fresh and resumed sources must satisfy the same native source contract.
      $prepareArgs = @($python,'-B','-X','utf8',(Join-Path $repo 'tools\prepare_google_services.py'),
        '--repo',$repo,'--work',$work,'--patch-bin',$patch,'--profile','lite')
      if ($Operation -eq 'upgrade') { $prepareArgs += '--reuse-prepared-domains' }
      Invoke-Owned 'verify-complete-product-source' $prepareArgs
      if ($Operation -eq 'upgrade') {
        Invoke-Owned 'migration-target' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_migration.py'),'verify-target','--repo',$repo,'--work',$work)
      }
    }
    'Configure' {
      if ($state.sdk_ready -ne $true) { throw 'Native SDK preparation was not completed' }
      Set-CompilerEnvironment
      Json (Join-Path $evidence 'rust-host.json') (Select-WindowsRustCompiler $src)
      $null = New-Item -ItemType Directory -Path $out -Force
      $metagenHost = Join-Path $evidence 'metagen-host.gn'
      Write-MetagenHostArgs $src $metagenHost
      $merge = @($python,'-B','-X','utf8',(Join-Path $repo 'tools\merge_gn_args.py'),(Join-Path $out 'args.gn'))
      $merge += @(
        (Join-Path $work 'tooling\ungoogled-chromium\flags.gn'),(Join-Path $work 'tooling\ungoogled-chromium-windows\flags.windows.gn'),
        (Join-Path $repo 'build\args.windows.gn'),(Join-Path $repo 'build\args.security.gn'),$metagenHost)
      Invoke-Owned 'merge-gn' $merge
      Invoke-Owned 'record-gn-before-tools' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_build_record.py'),
        '--repo',$repo,'--work',$work,'--output',(Join-Path $evidence 'build-inputs-before-gn.json'))
      $state.resume_safe = $true
      Save-State
      $ninja = Join-Path $src 'third_party\ninja\ninja.exe'
      if (-not (Test-Path -LiteralPath (Join-Path $src 'third_party\rust-toolchain\bin\bindgen.exe'))) {
        Invoke-Owned 'bindgen' @($python,'-B','-X','utf8',(Join-Path $src 'tools\rust\build_bindgen.py'),'--skip-test') -WorkingDirectory $src
      }
      Invoke-Owned 'build-crubit' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\build-crubit.ps1",'-Src',$src)
      $gn = Join-Path $out 'gn.exe'
      if (-not (Test-Path -LiteralPath $gn)) {
        Invoke-Owned 'gn-bootstrap' @($python,'-B','-X','utf8',(Join-Path $src 'tools\gn\bootstrap\bootstrap.py'),'-o',$gn,'--skip-generate-buildfiles') -WorkingDirectory $src
      }
      Invoke-Owned 'metagen-configure' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\install_windows_metagen_bindings.py'),
        '--configure','--src',$src,'--out',$out,'--chromium-version',$version)
      Invoke-Owned 'gn-generate' @($gn,'gen',$out,"--root=$src",'--fail-on-unused-args')
      Invoke-Owned 'metagen-verify' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\install_windows_metagen_bindings.py'),
        '--src',$src,'--out',$out,'--ninja',$ninja,'--chromium-version',$version,'--download')
      Invoke-Owned 'record-gn-before-compile' @($python,'-B','-X','utf8',(Join-Path $repo 'tools\security_build_record.py'),
        '--repo',$repo,'--work',$work,'--output',(Join-Path $evidence 'build-inputs.json'))
      Invoke-Owned 'rust-stdlib' @($ninja,'-C',$out,'obj/build/rust/std/libstd.rlib',
        'win_clang_x64_for_rust_host_build_tools/obj/build/rust/std/libstd.rlib')
      Invoke-Owned 'pending-actions' @($ninja,'-C',$out,'-n','chrome','native_passkey_unittests','uxr_surface_modes_tests')
      $state.ninja = $ninja
      $state.gn = $gn
    }
    'Compile' {
      Set-CompilerEnvironment
      $ninja = $state.ninja
      if (-not $ninja -or -not (Test-Path -LiteralPath $ninja -PathType Leaf)) { throw 'Configured Ninja is missing' }
      $resources = & $python -B -X utf8 (Join-Path $repo 'tools\build_resources.py') | ConvertFrom-Json
      if ($LASTEXITCODE -ne 0) { throw 'Resource sizing failed' }
      Json (Join-Path $evidence 'resources.json') $resources
      $env:NINJA_STATUS = '[%f/%t] active=%r rate=%c/s elapsed=%es '
      $state.status = 'running'; Save-State
      Invoke-Owned 'ninja' @($ninja,'-C',$out,'-j',"$($resources.ninja_jobs)",'-k','20','chrome','native_passkey_unittests','uxr_surface_modes_tests')
    }
    'Bundle' {
      Set-CompilerEnvironment
      Invoke-Owned 'package' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\package-win.ps1",'-Out',$out,'-Dest','C:\c\dist','-Arch','x64','-SkipArchive')
      $bundle = 'C:\c\dist\chromix'
      $state.build_hash = (Get-FileHash -LiteralPath (Join-Path $bundle 'google-services-build.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    'Verify' {
      Set-CompilerEnvironment
      $bundle = 'C:\c\dist\chromix'
      # Collect every independent result from this expensive compiled candidate.
      # Dependent acceptors run only after their actual producer succeeded.
      $checks = @(
      @{label='native-passkey';command=@($pwsh,'-NoProfile','-File',"$PSScriptRoot\run-native-passkey-tests.ps1",'-Executable',(Join-Path $out 'native_passkey_unittests.exe'),
        '-Summary',(Join-Path $evidence 'native-passkey-unittests.json'),'-Log',(Join-Path $evidence 'native-passkey.log'),
        '-Receipt',(Join-Path $evidence 'native-passkey-launcher.json'),'-WorkingDirectory',$src,'-BuildRecord',(Join-Path $bundle 'google-services-build.json'))}
      # Reuse the already linked profile harness; do not build all Chrome unit_tests.
      @{label='native-browser-tests';command=@($pwsh,'-NoProfile','-File',"$PSScriptRoot\run-native-passkey-tests.ps1",'-Executable',(Join-Path $out 'native_passkey_unittests.exe'),
        '-Summary',(Join-Path $evidence 'native-browser-unittests.json'),'-Log',(Join-Path $evidence 'native-browser-tests.log'),
        '-Receipt',(Join-Path $evidence 'native-browser-launcher.json'),'-WorkingDirectory',$src,'-TestFilter','ShardXNativeBrowserTest.*','-BuildRecord',(Join-Path $bundle 'google-services-build.json'))}
      @{label='accept-native-browser-tests';depends=@('native-browser-tests');command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\native_compiled_evidence.py'),
        '--summary',(Join-Path $evidence 'native-browser-unittests.json'),'--launcher',(Join-Path $evidence 'native-browser-launcher.json'),
        '--build-record',(Join-Path $bundle 'google-services-build.json'),'--kind','browser')}
      @{label='native-browser-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_native_browser_runtime.py'),
        '--browser',(Join-Path $bundle 'chrome.exe'),'--source-record',(Join-Path $evidence 'build-inputs.json'),'--report',(Join-Path $evidence 'native-browser-runtime.json'))}
      @{label='native-cookie-tests';command=@($pwsh,'-NoProfile','-File',"$PSScriptRoot\run-native-passkey-tests.ps1",'-Executable',(Join-Path $out 'native_passkey_unittests.exe'),
        '-Summary',(Join-Path $evidence 'native-cookie-unittests.json'),'-Log',(Join-Path $evidence 'native-cookie-tests.log'),
        '-Receipt',(Join-Path $evidence 'native-cookie-launcher.json'),'-WorkingDirectory',$src,'-TestFilter','ShardXNativeCookieTest.*','-BuildRecord',(Join-Path $bundle 'google-services-build.json'))}
      @{label='accept-native-cookie-tests';depends=@('native-cookie-tests');command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\native_compiled_evidence.py'),
        '--summary',(Join-Path $evidence 'native-cookie-unittests.json'),'--launcher',(Join-Path $evidence 'native-cookie-launcher.json'),
        '--build-record',(Join-Path $bundle 'google-services-build.json'),'--kind','cookie')}
      @{label='native-cookie-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_native_cookie_runtime.py'),
        '--browser',(Join-Path $bundle 'chrome.exe'),'--source-record',(Join-Path $evidence 'build-inputs.json'),'--report',(Join-Path $evidence 'native-cookie-runtime.json'))}
      @{label='native-session-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_native_session_runtime.py'),
        '--browser',(Join-Path $bundle 'chrome.exe'),'--source-record',(Join-Path $evidence 'build-inputs.json'),'--report',(Join-Path $evidence 'native-session-runtime.json'))}
      @{label='webrtc-document-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_webrtc_document_loopback_runtime.py'),
        '--browser',(Join-Path $bundle 'chrome.exe'),'--source-record',(Join-Path $evidence 'build-inputs.json'),
        '--report',(Join-Path $evidence 'webrtc-document-runtime.json'),'--turn-helper',(Join-Path $evidence 'webrtc-turn-fixture.exe'))}
      @{label='browser-smoke';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_windows_bundle.py'),'--bundle',$bundle,'--arch','x64','--native','--version',$version,'--report',(Join-Path $evidence 'candidate-smoke.json'))}
      @{label='security-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_security_runtime.py'),
        '--browser',(Join-Path $bundle 'chrome.exe'),'--source-record',(Join-Path $evidence 'build-inputs.json'),'--report',(Join-Path $evidence 'security-runtime.json'))}
      @{label='accept-security-runtime';depends=@('security-runtime');command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_google_services_candidate.py'),
        '--security-tests-json',(Join-Path $evidence 'security-runtime.json'),'--source-record',(Join-Path $evidence 'build-inputs.json'),
        '--bundle',$bundle,'--build-variant','fingerprint-modes-win159')}
      @{label='google-runtime';command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_google_services_runtime.py'),'--browser',(Join-Path $bundle 'chrome.exe'),'--report',(Join-Path $evidence 'google-services-runtime.json'))}
      @{label='fingerprint-runtime';command=@($pwsh,'-NoProfile','-File',"$PSScriptRoot\verify-fingerprint-modes.ps1",'-Out',$out,'-Bundle',$bundle,'-Report',(Join-Path $evidence 'fingerprint-modes-validation.json'))}
      @{label='accept-native-passkey';depends=@('native-passkey');command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\native_compiled_evidence.py'),
        '--summary',(Join-Path $evidence 'native-passkey-unittests.json'),'--launcher',(Join-Path $evidence 'native-passkey-launcher.json'),
        '--build-record',(Join-Path $bundle 'google-services-build.json'),'--kind','passkey')}
      @{label='accept-fingerprint';depends=@('fingerprint-runtime');command=@($python,'-B','-X','utf8',(Join-Path $repo 'tools\verify_google_services_candidate.py'),
        '--fingerprint-tests-json',(Join-Path $evidence 'fingerprint-modes-validation.json'),'--bundle',$bundle,'--build-variant','fingerprint-modes-win159')}
      )
      Invoke-VerificationPlan $checks
    }
    'Archive' {
      Set-CompilerEnvironment
      Invoke-Owned 'archive' @($pwsh,'-NoProfile','-File',"$PSScriptRoot\package-win.ps1",'-Out',$out,'-Dest','C:\c\dist','-Arch','x64','-ArchiveOnly','-ExpectedBuildRecordSHA256',$state.build_hash)
      # Keep the artifact verifier's outer receipts beside the archive. These copies
      # are outside the immutable browser bundle and therefore do not rebaseline it.
      foreach ($name in @('build-inputs.json','native-passkey-unittests.json','native-passkey-launcher.json',
          'native-browser-unittests.json','native-browser-launcher.json','native-browser-runtime.json',
          'native-cookie-unittests.json','native-cookie-launcher.json','native-cookie-runtime.json',
          'native-session-runtime.json','native-session-runtime.events.jsonl','native-session-runtime.build.log',
          'webrtc-document-runtime.json',
          'verification-results.json',
          'candidate-smoke.json','google-services-runtime.json','security-runtime.json','fingerprint-modes-validation.json',
          'modes-native.json','modes-runtime.json','fingerprint-modes-capabilities.json')) {
        Copy-Item -LiteralPath (Join-Path $evidence $name) -Destination (Join-Path 'C:\c\dist' $name)
      }
      $sessionDiagnostic = Join-Path $evidence 'native-session-runtime.debug.log'
      if (Test-Path -LiteralPath $sessionDiagnostic -PathType Leaf) {
        Copy-Item -LiteralPath $sessionDiagnostic -Destination 'C:\c\dist\native-session-runtime.debug.log'
      }
      $webrtcDiagnostic = Join-Path $evidence 'webrtc-document-runtime.debug.log'
      if (Test-Path -LiteralPath $webrtcDiagnostic -PathType Leaf) {
        Copy-Item -LiteralPath $webrtcDiagnostic -Destination 'C:\c\dist\webrtc-document-runtime.debug.log'
      }
      Copy-Item -LiteralPath (Join-Path $work 'google-services-source.json') -Destination 'C:\c\dist\google-services-source.json'
      $state.finished = $true; $state.status = 'candidate-created'
    }
  }
  $state.completed = @($state.completed) + $CurrentPhase
  $state.timings[$CurrentPhase] = @{ started_at=$phaseStarted.ToString('o'); finished_at=[DateTimeOffset]::UtcNow.ToString('o'); seconds=([DateTimeOffset]::UtcNow-$phaseStarted).TotalSeconds }
  Save-State
  Json (Join-Path $evidence ("phase-" + $CurrentPhase.ToLowerInvariant() + '.json')) @{ phase=$CurrentPhase; status='completed'; timing=$state.timings[$CurrentPhase]; resume_safe=$state.resume_safe }
}
try {
  $phases = if ($Phase -eq 'Build') { @('Acquire','Extract','Prepare','Configure','Compile','Bundle','Verify','Archive') } else { @($Phase) }
  foreach ($item in $phases) { Invoke-SecurityPhase $item }
  Output proceed 'true'
  Output finished ($state.finished.ToString().ToLowerInvariant())
  Output resume_safe ($state.resume_safe.ToString().ToLowerInvariant())
} catch {
  $state.status = if ($_.Exception.Message -eq 'SECURITY_BUDGET_STOP') { 'budget-stop' } else { 'failed' }
  $state.error = $_.Exception.Message
  Save-State
  Json (Join-Path $evidence ("phase-" + $state.phase.ToLowerInvariant() + '.json')) @{ phase=$state.phase; status=$state.status; error=$state.error; resume_safe=$state.resume_safe }
  Output proceed 'false'
  Output resume_safe ($state.resume_safe.ToString().ToLowerInvariant())
  if ($state.status -ne 'budget-stop') { throw }
  Write-Host 'Stage budget reached; later phases are skipped and the prepared state is preserved.'
  # The Actions pwsh wrapper observes the native exit code even after this
  # timeout has been handled. Only the deliberate budget stop is successful.
  $global:LASTEXITCODE = 0
}
