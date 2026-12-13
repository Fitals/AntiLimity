param(
    [string]$TargetHome = "",
    [Alias("Silent")]
    [switch]$NonInteractive,
    [switch]$NoRestart,
    [switch]$KeepMemory
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$AntiLimityVersion = "0.1.1"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($TargetHome)) {
    $TargetHome = $env:USERPROFILE
}
$TargetHome = $TargetHome.TrimEnd('\')

$GeminiDir    = Join-Path $TargetHome ".gemini"
$ConfigDir    = Join-Path $GeminiDir  "config"
$ScriptsDir   = Join-Path $ConfigDir  "scripts"
$RulesDir     = Join-Path $ConfigDir  "rules"
$SkillsDir    = Join-Path $ConfigDir  "skills"
$WorkflowsDir = Join-Path $ConfigDir  "workflows"

function Show-Popup([string]$title, [string]$body, [string]$icon = "Information") {
    if ($NonInteractive) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $mbIcon = [System.Windows.Forms.MessageBoxIcon]::$icon
        [void][System.Windows.Forms.MessageBox]::Show($body, $title, [System.Windows.Forms.MessageBoxButtons]::OK, $mbIcon)
    } catch {}
}

function Copy-TreeMerge([string]$src, [string]$dst) {
    if (-not (Test-Path -LiteralPath $dst)) {
        New-Item -ItemType Directory -Path $dst -Force | Out-Null
    }
    foreach ($entry in Get-ChildItem -LiteralPath $src -Force) {
        $target = Join-Path $dst $entry.Name
        if ($entry.PSIsContainer) {
            Copy-TreeMerge $entry.FullName $target
        } else {
            Copy-Item -LiteralPath $entry.FullName -Destination $target -Force
        }
    }
}

function Remove-FileBestEffort([string]$targetFile) {
    if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) { return }
    try {
        Remove-Item -LiteralPath $targetFile -Force -ErrorAction Stop
    } catch {
        $oldBak = "$targetFile.old." + [guid]::NewGuid().ToString("N").Substring(0, 8)
        try {
            Move-Item -LiteralPath $targetFile -Destination $oldBak -Force -ErrorAction Stop
            Remove-Item -LiteralPath $oldBak -Force -ErrorAction SilentlyContinue
        } catch {}
    }
}

Write-Host "====================================================================" -ForegroundColor Yellow
Write-Host "   AntiLimity v$AntiLimityVersion — Uninstaller                                  " -ForegroundColor Yellow
Write-Host "====================================================================" -ForegroundColor Yellow

$BackupDir = ""
foreach ($ptrName in @("_antilimity_last_backup.txt", "_quotaguard_last_backup.txt")) {
    $ptr = Join-Path $GeminiDir $ptrName
    if (Test-Path -LiteralPath $ptr -PathType Leaf) {
        $cand = ([System.IO.File]::ReadAllText($ptr, [System.Text.Encoding]::UTF8)).Trim()
        if ($cand -and (Test-Path -LiteralPath $cand -PathType Container)) {
            $BackupDir = $cand
            break
        }
    }
}
if (-not $BackupDir -and (Test-Path -LiteralPath $GeminiDir)) {
    $latest = Get-ChildItem -LiteralPath $GeminiDir -Directory -Filter "_config_backup_*_before_*" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) { $BackupDir = $latest.FullName }
}

# Clean only ACE / QuotaGuard entries from mcp_config.json and hooks.json (preserve other MCP servers & custom hooks)
$mcpPath = Join-Path $ConfigDir "mcp_config.json"
if (Test-Path -LiteralPath $mcpPath -PathType Leaf) {
    try {
        $m = ([System.IO.File]::ReadAllText($mcpPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if ($m -and $m.PSObject.Properties["mcpServers"] -and $m.mcpServers) {
            $kept = [ordered]@{}
            foreach ($prop in $m.mcpServers.PSObject.Properties) {
                if ($prop.Name -ne "ace") { $kept[$prop.Name] = $prop.Value }
            }
            if ($kept.Count -eq 0) {
                Remove-Item -LiteralPath $mcpPath -Force
            } else {
                $outMcp = ([ordered]@{ mcpServers = $kept } | ConvertTo-Json -Depth 16) + "`n"
                [System.IO.File]::WriteAllText($mcpPath, $outMcp, $Utf8NoBom)
            }
        }
    } catch {}
}

$hooksPath = Join-Path $ConfigDir "hooks.json"
if (Test-Path -LiteralPath $hooksPath -PathType Leaf) {
    try {
        $h = ([System.IO.File]::ReadAllText($hooksPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        $keptH = [ordered]@{}
        foreach ($prop in $h.PSObject.Properties) {
            if ($prop.Name -ne "quota-guard") { $keptH[$prop.Name] = $prop.Value }
        }
        if ($keptH.Count -eq 0) {
            Remove-Item -LiteralPath $hooksPath -Force
        } else {
            [System.IO.File]::WriteAllText($hooksPath, (($keptH | ConvertTo-Json -Depth 16) + "`n"), $Utf8NoBom)
        }
    } catch { Remove-Item -LiteralPath $hooksPath -Force -ErrorAction SilentlyContinue }
}

$qgCfg = Join-Path $ConfigDir "quota_guard_config.json"
if (Test-Path -LiteralPath $qgCfg) { Remove-Item -LiteralPath $qgCfg -Force }

$installedScripts = @(
    "ace_branch.py", "ace_branch_runner.py", "ace_common.py", "ace_contracts.py",
    "ace_ext_oracle.py", "ace_fts.py", "ace_graph.py", "ace_mcp.py",
    "ace_outliner.py", "ace_pcsc.py", "ace_ps_rewrite.py", "ace_verify.py",
    "ace_vm.py", "agy_quota_audit.py", "quota_guard.py", "quota_guard_runner.py",
    "quota_media_sheets.py", "quota_guard_fast.exe", "quota_guard_events.jsonl"
)
foreach ($sf in $installedScripts) {
    $p = Join-Path $ScriptsDir $sf
    Remove-FileBestEffort $p
}
if (Test-Path -LiteralPath $ScriptsDir -PathType Container) {
    foreach ($pat in @("quota_guard_fast.exe.old*", "quota_guard_fast.exe.new*", "quota_guard_fast.compile.*.exe", "vendor_py312.old*", "vendor_py312.new*")) {
        foreach ($stale in @(Get-ChildItem -LiteralPath $ScriptsDir -Filter $pat -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $stale.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
$aceCacheDir = Join-Path $ScriptsDir "ace_cache"
if ($KeepMemory) {
    if (Test-Path -LiteralPath $aceCacheDir -PathType Container) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $aceCacheDir -Force -ErrorAction SilentlyContinue)) {
            if ($entry.Name -notin @("ace_state.db", "ace_state.db-wal", "ace_state.db-shm")) {
                Remove-Item -LiteralPath $entry.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        Write-Host "[OK] Preserved ace_cache\ace_state.db (-KeepMemory)" -ForegroundColor Green
    }
} else {
    if (Test-Path -LiteralPath $aceCacheDir) {
        Remove-Item -LiteralPath $aceCacheDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
foreach ($sub in @("src", ".venv_ace", "vendor_py312", "__pycache__")) {
    $sp = Join-Path $ScriptsDir $sub
    if (Test-Path -LiteralPath $sp) { Remove-Item -LiteralPath $sp -Recurse -Force -ErrorAction SilentlyContinue }
}
foreach ($rf in @("game-re-checklists.md", "multi-agent-orchestration.md", "glsl-spirv.md")) {
    $p = Join-Path $RulesDir $rf
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
}
foreach ($sk in @("ace-context-engine", "deep-review", "root-cause-debug")) {
    $p = Join-Path $SkillsDir $sk
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}
$wfAce = Join-Path $WorkflowsDir "ace_branch"
if (Test-Path -LiteralPath $wfAce) { Remove-Item -LiteralPath $wfAce -Recurse -Force }

# Remove installed AGENTS.md before restoring backup (restores cleanly to pre-install state)
$dstAgents = Join-Path $ConfigDir "AGENTS.md"
if (Test-Path -LiteralPath $dstAgents) { Remove-Item -LiteralPath $dstAgents -Force }

# Restore backup using Copy-TreeMerge (zero directory nesting bug)
$restoredNote = "AntiLimity v$AntiLimityVersion files have been removed."
if ($BackupDir) {
    Write-Host "[OK] Restoring configuration from backup: $BackupDir" -ForegroundColor Green
    $bakItems = @(Get-ChildItem -LiteralPath $BackupDir -Force)
    if ($bakItems.Count -gt 0) {
        Copy-TreeMerge $BackupDir $ConfigDir
        $restoredNote = "Original configuration restored from backup:`n$BackupDir"
    } else {
        # Fresh pre-install state had no prior files; remove auto-created config.json if present
        $cfgJson = Join-Path $ConfigDir "config.json"
        if (Test-Path -LiteralPath $cfgJson) { Remove-Item -LiteralPath $cfgJson -Force }
        $restoredNote = "Clean pre-install state restored (backup: $BackupDir)."
    }
}

if ($TargetHome -eq $env:USERPROFILE.TrimEnd('\')) {
    foreach ($tmpName in @("agy_quota_guard", "ace_branches", "ace_vm_artifacts", "ace_vm_worker_tmp")) {
        $tp = Join-Path $env:TEMP $tmpName
        if (Test-Path -LiteralPath $tp) { Remove-Item -LiteralPath $tp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host "[OK] Uninstall complete!" -ForegroundColor Green
Write-Host $restoredNote

if (-not $NoRestart -and -not $NonInteractive) {
    $agyRunning = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
    if ($agyRunning.Count -gt 0) {
        $ans = Read-Host "Restart Antigravity now? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match "^[YyДд]") {
            $exe = ($agyRunning | Select-Object -First 1).Path
            Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Get-Process -Name "language_server" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
            if ($exe -and (Test-Path -LiteralPath $exe)) { Start-Process -FilePath $exe }
        }
    }
}

Show-Popup "AntiLimity v$AntiLimityVersion — Uninstalled" "AntiLimity v$AntiLimityVersion has been removed.`n`n$restoredNote`n`nRestart Antigravity if it is currently running." "Information"
exit 0
