param(
    [string]$TargetHome = "",
    [Alias("Silent")]
    [switch]$NonInteractive,
    [switch]$NoRestart,
    [switch]$KeepMemory,
    [switch]$RollbackLastUpgrade
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$AntiLimityVersion = "0.1.4.1"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($TargetHome)) {
    $TargetHome = $env:USERPROFILE
}
if ($TargetHome.Length -gt 3) {
    $TargetHome = $TargetHome.TrimEnd('\')
}

$GeminiDir    = Join-Path $TargetHome ".gemini"
$ConfigDir    = Join-Path $GeminiDir  "config"
$ScriptsDir   = Join-Path $ConfigDir  "scripts"
$RulesDir     = Join-Path $ConfigDir  "rules"
$SkillsDir    = Join-Path $ConfigDir  "skills"
$WorkflowsDir = Join-Path $ConfigDir  "workflows"
$UiDir        = Join-Path $ConfigDir  "ui"
$PluginsDir   = Join-Path $ConfigDir  "plugins"

function Show-Popup([string]$title, [string]$body, [string]$icon = "Information") {
    if ($NonInteractive) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $mbIcon = [System.Windows.Forms.MessageBoxIcon]::$icon
        [void][System.Windows.Forms.MessageBox]::Show($body, $title, [System.Windows.Forms.MessageBoxButtons]::OK, $mbIcon)
    } catch {}
}

function Clear-ReadOnlyAttr([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            $item.Attributes = $item.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
    } catch {}
}

function Clear-ReadOnlyTree([string]$dirPath) {
    if (-not (Test-Path -LiteralPath $dirPath)) { return }
    Clear-ReadOnlyAttr $dirPath
    try {
        foreach ($it in @(Get-ChildItem -LiteralPath $dirPath -Recurse -Force -ErrorAction SilentlyContinue)) {
            if (($it.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
                try { $it.Attributes = $it.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly) } catch {}
            }
        }
    } catch {}
}

function Write-Utf8NoBom([string]$path, [string]$content) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmp = "$path.tmp.$PID." + [guid]::NewGuid().ToString("N").Substring(0, 8)
    try {
        [System.IO.File]::WriteAllText($tmp, $content, $Utf8NoBom)
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Clear-ReadOnlyAttr $path
            [System.IO.File]::Replace($tmp, $path, $null)
        } else {
            Move-Item -LiteralPath $tmp -Destination $path -Force
        }
    } catch {
        Clear-ReadOnlyAttr $path
        if (Test-Path -LiteralPath $tmp -PathType Leaf) {
            Copy-Item -LiteralPath $tmp -Destination $path -Force
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        } else {
            [System.IO.File]::WriteAllText($path, $content, $Utf8NoBom)
        }
    } finally {
        if (Test-Path -LiteralPath $tmp -PathType Leaf) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Copy-FileSafe([string]$srcFile, [string]$dstFile) {
    $dir = Split-Path -Parent $dstFile
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmp = "$dstFile.tmp.$PID." + [guid]::NewGuid().ToString("N").Substring(0, 8)
    try {
        Copy-Item -LiteralPath $srcFile -Destination $tmp -Force
        Clear-ReadOnlyAttr $tmp
        if (Test-Path -LiteralPath $dstFile -PathType Leaf) {
            Clear-ReadOnlyAttr $dstFile
            [System.IO.File]::Replace($tmp, $dstFile, $null)
        } else {
            Move-Item -LiteralPath $tmp -Destination $dstFile -Force
        }
    } catch {
        Clear-ReadOnlyAttr $dstFile
        Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
        Clear-ReadOnlyAttr $dstFile
    } finally {
        if (Test-Path -LiteralPath $tmp -PathType Leaf) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Copy-TreeMerge([string]$src, [string]$dst) {
    if (-not (Test-Path -LiteralPath $dst)) {
        New-Item -ItemType Directory -Path $dst -Force | Out-Null
    }
    foreach ($entry in @(Get-ChildItem -LiteralPath $src -Force)) {
        $target = Join-Path $dst $entry.Name
        if ($entry.PSIsContainer) {
            Copy-TreeMerge $entry.FullName $target
        } else {
            Copy-FileSafe $entry.FullName $target
        }
    }
}

function Remove-FileBestEffort([string]$targetFile) {
    if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) { return }
    Clear-ReadOnlyAttr $targetFile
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
$ptrPriority = if ($RollbackLastUpgrade) {
    @("_antilimity_last_backup.txt", "_antilimity_preinstall_backup.txt", "_quotaguard_last_backup.txt")
} else {
    @("_antilimity_preinstall_backup.txt", "_antilimity_last_backup.txt", "_quotaguard_last_backup.txt")
}
foreach ($ptrName in $ptrPriority) {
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

# Clean only ACE / QuotaGuard entries from mcp_config.json and hooks.json (preserve sibling top-level keys, other MCP servers & custom hooks)
$mcpPath = Join-Path $ConfigDir "mcp_config.json"
if (Test-Path -LiteralPath $mcpPath -PathType Leaf) {
    try {
        $m = ([System.IO.File]::ReadAllText($mcpPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if ($m) {
            $outRoot = [ordered]@{}
            $siblingCount = 0
            foreach ($topProp in $m.PSObject.Properties) {
                if ($topProp.Name -ne "mcpServers") {
                    $outRoot[$topProp.Name] = $topProp.Value
                    $siblingCount++
                }
            }
            $kept = [ordered]@{}
            $hadServersProp = $false
            if ($m.PSObject.Properties["mcpServers"] -and $m.mcpServers) {
                $hadServersProp = $true
                foreach ($prop in $m.mcpServers.PSObject.Properties) {
                    if ($prop.Name -ne "ace") { $kept[$prop.Name] = $prop.Value }
                }
            }
            if ($kept.Count -eq 0 -and $siblingCount -eq 0) {
                Remove-FileBestEffort $mcpPath
            } else {
                if ($kept.Count -gt 0 -or $hadServersProp) {
                    $outRoot["mcpServers"] = $kept
                }
                $outMcp = ($outRoot | ConvertTo-Json -Depth 16) + "`n"
                Write-Utf8NoBom $mcpPath $outMcp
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
            Remove-FileBestEffort $hooksPath
        } else {
            Write-Utf8NoBom $hooksPath (($keptH | ConvertTo-Json -Depth 16) + "`n")
        }
    } catch { Remove-FileBestEffort $hooksPath }
}

Remove-FileBestEffort (Join-Path $ConfigDir "quota_guard_config.json")
Remove-FileBestEffort (Join-Path $ConfigDir ".antilimity_profile_files.json")

$installedScripts = @(
    "ace_admin.py", "ace_branch.py", "ace_branch_runner.py", "ace_common.py",
    "ace_contracts.py", "ace_ext_oracle.py", "ace_fts.py", "ace_graph.py",
    "ace_mcp.py", "ace_outliner.py", "ace_pcsc.py", "ace_ps_rewrite.py",
    "ace_ultracode.py", "ace_verify.py", "ace_vm.py", "agy_quota_audit.py",
    "quota_guard.py", "quota_guard_runner.py", "quota_media_sheets.py",
    "quota_guard_fast.exe", "quota_guard_events.jsonl"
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
foreach ($sub in @("src", "ui", ".venv_ace", "vendor_py312", "__pycache__")) {
    $sp = Join-Path $ScriptsDir $sub
    if (Test-Path -LiteralPath $sp) {
        Clear-ReadOnlyTree $sp
        Remove-Item -LiteralPath $sp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
foreach ($rf in @("game-re-checklists.md", "multi-agent-orchestration.md", "glsl-spirv.md")) {
    $p = Join-Path $RulesDir $rf
    Remove-FileBestEffort $p
}
foreach ($sk in @("ace-context-engine", "admin", "ultracode", "deep-review", "root-cause-debug")) {
    $p = Join-Path $SkillsDir $sk
    if (Test-Path -LiteralPath $p) {
        Clear-ReadOnlyTree $p
        Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$wfAce = Join-Path $WorkflowsDir "ace_branch"
if (Test-Path -LiteralPath $wfAce) {
    Clear-ReadOnlyTree $wfAce
    Remove-Item -LiteralPath $wfAce -Recurse -Force -ErrorAction SilentlyContinue
}
# Remove Admin Mode UI panel and Official Antigravity Plugin cleanly
Remove-FileBestEffort (Join-Path $UiDir "admin_panel.html")
if ((Test-Path -LiteralPath $UiDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $UiDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
    Remove-Item -LiteralPath $UiDir -Force -ErrorAction SilentlyContinue
}
$plgAnti = Join-Path $PluginsDir "antilimity"
if (Test-Path -LiteralPath $plgAnti) {
    Clear-ReadOnlyTree $plgAnti
    Remove-Item -LiteralPath $plgAnti -Recurse -Force -ErrorAction SilentlyContinue
}
if ((Test-Path -LiteralPath $PluginsDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $PluginsDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
    Remove-Item -LiteralPath $PluginsDir -Force -ErrorAction SilentlyContinue
}

# Remove installed AGENTS.md before restoring backup (restores cleanly to pre-install state)
$dstAgents = Join-Path $ConfigDir "AGENTS.md"
Remove-FileBestEffort $dstAgents

# Restore backup using Copy-TreeMerge (zero directory nesting bug, clears ReadOnly)
$restoredNote = "AntiLimity v$AntiLimityVersion files have been removed."
if ($BackupDir) {
    Write-Host "[OK] Restoring configuration from backup: $BackupDir" -ForegroundColor Green
    $bakItems = @(Get-ChildItem -LiteralPath $BackupDir -Force)
    if ($bakItems.Count -gt 0) {
        Copy-TreeMerge $BackupDir $ConfigDir
        $restoredNote = "Original configuration restored from backup:`n$BackupDir"
    } else {
        # Fresh pre-install state had no prior files; remove auto-created config.json if present
        Remove-FileBestEffort (Join-Path $ConfigDir "config.json")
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
