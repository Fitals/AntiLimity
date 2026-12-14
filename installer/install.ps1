param(
    [string]$TargetHome = "",
    [Alias("Mode")]
    [string]$Profile = "",
    [string]$AutonomyMode = "",
    [string]$AdminRoot = "",
    [switch]$UltraCode,
    [Alias("Silent")]
    [switch]$NonInteractive,
    [switch]$SkipVenv,
    [switch]$NoRestart,
    [switch]$NoCompile
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$AntiLimityVersion = "0.1.4.1"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PackRoot  = Split-Path -Parent $ScriptDir
$Payload   = Join-Path $PackRoot "payload"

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

function Write-Info([string]$msg) { Write-Host $msg -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "[OK] $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Err([string]$msg)  { Write-Host "[ERROR] $msg" -ForegroundColor Red }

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

function Get-FileSha256Hex([string]$path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($path)
        try {
            $bytes = $sha.ComputeHash($fs)
        } finally {
            $fs.Dispose()
        }
        return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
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

function Copy-PluginTreeNoDup([string]$src, [string]$dst, [string]$homeStr, [string]$homeEscStr, [bool]$isRoot = $true) {
    if (-not (Test-Path -LiteralPath $dst)) {
        New-Item -ItemType Directory -Path $dst -Force | Out-Null
    }
    # Zero-duplication rule: omit plugin mcp_config.json and hooks.json because global ace + hooks.json are authoritative
    $skipRootFiles = @("mcp_config.json", "hooks.json")
    foreach ($entry in @(Get-ChildItem -LiteralPath $src -Force)) {
        if ($isRoot -and -not $entry.PSIsContainer -and ($skipRootFiles -contains $entry.Name.ToLowerInvariant())) {
            continue
        }
        $target = Join-Path $dst $entry.Name
        if ($entry.PSIsContainer) {
            Copy-PluginTreeNoDup $entry.FullName $target $homeStr $homeEscStr $false
        } else {
            if ($entry.Extension -ieq ".md") {
                $rawMd = [System.IO.File]::ReadAllText($entry.FullName, [System.Text.Encoding]::UTF8)
                $renMd = $rawMd.Replace("<USERPROFILE>\\", "$homeEscStr\\").Replace("<USERPROFILE>\", "$homeStr\").Replace("<USERPROFILE>", $homeStr)
                Write-Utf8NoBom $target $renMd
            } else {
                Copy-FileSafe $entry.FullName $target
            }
        }
    }
    if ($isRoot) {
        foreach ($dupF in $skipRootFiles) {
            Remove-FileSafe (Join-Path $dst $dupF)
        }
    }
}

function Format-WinArg([string]$s) {
    if ($null -eq $s -or $s.Length -eq 0) { return '""' }
    if ($s -notmatch '[\s"&|<>^%]') {
        return $s
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bsCount = 0
    for ($i = 0; $i -lt $s.Length; $i++) {
        $ch = $s[$i]
        if ($ch -eq '\') {
            $bsCount++
        } elseif ($ch -eq '"') {
            if ($bsCount -gt 0) {
                [void]$sb.Append(('\' * ($bsCount * 2)))
                $bsCount = 0
            }
            [void]$sb.Append('\"')
        } else {
            if ($bsCount -gt 0) {
                [void]$sb.Append(('\' * $bsCount))
                $bsCount = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($bsCount -gt 0) {
        [void]$sb.Append(('\' * ($bsCount * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-OrderedMap([object]$obj) {
    if ($null -eq $obj) { return $null }
    if ($obj -is [System.Management.Automation.PSCustomObject]) {
        $m = [ordered]@{}
        foreach ($p in $obj.PSObject.Properties) {
            $m[$p.Name] = ConvertTo-OrderedMap $p.Value
        }
        return $m
    }
    if ($obj -is [System.Collections.IDictionary]) {
        $m = [ordered]@{}
        foreach ($k in $obj.Keys) {
            $m[$k] = ConvertTo-OrderedMap $obj[$k]
        }
        return $m
    }
    if (($obj -is [System.Collections.IEnumerable]) -and -not ($obj -is [string])) {
        $arr = New-Object System.Collections.ArrayList
        foreach ($item in $obj) {
            [void]$arr.Add((ConvertTo-OrderedMap $item))
        }
        return ,($arr.ToArray())
    }
    return $obj
}

function Merge-JsonDeep([object]$baseObj, [object]$overrideObj, [string[]]$forceBaseKeys = @()) {
    $result = ConvertTo-OrderedMap $baseObj
    if ($null -eq $overrideObj) { return $result }
    if (-not ($result -is [System.Collections.IDictionary])) { return $result }
    $ovMap = ConvertTo-OrderedMap $overrideObj
    if (-not ($ovMap -is [System.Collections.IDictionary])) { return $result }
    foreach ($k in $ovMap.Keys) {
        if ($forceBaseKeys -contains $k) { continue }
        $ovVal = $ovMap[$k]
        if ($result.Contains($k) -and ($result[$k] -is [System.Collections.IDictionary]) -and ($ovVal -is [System.Collections.IDictionary])) {
            $result[$k] = Merge-JsonDeep $result[$k] $ovVal @()
        } else {
            $result[$k] = $ovVal
        }
    }
    return $result
}

function Remove-StaleSwapItems([string]$parentDir, [string]$baseName) {
    if (-not (Test-Path -LiteralPath $parentDir -PathType Container)) { return }
    foreach ($pattern in @("$baseName.old*", "$baseName.new*")) {
        $stale = @(Get-ChildItem -LiteralPath $parentDir -Filter $pattern -Force -ErrorAction SilentlyContinue)
        foreach ($item in $stale) {
            Clear-ReadOnlyTree $item.FullName
            Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Install-AtomicBinary([string]$srcFile, [string]$dstFile) {
    $parentDir = Split-Path -Parent $dstFile
    $leafName  = Split-Path -Leaf $dstFile
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    Remove-StaleSwapItems $parentDir $leafName
    $tmpNew = "$dstFile.new.$PID"
    Copy-Item -LiteralPath $srcFile -Destination $tmpNew -Force
    Clear-ReadOnlyAttr $tmpNew
    if (Test-Path -LiteralPath $dstFile -PathType Leaf) {
        Clear-ReadOnlyAttr $dstFile
        $oldBak = "$dstFile.old"
        if (Test-Path -LiteralPath $oldBak) {
            Clear-ReadOnlyAttr $oldBak
            Remove-Item -LiteralPath $oldBak -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $oldBak) {
                $oldBak = "$dstFile.old." + [guid]::NewGuid().ToString("N").Substring(0, 8)
            }
        }
        Move-Item -LiteralPath $dstFile -Destination $oldBak -Force
        try {
            Move-Item -LiteralPath $tmpNew -Destination $dstFile -Force
        } catch {
            if (-not (Test-Path -LiteralPath $dstFile) -and (Test-Path -LiteralPath $oldBak)) {
                Move-Item -LiteralPath $oldBak -Destination $dstFile -Force -ErrorAction SilentlyContinue
            }
            Remove-Item -LiteralPath $tmpNew -Force -ErrorAction SilentlyContinue
            throw
        }
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            if (-not (Test-Path -LiteralPath $oldBak)) { break }
            Clear-ReadOnlyAttr $oldBak
            Remove-Item -LiteralPath $oldBak -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $oldBak) { Start-Sleep -Milliseconds 50 }
        }
    } else {
        Move-Item -LiteralPath $tmpNew -Destination $dstFile -Force
    }
}

function Remove-FileSafe([string]$targetFile) {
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

function Install-AtomicVendorDir([string]$srcVendor, [string]$dstVendor) {
    $parentDir = Split-Path -Parent $dstVendor
    $leafName  = Split-Path -Leaf $dstVendor
    Remove-StaleSwapItems $parentDir $leafName

    $srcManifest = Join-Path $srcVendor "MANIFEST.sha256"
    $dstManifest = Join-Path $dstVendor "MANIFEST.sha256"
    if ((Test-Path -LiteralPath $dstVendor -PathType Container) `
        -and (Test-Path -LiteralPath (Join-Path $dstVendor "tree_sitter") -PathType Container) `
        -and (Test-Path -LiteralPath $srcManifest -PathType Leaf) `
        -and (Test-Path -LiteralPath $dstManifest -PathType Leaf)) {
        $srcMText = ([System.IO.File]::ReadAllText($srcManifest, [System.Text.Encoding]::UTF8)).Trim()
        $dstMText = ([System.IO.File]::ReadAllText($dstManifest, [System.Text.Encoding]::UTF8)).Trim()
        if ($srcMText.Length -gt 0 -and $srcMText -eq $dstMText) {
            return "up-to-date"
        }
    }

    $tmpNew = Join-Path $parentDir ("$leafName.new." + $PID)
    if (Test-Path -LiteralPath $tmpNew) {
        Clear-ReadOnlyTree $tmpNew
        Remove-Item -LiteralPath $tmpNew -Recurse -Force -ErrorAction SilentlyContinue
    }
    Copy-Item -LiteralPath $srcVendor -Destination $tmpNew -Recurse -Force
    Clear-ReadOnlyTree $tmpNew

    if (Test-Path -LiteralPath $dstVendor -PathType Container) {
        Clear-ReadOnlyTree $dstVendor
        $oldDir = Join-Path $parentDir ("$leafName.old." + [guid]::NewGuid().ToString("N").Substring(0, 8))
        $swappedDir = $false
        try {
            Move-Item -LiteralPath $dstVendor -Destination $oldDir -Force -ErrorAction Stop
            try {
                Move-Item -LiteralPath $tmpNew -Destination $dstVendor -Force -ErrorAction Stop
                $swappedDir = $true
            } catch {
                if (-not (Test-Path -LiteralPath $dstVendor) -and (Test-Path -LiteralPath $oldDir)) {
                    Move-Item -LiteralPath $oldDir -Destination $dstVendor -Force -ErrorAction SilentlyContinue
                }
                throw
            }
            Remove-Item -LiteralPath $oldDir -Recurse -Force -ErrorAction SilentlyContinue
            return "swapped"
        } catch {
            if (-not $swappedDir) {
                if (-not (Test-Path -LiteralPath $dstVendor) -and (Test-Path -LiteralPath $oldDir)) {
                    Move-Item -LiteralPath $oldDir -Destination $dstVendor -Force -ErrorAction SilentlyContinue
                }
                if (-not (Test-Path -LiteralPath $dstVendor)) {
                    New-Item -ItemType Directory -Path $dstVendor -Force | Out-Null
                }
                $srcPrefixLen = $tmpNew.TrimEnd('\').Length + 1
                foreach ($f in Get-ChildItem -LiteralPath $tmpNew -Recurse -File -Force) {
                    $rel = $f.FullName.Substring($srcPrefixLen)
                    $targetF = Join-Path $dstVendor $rel
                    Install-AtomicBinary $f.FullName $targetF
                }
                Remove-Item -LiteralPath $tmpNew -Recurse -Force -ErrorAction SilentlyContinue
                return "swapped-per-file"
            }
        }
    } else {
        Move-Item -LiteralPath $tmpNew -Destination $dstVendor -Force
        return "installed"
    }
    return "installed"
}

function Test-RealPython([string]$exe) {
    if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
    if ($exe -match "\\WindowsApps\\") { return $false }
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $false }
    try {
        $out = & $exe -c "import sys, sqlite3; assert sys.version_info >= (3, 10); print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) { return $true }
    } catch {}
    return $false
}

function Find-PythonExe {
    $cands = New-Object System.Collections.Generic.List[string]
    # 1. Prefer Python 3.12 first so bundled offline vendor_py312 (14 Tree-sitter grammars) activates immediately
    try {
        $py312 = & py -3.12 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $py312) { $cands.Add(($py312 | Select-Object -First 1).Trim()) }
    } catch {}
    if ($env:LOCALAPPDATA) { $cands.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe")) }
    $cands.Add("C:\Python312\python.exe")
    if ($env:ProgramFiles) { $cands.Add((Join-Path $env:ProgramFiles "Python312\python.exe")) }
    # 2. Default py -3 and PATH python.exe
    try {
        $pyOut = & py -3 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $pyOut) { $cands.Add(($pyOut | Select-Object -First 1).Trim()) }
    } catch {}
    try {
        $wOut = & where.exe python 2>$null
        foreach ($ln in $wOut) { if ($ln) { $cands.Add($ln.Trim()) } }
    } catch {}
    # 3. Other Python 3.10+ standard locations
    foreach ($ver in @("Python313", "Python311", "Python314", "Python310")) {
        if ($env:LOCALAPPDATA) { $cands.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\$ver\python.exe")) }
        $cands.Add("C:\$ver\python.exe")
        if ($env:ProgramFiles) { $cands.Add((Join-Path $env:ProgramFiles "$ver\python.exe")) }
    }
    $seen = @{}
    foreach ($c in $cands) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $norm = $c.ToLowerInvariant()
        if ($seen.ContainsKey($norm)) { continue }
        $seen[$norm] = $true
        if (Test-RealPython $c) { return $c }
    }
    return ""
}

function Find-Ffmpeg {
    $cmd = Get-Command ffmpeg -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) { return $cmd.Source }
    $wingetDir = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
    if (Test-Path -LiteralPath $wingetDir) {
        $hit = Get-ChildItem -LiteralPath $wingetDir -Filter "ffmpeg.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    foreach ($p in @("C:\ffmpeg\bin\ffmpeg.exe", "C:\Program Files\ffmpeg\bin\ffmpeg.exe")) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return ""
}

function Find-MsvcAvailable {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if ($vswhere -and (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        try {
            $inst = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($inst) {
                $vc = Join-Path ($inst | Select-Object -First 1).Trim() "VC\Auxiliary\Build\vcvars64.bat"
                if (Test-Path -LiteralPath $vc -PathType Leaf) { return $true }
            }
        } catch {}
    }
    foreach ($ver in @("2022", "2019", "18")) {
        foreach ($ed in @("BuildTools", "Community", "Professional", "Enterprise")) {
            foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
                if (-not $pf) { continue }
                $vc = Join-Path $pf "Microsoft Visual Studio\$ver\$ed\VC\Auxiliary\Build\vcvars64.bat"
                if (Test-Path -LiteralPath $vc -PathType Leaf) { return $true }
            }
        }
    }
    return $false
}

function Find-AntigravityExe {
    $cands = @(
        (Join-Path $env:LOCALAPPDATA "Programs\antigravity\Antigravity.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Antigravity\Antigravity.exe"),
        (Join-Path $env:ProgramFiles "Antigravity\Antigravity.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Antigravity\Antigravity.exe")
    )
    foreach ($c in $cands) {
        if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return $c }
    }
    $proc = Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc -and $proc.Path -and (Test-Path -LiteralPath $proc.Path)) { return $proc.Path }
    return ""
}

function Invoke-ProcessStdin([string]$exe, [string[]]$argList, [string]$stdinText, [int]$timeoutMs = 15000, [hashtable]$extraEnv = $null, [string]$workingDir = "") {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = ($argList -join " ")
    if (-not [string]::IsNullOrWhiteSpace($workingDir)) {
        $psi.WorkingDirectory = $workingDir
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8NoBom
    $psi.StandardErrorEncoding  = $Utf8NoBom
    $psi.EnvironmentVariables["PYTHONUTF8"] = "1"
    $psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8"
    $psi.EnvironmentVariables["PYTHONDONTWRITEBYTECODE"] = "1"
    if ($extraEnv) {
        foreach ($k in $extraEnv.Keys) {
            $psi.EnvironmentVariables[$k] = [string]$extraEnv[$k]
        }
    }

    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    if ($null -ne $stdinText -and $stdinText.Length -gt 0) {
        $bytes = $Utf8NoBom.GetBytes($stdinText)
        $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $p.StandardInput.BaseStream.Flush()
    }
    $p.StandardInput.Close()
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $exited = $p.WaitForExit($timeoutMs)
    if (-not $exited) {
        try { $p.Kill() } catch {}
        return @{ ExitCode = -1; Stdout = $stdout; Stderr = "timeout" }
    }
    return @{ ExitCode = $p.ExitCode; Stdout = $stdout; Stderr = $stderr }
}

$HasPrebuiltExe    = Test-Path -LiteralPath (Join-Path $Payload "scripts\quota_guard_fast.exe") -PathType Leaf
$HasPrebuiltVendor = Test-Path -LiteralPath (Join-Path $Payload "scripts\vendor_py312") -PathType Container
$InstallSourceMode = if ($HasPrebuiltExe -and $HasPrebuiltVendor) { "Release ZIP (offline binaries bundled)" } else { "Source / git clone mode" }

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "   AntiLimity v$AntiLimityVersion — Installer                                    " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "Target config : $ConfigDir"
Write-Host "Package mode  : $InstallSourceMode"
Write-Host ""

if (-not (Test-Path -LiteralPath $Payload)) {
    Write-Err "Payload directory not found next to installer: $Payload"
    Show-Popup "AntiLimity v$AntiLimityVersion — Error" "Payload directory not found! Extract the entire archive before running the installer." "Error"
    exit 1
}

# --- 1. Python 3.10+ check (prefers 3.12 for bundled vendor_py312) ---
Write-Info "[1/8] Checking Python 3.10+ (prefers 3.12 for offline vendor_py312)..."
$PythonExe = Find-PythonExe
if (-not $PythonExe) {
    Write-Warn "Python 3.10+ not found (or only Microsoft Store stub is present)."
    if (-not $NonInteractive -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        $ansPy = Read-Host "Install Python 3.12 automatically via winget? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($ansPy) -or $ansPy -match "^[YyДд]") {
            Write-Info "Installing Python 3.12 via winget..."
            & winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
            $PythonExe = Find-PythonExe
        }
    }
}
if (-not $PythonExe) {
    Write-Err "AntiLimity v$AntiLimityVersion requires Python 3.10+ (Python 3.12 recommended; check 'Add python.exe to PATH')."
    Show-Popup "AntiLimity v$AntiLimityVersion — Python 3.10+ Required" "Python 3.10+ was not found.`n`nInstall Python 3.12 from python.org (checking 'Add python.exe to PATH') and run install.bat again." "Error"
    exit 1
}
$pyVer   = (& $PythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')").Trim()
$pyMinor = (& $PythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')").Trim()
Write-Ok "Python $pyVer -> $PythonExe"

# --- 2. Optional ffmpeg check ---
Write-Info "[2/8] Checking ffmpeg (optional, for video >8 MB & PNG contact sheets)..."
$FfmpegExe = Find-Ffmpeg
if ($FfmpegExe) {
    Write-Ok "ffmpeg found -> $FfmpegExe"
} else {
    Write-Warn "ffmpeg not found. AntiLimity core engine works 100% without it."
    if (-not $NonInteractive -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        $ansFf = Read-Host "Install ffmpeg (Gyan.FFmpeg) via winget? [y/N]"
        if ($ansFf -match "^[YyДд]") {
            Write-Info "Installing ffmpeg via winget..."
            & winget install -e --id Gyan.FFmpeg --accept-package-agreements --accept-source-agreements
            $FfmpegExe = Find-Ffmpeg
            if ($FfmpegExe) { Write-Ok "ffmpeg installed -> $FfmpegExe" }
        }
    }
}

# --- 3. Profile Selection ([1] Clean Engine vs [2] Full Engineering Profile) ---
if ([string]::IsNullOrWhiteSpace($Profile)) {
    if ($NonInteractive) {
        $Profile = "clean"
    } else {
        Write-Host ""
        Write-Host "Select AGENTS.md profile (ACE + QuotaGuard engine is identical in both):" -ForegroundColor White
        Write-Host "  [1] Clean Engine (Recommended — pure optimization & semantic tools, zero persona)" -ForegroundColor Green
        Write-Host "      Preserves your existing AGENTS.md instructions and adds only the compact AntiLimity block."
        Write-Host "  [2] Full Engineering Profile (adds Root-Cause First & Ground-Truth engineering rules, no persona)" -ForegroundColor Yellow
        Write-Host "      Installs the open-source Senior Engineering AGENTS.md + RE/GLSL/deep-review/root-cause-debug packs."
        $choice = Read-Host "Choice [1/2, Enter=1]"
        if ($choice -eq "2") { $Profile = "engineer" } else { $Profile = "clean" }
    }
}
$Profile = $Profile.ToLowerInvariant()
if ($Profile -eq "2" -or $Profile -eq "full") { $Profile = "engineer" }
if ($Profile -eq "1" -or $Profile -eq "engine") { $Profile = "clean" }
if ($Profile -notin @("clean", "engineer")) {
    Write-Err "Invalid -Profile value '$Profile'. Use 'clean' or 'engineer'."
    exit 1
}
Write-Ok "Selected profile: $Profile"

# Optional Autonomy / Admin Mode selection (non-intrusive; never breaks unattended CI/E2E)
$ValidAutonomyModes = @("request_review", "default", "auto", "turbo", "admin")
if (-not [string]::IsNullOrWhiteSpace($AutonomyMode)) {
    $AutonomyMode = $AutonomyMode.Trim().ToLowerInvariant()
    if ($AutonomyMode -notin $ValidAutonomyModes) {
        Write-Err "Invalid -AutonomyMode value '$AutonomyMode'. Use one of: $($ValidAutonomyModes -join ', ')."
        exit 1
    }
    Write-Ok "Requested autonomy mode: $AutonomyMode"
} elseif (-not $NonInteractive) {
    Write-Host ""
    Write-Host "Optional: Enable AntiLimity Admin Mode (autonomous workspace ownership overlay)?" -ForegroundColor White
    Write-Host "  You can also toggle it anytime via the Admin Mode UI panel, /admin, or admin.bat."
    $ansAdm = Read-Host "Enable Admin Mode now? [y/N]"
    if ($ansAdm -match "^[YyДд]") {
        $AutonomyMode = "admin"
        if ([string]::IsNullOrWhiteSpace($AdminRoot)) {
            $defaultRoot = (Get-Location).Path
            $rIn = Read-Host "Workspace root to lock for Admin Mode [$defaultRoot]"
            if ([string]::IsNullOrWhiteSpace($rIn)) { $AdminRoot = $defaultRoot } else { $AdminRoot = $rIn.Trim() }
        }
        Write-Ok "Admin Mode will be activated for workspace root: $AdminRoot"
    }
}

# Optional UltraCode intelligence & orchestration layer (strictly orthogonal to Local Permissions, SEC-12)
if ($UltraCode) {
    Write-Ok "Requested UltraCode: enabled (orthogonal intelligence & orchestration layer, SEC-12)"
} elseif (-not $NonInteractive) {
    Write-Host ""
    Write-Host "Optional: Enable AntiLimity UltraCode (adaptive complexity T0-T3, grounded context_pack & orchestration)?" -ForegroundColor White
    Write-Host "  Strictly orthogonal to Local Permissions (never elevates permissions). Toggle anytime via UI, /ultracode, or ultracode.bat."
    $ansUc = Read-Host "Enable UltraCode now? [y/N]"
    if ($ansUc -match "^[YyДд]") {
        $UltraCode = $true
        Write-Ok "UltraCode will be activated (orthogonal to Local Permissions)"
    }
}

# --- 4. Automatic Timestamped Backup (millisecond-unique even on back-to-back runs) ---
Write-Info "[3/8] Creating timestamped backup of current configuration..."
if (-not (Test-Path -LiteralPath $ConfigDir)) {
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
}
$hadPriorAntiLimity = (Test-Path -LiteralPath (Join-Path $ConfigDir "quota_guard_config.json") -PathType Leaf) `
    -or (Test-Path -LiteralPath (Join-Path $ScriptsDir "ace_mcp.py") -PathType Leaf)
$hadVendorBefore = Test-Path -LiteralPath (Join-Path $ScriptsDir "vendor_py312") -PathType Container

$Stamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss_fff"
$BackupDir = Join-Path $GeminiDir "_config_backup_${Stamp}_before_antilimity"
$suffixIdx = 1
while (Test-Path -LiteralPath $BackupDir) {
    $BackupDir = Join-Path $GeminiDir "_config_backup_${Stamp}_${suffixIdx}_before_antilimity"
    $suffixIdx++
}
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

$backedUp = 0
foreach ($fname in @("AGENTS.md", "config.json", "hooks.json", "mcp_config.json", "quota_guard_config.json", ".antilimity_profile_files.json")) {
    $srcF = Join-Path $ConfigDir $fname
    if (Test-Path -LiteralPath $srcF -PathType Leaf) {
        Copy-FileSafe $srcF (Join-Path $BackupDir $fname)
        $backedUp++
    }
}
foreach ($dname in @("rules", "skills", "workflows", "ui", "plugins")) {
    $srcD = Join-Path $ConfigDir $dname
    if (Test-Path -LiteralPath $srcD -PathType Container) {
        Copy-TreeMerge $srcD (Join-Path $BackupDir $dname)
        $backedUp++
    }
}
if (Test-Path -LiteralPath $ScriptsDir -PathType Container) {
    $scriptItems = @(Get-ChildItem -LiteralPath $ScriptsDir -Force | Where-Object {
        ($_.Name -notin @("ace_cache", ".venv_ace", "vendor_py312", "__pycache__")) `
        -and (-not ($_.Name -like "quota_guard_fast.exe.old*")) `
        -and (-not ($_.Name -like "quota_guard_fast.exe.new*")) `
        -and (-not ($_.Name -like "vendor_py312.old*")) `
        -and (-not ($_.Name -like "vendor_py312.new*"))
    })
    if ($scriptItems.Count -gt 0) {
        $dstScriptsBak = Join-Path $BackupDir "scripts"
        New-Item -ItemType Directory -Path $dstScriptsBak -Force | Out-Null
        foreach ($item in $scriptItems) {
            if ($item.PSIsContainer) {
                Copy-TreeMerge $item.FullName (Join-Path $dstScriptsBak $item.Name)
            } else {
                Copy-FileSafe $item.FullName (Join-Path $dstScriptsBak $item.Name)
            }
        }
        $backedUp++
    }
}

# Preserve original pre-install backup pointer across upgrades (written ONLY after Step 7 succeeds!)
$preinstallPtrPath = Join-Path $GeminiDir "_antilimity_preinstall_backup.txt"
$lastPtrPath       = Join-Path $GeminiDir "_antilimity_last_backup.txt"
$nextPreinstallPtr = ""
$hasValidPrePtr    = $false
if (Test-Path -LiteralPath $preinstallPtrPath -PathType Leaf) {
    $exPre = ([System.IO.File]::ReadAllText($preinstallPtrPath, [System.Text.Encoding]::UTF8)).Trim()
    if ($exPre -and (Test-Path -LiteralPath $exPre -PathType Container)) {
        $hasValidPrePtr = $true
    }
}
if (-not $hasValidPrePtr) {
    if ($hadPriorAntiLimity) {
        if (Test-Path -LiteralPath $lastPtrPath -PathType Leaf) {
            $exLast = ([System.IO.File]::ReadAllText($lastPtrPath, [System.Text.Encoding]::UTF8)).Trim()
            if ($exLast -and (Test-Path -LiteralPath $exLast -PathType Container)) {
                $nextPreinstallPtr = $exLast
            }
        }
    } else {
        $nextPreinstallPtr = $BackupDir
    }
}
Write-Ok "Backup saved ($backedUp items) -> $BackupDir"

$scriptFiles = @(
    "ace_admin.py", "ace_branch.py", "ace_branch_runner.py", "ace_common.py",
    "ace_contracts.py", "ace_ext_oracle.py", "ace_fts.py", "ace_graph.py",
    "ace_mcp.py", "ace_outliner.py", "ace_pcsc.py", "ace_ps_rewrite.py",
    "ace_ultracode.py", "ace_verify.py", "ace_vm.py", "agy_quota_audit.py",
    "quota_guard.py", "quota_guard_runner.py", "quota_media_sheets.py"
)

function Restore-PreInstallState {
    Write-Warn "Installation failed — automatically rolling back to pre-install backup: $BackupDir"
    try {
        # Remove AntiLimity-managed config files that were NOT present in $BackupDir
        foreach ($cf in @("AGENTS.md", "config.json", "hooks.json", "mcp_config.json", "quota_guard_config.json", ".antilimity_profile_files.json")) {
            $bakF = Join-Path $BackupDir $cf
            $curF = Join-Path $ConfigDir $cf
            if (-not (Test-Path -LiteralPath $bakF -PathType Leaf)) {
                Remove-FileSafe $curF
            }
        }
        # Remove AntiLimity-installed scripts/src/workflows/skills/rules not present in $BackupDir (NEVER touch ace_cache!)
        foreach ($sf in ($scriptFiles + @("quota_guard_fast.exe"))) {
            if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "scripts\$sf") -PathType Leaf)) {
                Remove-FileSafe (Join-Path $ScriptsDir $sf)
            }
        }
        if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "scripts\src") -PathType Container)) {
            $srcDirCur = Join-Path $ScriptsDir "src"
            if (Test-Path -LiteralPath $srcDirCur) {
                Clear-ReadOnlyTree $srcDirCur
                Remove-Item -LiteralPath $srcDirCur -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $hadVendorBefore) {
            $vCur = Join-Path $ScriptsDir "vendor_py312"
            if (Test-Path -LiteralPath $vCur) {
                Clear-ReadOnlyTree $vCur
                Remove-Item -LiteralPath $vCur -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($rf in @("multi-agent-orchestration.md", "game-re-checklists.md", "glsl-spirv.md")) {
            if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "rules\$rf") -PathType Leaf)) {
                Remove-FileSafe (Join-Path $RulesDir $rf)
            }
        }
        foreach ($sk in @("ace-context-engine", "admin", "ultracode", "deep-review", "root-cause-debug")) {
            if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "skills\$sk") -PathType Container)) {
                $skCur = Join-Path $SkillsDir $sk
                if (Test-Path -LiteralPath $skCur) {
                    Clear-ReadOnlyTree $skCur
                    Remove-Item -LiteralPath $skCur -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "workflows\ace_branch") -PathType Container)) {
            $wfCur = Join-Path $WorkflowsDir "ace_branch"
            if (Test-Path -LiteralPath $wfCur) {
                Clear-ReadOnlyTree $wfCur
                Remove-Item -LiteralPath $wfCur -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "ui\admin_panel.html") -PathType Leaf)) {
            Remove-FileSafe (Join-Path $UiDir "admin_panel.html")
            if ((Test-Path -LiteralPath $UiDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $UiDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
                Remove-Item -LiteralPath $UiDir -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "scripts\ui") -PathType Container)) {
            $scrUiCur = Join-Path $ScriptsDir "ui"
            if (Test-Path -LiteralPath $scrUiCur) {
                Clear-ReadOnlyTree $scrUiCur
                Remove-Item -LiteralPath $scrUiCur -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "plugins\antilimity") -PathType Container)) {
            $plgCur = Join-Path $PluginsDir "antilimity"
            if (Test-Path -LiteralPath $plgCur) {
                Clear-ReadOnlyTree $plgCur
                Remove-Item -LiteralPath $plgCur -Recurse -Force -ErrorAction SilentlyContinue
            }
            if ((Test-Path -LiteralPath $PluginsDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $PluginsDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
                Remove-Item -LiteralPath $PluginsDir -Force -ErrorAction SilentlyContinue
            }
        }
        # Clean stale swap/temp files
        if (Test-Path -LiteralPath $ScriptsDir -PathType Container) {
            foreach ($pat in @("*.old*", "*.new*", "*.tmp.*", "quota_guard_fast.compile.*.exe")) {
                foreach ($st in @(Get-ChildItem -LiteralPath $ScriptsDir -Filter $pat -Force -ErrorAction SilentlyContinue)) {
                    Clear-ReadOnlyTree $st.FullName
                    Remove-Item -LiteralPath $st.FullName -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        # Restore backed-up files verbatim
        $bakEntries = @(Get-ChildItem -LiteralPath $BackupDir -Force -ErrorAction SilentlyContinue)
        if ($bakEntries.Count -gt 0) {
            Copy-TreeMerge $BackupDir $ConfigDir
        }
        Write-Ok "Transactional auto-rollback complete (pre-install state restored; backup pointers untouched)."
    } catch {
        Write-Err "Rollback encountered an error: $($_.Exception.Message)"
    }
}

# --- 5..8 Transactional Install Block (Auto-Rolls Back on ANY Error or Self-Test Failure) ---
try {
# --- 5. Copy Payload Files (Zero-Data-Loss Atomic Swaps) ---
Write-Info "[4/8] Installing AntiLimity v$AntiLimityVersion scripts, sources, skills, rules, and workflows..."
New-Item -ItemType Directory -Path $ScriptsDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $ScriptsDir "src") -Force | Out-Null
New-Item -ItemType Directory -Path $RulesDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $SkillsDir "ace-context-engine") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $WorkflowsDir "ace_branch") -Force | Out-Null

foreach ($sf in $scriptFiles) {
    Copy-FileSafe (Join-Path $Payload "scripts\$sf") (Join-Path $ScriptsDir $sf)
}
foreach ($srcf in @("quota_guard_fast.cpp", "build_fast.bat")) {
    Copy-FileSafe (Join-Path $Payload "scripts\src\$srcf") (Join-Path $ScriptsDir "src\$srcf")
}

# Prebuilt C++20 native binary OR raw git-clone auto-compile / Python fallback (atomic rename-swap!)
$FastExePath = Join-Path $ScriptsDir "quota_guard_fast.exe"
if ($HasPrebuiltExe) {
    Install-AtomicBinary (Join-Path $Payload "scripts\quota_guard_fast.exe") $FastExePath
    Write-Ok "Installed prebuilt quota_guard_fast.exe via atomic rename-swap (Release ZIP mode)"
} else {
    if (-not $NoCompile -and (Find-MsvcAvailable)) {
        Write-Info "Source mode: MSVC detected — compiling quota_guard_fast.cpp from source..."
        $srcWorkDir = Join-Path $ScriptsDir "src"
        $tmpStageDir = ""
        $tmpBuiltExe = Join-Path $ScriptsDir ("quota_guard_fast.compile." + $PID + ".exe")
        # Stage compile into clean ASCII temp dir if TargetHome contains cmd.exe metacharacters (&, %, ^, !)
        if ($ScriptsDir -match '[&%^!]') {
            $tmpStageDir = Join-Path $env:TEMP ("antilimity_compile_" + $PID + "_" + [guid]::NewGuid().ToString("N").Substring(0, 6))
            New-Item -ItemType Directory -Path $tmpStageDir -Force | Out-Null
            Copy-FileSafe (Join-Path $ScriptsDir "src\quota_guard_fast.cpp") (Join-Path $tmpStageDir "quota_guard_fast.cpp")
            Copy-FileSafe (Join-Path $ScriptsDir "src\build_fast.bat") (Join-Path $tmpStageDir "build_fast.bat")
            $srcWorkDir  = $tmpStageDir
            $tmpBuiltExe = Join-Path $tmpStageDir "quota_guard_fast.exe"
        }
        try {
            $buildEnv = @{ ANTILIMITY_BUILD_OUT = $tmpBuiltExe }
            $compRes = Invoke-ProcessStdin "cmd.exe" @("/d", "/c", "build_fast.bat") "" 120000 $buildEnv $srcWorkDir
            if ($compRes.ExitCode -eq 0 -and (Test-Path -LiteralPath $tmpBuiltExe -PathType Leaf)) {
                Install-AtomicBinary $tmpBuiltExe $FastExePath
                Remove-FileSafe $tmpBuiltExe
                Write-Ok "Compiled & atomically installed quota_guard_fast.exe locally via MSVC!"
            } else {
                Write-Warn "MSVC compilation did not succeed (rc=$($compRes.ExitCode)) — using pure-Python hook fallback."
                Remove-FileSafe $tmpBuiltExe
                Remove-FileSafe $FastExePath
            }
        } finally {
            if ($tmpStageDir -and (Test-Path -LiteralPath $tmpStageDir)) {
                Remove-Item -LiteralPath $tmpStageDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        Remove-FileSafe $FastExePath
        if ($NoCompile) {
            Write-Info "Source mode (-NoCompile): skipping MSVC build, configuring pure-Python hooks."
        } else {
            Write-Warn "Source mode: MSVC not found and no prebuilt .exe — configuring pure-Python hook fallback."
        }
    }
}

# Prebuilt relocatable offline vendor_py312 (MANIFEST.sha256-gated atomic rename-swap) or graceful fallback
$dstVendor = Join-Path $ScriptsDir "vendor_py312"
if ($HasPrebuiltVendor) {
    $vendorAction = Install-AtomicVendorDir (Join-Path $Payload "scripts\vendor_py312") $dstVendor
    if ($vendorAction -eq "up-to-date") {
        Write-Ok "Offline Tree-sitter bundle (vendor_py312) already up-to-date (MANIFEST.sha256 verified)"
    } else {
        Write-Ok "Installed offline Tree-sitter bundle (vendor_py312, mode=$vendorAction, MANIFEST.sha256 verified)"
    }
} else {
    Write-Warn "Source mode: payload/scripts/vendor_py312 not present — ACE will use built-in AST outliner + FTS5."
}

# Workflows
foreach ($wf in @("__init__.py", "workflow.json")) {
    Copy-FileSafe (Join-Path $Payload "workflows\ace_branch\$wf") (Join-Path $WorkflowsDir "ace_branch\$wf")
}

# Render SKILL.md with target user's exact home path (zero hardcoded username)
$skillRaw = [System.IO.File]::ReadAllText((Join-Path $Payload "skills\ace-context-engine\SKILL.md"), [System.Text.Encoding]::UTF8)
$homeEsc = $TargetHome.Replace("\", "\\")
$skillRendered = $skillRaw.Replace("<USERPROFILE>\\", "$homeEsc\\").Replace("<USERPROFILE>\", "$TargetHome\").Replace("<USERPROFILE>", $TargetHome)
Write-Utf8NoBom (Join-Path $SkillsDir "ace-context-engine\SKILL.md") $skillRendered

# Admin Mode UI panel (MCP App resource), /admin skill & Official Antigravity Plugin (zero-duplication rule)
$adminUiSrc = Join-Path $Payload "ui\admin_panel.html"
if (Test-Path -LiteralPath $adminUiSrc -PathType Leaf) {
    Copy-FileSafe $adminUiSrc (Join-Path $UiDir "admin_panel.html")
    Copy-FileSafe $adminUiSrc (Join-Path $ScriptsDir "ui\admin_panel.html")
    Write-Ok "Installed Admin Mode MCP App UI panel -> ui\admin_panel.html"
}

$adminSkillSrc = Join-Path $Payload "skills\admin\SKILL.md"
if (Test-Path -LiteralPath $adminSkillSrc -PathType Leaf) {
    $adminSkillRaw = [System.IO.File]::ReadAllText($adminSkillSrc, [System.Text.Encoding]::UTF8)
    $adminSkillRendered = $adminSkillRaw.Replace("<USERPROFILE>\\", "$homeEsc\\").Replace("<USERPROFILE>\", "$TargetHome\").Replace("<USERPROFILE>", $TargetHome)
    Write-Utf8NoBom (Join-Path $SkillsDir "admin\SKILL.md") $adminSkillRendered
    Write-Ok "Installed /admin skill -> skills\admin\SKILL.md"
}

$ultracodeSkillSrc = Join-Path $Payload "skills\ultracode\SKILL.md"
if (Test-Path -LiteralPath $ultracodeSkillSrc -PathType Leaf) {
    $ucSkillRaw = [System.IO.File]::ReadAllText($ultracodeSkillSrc, [System.Text.Encoding]::UTF8)
    $ucSkillRendered = $ucSkillRaw.Replace("<USERPROFILE>\\", "$homeEsc\\").Replace("<USERPROFILE>\", "$TargetHome\").Replace("<USERPROFILE>", $TargetHome)
    Write-Utf8NoBom (Join-Path $SkillsDir "ultracode\SKILL.md") $ucSkillRendered
    Write-Ok "Installed /ultracode skill -> skills\ultracode\SKILL.md"
}

$pluginSrc = Join-Path $Payload "plugin"
$pluginDst = Join-Path $PluginsDir "antilimity"
if (Test-Path -LiteralPath (Join-Path $pluginSrc "plugin.json") -PathType Leaf) {
    Copy-PluginTreeNoDup $pluginSrc $pluginDst $TargetHome $homeEsc $true
    Write-Ok "Installed Official Antigravity Plugin -> plugins\antilimity\ (/admin + /ultracode, zero duplicate MCP/hooks)"
}

# Rules & optional engineering skills (with hash-tracked engineer -> clean cleanup)
Copy-FileSafe (Join-Path $Payload "rules\multi-agent-orchestration.md") (Join-Path $RulesDir "multi-agent-orchestration.md")
$profileManifestPath = Join-Path $ConfigDir ".antilimity_profile_files.json"
$engineerOnlyRels = @(
    "rules/game-re-checklists.md",
    "rules/glsl-spirv.md",
    "skills/deep-review/SKILL.md",
    "skills/root-cause-debug/SKILL.md"
)
if ($Profile -eq "engineer") {
    $recordedHashes = [ordered]@{}
    foreach ($rel in $engineerOnlyRels) {
        $srcP = Join-Path $Payload ($rel.Replace("/", "\"))
        $dstP = Join-Path $ConfigDir ($rel.Replace("/", "\"))
        if (Test-Path -LiteralPath $srcP -PathType Leaf) {
            Copy-FileSafe $srcP $dstP
            $recordedHashes[$rel] = Get-FileSha256Hex $dstP
        }
    }
    $profObj = [ordered]@{
        version = $AntiLimityVersion
        profile = "engineer"
        files   = $recordedHashes
    }
    Write-Utf8NoBom $profileManifestPath (($profObj | ConvertTo-Json -Depth 6) + "`n")
} else {
    # Switching to clean profile: remove unmodified engineer-only rules/skills while preserving user edits
    $prevRecorded = @{}
    if (Test-Path -LiteralPath $profileManifestPath -PathType Leaf) {
        try {
            $pm = ([System.IO.File]::ReadAllText($profileManifestPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
            if ($pm -and $pm.PSObject.Properties["files"] -and $pm.files) {
                foreach ($prop in $pm.files.PSObject.Properties) {
                    $prevRecorded[$prop.Name] = [string]$prop.Value
                }
            }
        } catch {}
    }
    $cleanCandidates = New-Object System.Collections.Generic.List[string]
    foreach ($r in $engineerOnlyRels) { [void]$cleanCandidates.Add($r) }
    foreach ($k in $prevRecorded.Keys) {
        if ($cleanCandidates -notcontains $k) { [void]$cleanCandidates.Add($k) }
    }
    $removedEngCount = 0
    foreach ($rel in $cleanCandidates) {
        $dstP = Join-Path $ConfigDir ($rel.Replace("/", "\"))
        if (-not (Test-Path -LiteralPath $dstP -PathType Leaf)) { continue }
        $curHash = Get-FileSha256Hex $dstP
        $expectedHashes = New-Object System.Collections.Generic.List[string]
        if ($prevRecorded.ContainsKey($rel) -and $prevRecorded[$rel]) {
            [void]$expectedHashes.Add($prevRecorded[$rel].ToLowerInvariant())
        }
        $payloadSrc = Join-Path $Payload ($rel.Replace("/", "\"))
        if (Test-Path -LiteralPath $payloadSrc -PathType Leaf) {
            [void]$expectedHashes.Add((Get-FileSha256Hex $payloadSrc))
        }
        if ($expectedHashes -contains $curHash) {
            Remove-FileSafe $dstP
            $removedEngCount++
            $parentD = Split-Path -Parent $dstP
            if (($parentD -eq (Join-Path $SkillsDir "deep-review")) -or ($parentD -eq (Join-Path $SkillsDir "root-cause-debug"))) {
                $rem = @(Get-ChildItem -LiteralPath $parentD -Force -ErrorAction SilentlyContinue)
                if ($rem.Count -eq 0) {
                    Remove-Item -LiteralPath $parentD -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            Write-Info "Preserved user-modified profile file: $rel"
        }
    }
    if ($removedEngCount -gt 0) {
        Write-Ok "Cleaned $removedEngCount unmodified engineer-only profile file(s) during switch to clean profile"
    }
    $profObj = [ordered]@{
        version = $AntiLimityVersion
        profile = "clean"
        files   = [ordered]@{}
    }
    Write-Utf8NoBom $profileManifestPath (($profObj | ConvertTo-Json -Depth 6) + "`n")
}

# Handle AGENTS.md cleanly according to selected profile (idempotent, preserves user custom rules)
$dstAgents = Join-Path $ConfigDir "AGENTS.md"
$cleanAgentsText = [System.IO.File]::ReadAllText((Join-Path $Payload "profiles\AGENTS_clean.md"), [System.Text.Encoding]::UTF8)
$engAgentsText   = [System.IO.File]::ReadAllText((Join-Path $Payload "profiles\AGENTS_engineer.md"), [System.Text.Encoding]::UTF8)

if ($Profile -eq "engineer") {
    Write-Utf8NoBom $dstAgents $engAgentsText
    Write-Ok "Installed [2] Full Engineering Profile (AGENTS.md + rules/* + deep-review/root-cause-debug skills)"
} else {
    if (-not (Test-Path -LiteralPath $dstAgents -PathType Leaf)) {
        Write-Utf8NoBom $dstAgents $cleanAgentsText
        Write-Ok "Installed [1] Clean Engine Profile (AGENTS.md — pure optimization, zero persona)"
    } else {
        $curAgents = [System.IO.File]::ReadAllText($dstAgents, [System.Text.Encoding]::UTF8)
        if ($curAgents -match "^# AntiLimity — Open-Source Senior Engineering Profile") {
            Write-Utf8NoBom $dstAgents $cleanAgentsText
            Write-Ok "Switched to [1] Clean Engine Profile (previous AGENTS.md preserved in backup)"
        } else {
            $updated = [regex]::Replace($curAgents, "(?s)\s*<!-- ANTILIMITY_START -->.*?<!-- ANTILIMITY_END -->\s*", "`n")
            if ([string]::IsNullOrWhiteSpace($updated)) {
                Write-Utf8NoBom $dstAgents $cleanAgentsText
            } else {
                $finalText = ($updated.TrimEnd() + "`n`n" + $cleanAgentsText.Trim() + "`n")
                Write-Utf8NoBom $dstAgents $finalText
            }
            Write-Ok "Preserved your existing AGENTS.md and updated the compact AntiLimity block"
        }
    }
}

# --- 6. Verify Offline vendor_py312 (Python 3.12) or Optional Graceful Fallback ---
Write-Info "[5/8] Verifying AST indexer (Tree-sitter or built-in fallback)..."
$TsStatus = "fallback (built-in AST outliner + SQLite FTS5)"
if ($HasPrebuiltVendor -and $pyMinor -eq "3.12") {
    $tsProbeCode = @'
import sys
sys.path.insert(0, sys.argv[1])
import ace_common
ok, src, err = ace_common.load_portable_treesitter()
langs = ["java","python","c","cpp","c_sharp","typescript","tsx","javascript","glsl","kotlin","rust","go","lua","json"]
loaded = [l for l in langs if ace_common.get_ts_parser(l) is not None]
print(f"TS_OK={ok} SRC={src} COUNT={len(loaded)}/{len(langs)} ERR={err}")
assert ok and len(loaded) == 14, f"vendor_py312 incomplete: {loaded} err={err}"
'@
    $tsRes = Invoke-ProcessStdin $PythonExe @("-I", "-S", "-B", "-", (Format-WinArg $ScriptsDir)) $tsProbeCode 20000
    if ($tsRes.ExitCode -eq 0 -and $tsRes.Stdout -match "COUNT=14/14") {
        $TsStatus = "ACTIVE offline (vendor_py312: 14/14 grammars, zero pip/network)"
        Write-Ok "Tree-sitter AST (vendor_py312) active offline: 14/14 grammars!"
    } else {
        Write-Warn "vendor_py312 did not load ($($tsRes.Stderr.Trim())) — falling back to built-in AST outliner."
    }
} else {
    if (-not $HasPrebuiltVendor) {
        Write-Ok "Built-in stdlib AST outliner + SQLite FTS5 active (zero-binary source mode)."
    } else {
        Write-Warn "Detected Python $pyVer (offline vendor_py312 targets Python 3.12)."
    }
    $VenvDir = Join-Path $ScriptsDir ".venv_ace"
    $VenvPy  = Join-Path $VenvDir "Scripts\python.exe"
    if (-not $SkipVenv -and -not $NonInteractive) {
        $ansTs = Read-Host "Install Tree-sitter grammars into local .venv_ace for Python $pyVer (~25 MB, internet required)? [y/N]"
        if ($ansTs -match "^[YyДд]") {
            try {
                if (-not (Test-Path -LiteralPath $VenvPy -PathType Leaf)) {
                    & $PythonExe -m venv $VenvDir 2>&1 | Out-Null
                }
                if (Test-Path -LiteralPath $VenvPy -PathType Leaf) {
                    & $VenvPy -m pip install --quiet --disable-pip-version-check --only-binary=:all: tree-sitter tree-sitter-python tree-sitter-javascript tree-sitter-typescript tree-sitter-c tree-sitter-cpp tree-sitter-c-sharp tree-sitter-java tree-sitter-rust tree-sitter-go tree-sitter-lua tree-sitter-json tree-sitter-kotlin tree-sitter-glsl 2>$null
                    & $VenvPy -c "import tree_sitter; print('OK')" 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        $TsStatus = "ACTIVE (.venv_ace for Python $pyVer)"
                        Write-Ok "Tree-sitter AST installed into .venv_ace!"
                    }
                }
            } catch {
                Write-Warn "Could not install .venv_ace — continuing with built-in AST outliner fallback."
            }
        }
    }
}

# --- 7. Generate Configs (Non-Destructive Merge for quota_guard_config.json, config.json, mcp_config.json, hooks.json) ---
Write-Info "[6/8] Generating AntiLimity v$AntiLimityVersion configs (preserving existing customizations)..."

# quota_guard_config.json: zero-data-loss deep-merge (adds new version + autonomy + ultracode defaults, preserves user overrides)
$qgCfgSrc = Join-Path $Payload "config\quota_guard_config.json"
$qgCfgDst = Join-Path $ConfigDir "quota_guard_config.json"
$qgDefaultRaw = [System.IO.File]::ReadAllText($qgCfgSrc, [System.Text.Encoding]::UTF8)
if (Test-Path -LiteralPath $qgCfgDst -PathType Leaf) {
    try {
        $qgBaseObj = $qgDefaultRaw | ConvertFrom-Json
        $qgUserObj = ([System.IO.File]::ReadAllText($qgCfgDst, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        $qgMerged  = Merge-JsonDeep $qgBaseObj $qgUserObj @("product", "version", "release")
        if ($qgMerged.Contains("autonomy") -and ($qgMerged["autonomy"] -is [System.Collections.IDictionary])) {
            $qgMerged["autonomy"]["forbid_os_elevation"] = $true
        }
        if ($qgMerged.Contains("ultracode") -and ($qgMerged["ultracode"] -is [System.Collections.IDictionary])) {
            $qgMerged["ultracode"]["never_elevate_permissions"] = $true
        }
        Write-Utf8NoBom $qgCfgDst (($qgMerged | ConvertTo-Json -Depth 16) + "`n")
        Write-Ok "quota_guard_config.json upgraded to v$AntiLimityVersion (existing user customizations + autonomy/ultracode defaults preserved)"
    } catch {
        Write-Warn "Existing quota_guard_config.json could not be parsed — writing clean v$AntiLimityVersion defaults (original saved in backup)."
        Write-Utf8NoBom $qgCfgDst ($qgDefaultRaw.TrimEnd() + "`n")
    }
} else {
    Write-Utf8NoBom $qgCfgDst ($qgDefaultRaw.TrimEnd() + "`n")
    Write-Ok "quota_guard_config.json installed (v$AntiLimityVersion defaults, zero-BOM UTF-8)"
}

# Apply optional -AutonomyMode / -AdminRoot via ace_admin.py (fail-closed scope validation + dual-store persistence)
if (-not [string]::IsNullOrWhiteSpace($AutonomyMode)) {
    $isLiveHome = ($TargetHome.ToLowerInvariant() -eq $env:USERPROFILE.TrimEnd('\').ToLowerInvariant())
    $admTmpDir = ""
    $admStateDb = ""
    if (-not $isLiveHome) {
        $admTmpDir = Join-Path $env:TEMP ("antilimity_adm_" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $admTmpDir -Force | Out-Null
        $admStateDb = Join-Path $admTmpDir "state.db"
    }
    $applyAdminCode = @'
import json, sys
sys.path.insert(0, sys.argv[1])
import ace_admin
cfg_path = sys.argv[2]
ace_db = sys.argv[3]
state_db = sys.argv[4] or None
mode = sys.argv[5]
root = sys.argv[6]
roots = [root] if root else None
res = ace_admin.set_mode(
    mode,
    authorized_roots=roots,
    updated_by="installer",
    config_path=cfg_path,
    state_db=state_db,
    ace_db=ace_db,
)
print(json.dumps(res, ensure_ascii=False))
if not res.get("ok"):
    raise SystemExit(1)
'@
    try {
        $admAceDb = Join-Path $ScriptsDir "ace_cache\ace_state.db"
        $admRes = Invoke-ProcessStdin $PythonExe @(
            "-B", "-",
            (Format-WinArg $ScriptsDir),
            (Format-WinArg $qgCfgDst),
            (Format-WinArg $admAceDb),
            (Format-WinArg $admStateDb),
            (Format-WinArg $AutonomyMode),
            (Format-WinArg $AdminRoot)
        ) $applyAdminCode 20000
        if ($admRes.ExitCode -ne 0) {
            throw "Failed to apply -AutonomyMode '$AutonomyMode': $($admRes.Stdout.Trim()) $($admRes.Stderr.Trim())"
        }
        $admRootNote = if ($AdminRoot) { " (locked root: $AdminRoot)" } else { "" }
        Write-Ok "Autonomy mode configured -> $AutonomyMode$admRootNote"
    } finally {
        if ($admTmpDir -and (Test-Path -LiteralPath $admTmpDir)) {
            Remove-Item -LiteralPath $admTmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# Apply optional -UltraCode via ace_ultracode.py (strictly orthogonal to Local Permissions, SEC-12)
if ($UltraCode) {
    $isLiveHomeUc = ($TargetHome.ToLowerInvariant() -eq $env:USERPROFILE.TrimEnd('\').ToLowerInvariant())
    $ucTmpDir = ""
    $ucStateDb = ""
    if (-not $isLiveHomeUc) {
        $ucTmpDir = Join-Path $env:TEMP ("antilimity_uc_" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $ucTmpDir -Force | Out-Null
        $ucStateDb = Join-Path $ucTmpDir "state.db"
    }
    $applyUcCode = @'
import json, sys
sys.path.insert(0, sys.argv[1])
import ace_ultracode
cfg_path = sys.argv[2]
ace_db = sys.argv[3]
state_db = sys.argv[4] or None
res = ace_ultracode.set_ultracode_enabled(
    True,
    updated_by="installer",
    config_path=cfg_path,
    state_db=state_db,
    ace_db=ace_db,
)
print(json.dumps(res, ensure_ascii=False))
if not res.get("ok"):
    raise SystemExit(1)
'@
    try {
        $ucAceDb = Join-Path $ScriptsDir "ace_cache\ace_state.db"
        $ucRes = Invoke-ProcessStdin $PythonExe @(
            "-B", "-",
            (Format-WinArg $ScriptsDir),
            (Format-WinArg $qgCfgDst),
            (Format-WinArg $ucAceDb),
            (Format-WinArg $ucStateDb)
        ) $applyUcCode 20000
        if ($ucRes.ExitCode -ne 0) {
            throw "Failed to apply -UltraCode: $($ucRes.Stdout.Trim()) $($ucRes.Stderr.Trim())"
        }
        Write-Ok "UltraCode enabled -> ON (never_elevate_permissions=true, Local Permissions untouched)"
    } finally {
        if ($ucTmpDir -and (Test-Path -LiteralPath $ucTmpDir)) {
            Remove-Item -LiteralPath $ucTmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# config.json non-destructive merge
$userCfgPath = Join-Path $ConfigDir "config.json"
if (Test-Path -LiteralPath $userCfgPath -PathType Leaf) {
    try {
        $uObj = ([System.IO.File]::ReadAllText($userCfgPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if (-not $uObj.PSObject.Properties["userSettings"]) {
            $uObj | Add-Member -NotePropertyName "userSettings" -NotePropertyValue ([PSCustomObject]@{})
        }
        if ($uObj.userSettings.PSObject.Properties["contextUsageIndicatorEnabled"]) {
            $uObj.userSettings.contextUsageIndicatorEnabled = $true
        } else {
            $uObj.userSettings | Add-Member -NotePropertyName "contextUsageIndicatorEnabled" -NotePropertyValue $true
        }
        Write-Utf8NoBom $userCfgPath (($uObj | ConvertTo-Json -Depth 16) + "`n")
    } catch {
        Write-Warn "Could not parse existing config.json (left unchanged): $_"
    }
} else {
    $newUserCfg = [ordered]@{ userSettings = [ordered]@{ contextUsageIndicatorEnabled = $true } } | ConvertTo-Json -Depth 6
    Write-Utf8NoBom $userCfgPath ($newUserCfg + "`n")
}

# mcp_config.json non-destructive merge (6 eager + 4 lazy media/branch/admin/ultracode; preserves existing MCP servers)
$mcpPath = Join-Path $ConfigDir "mcp_config.json"
$aceMcpPy = Join-Path $ScriptsDir "ace_mcp.py"
$aceServerEntry = [ordered]@{
    command = $PythonExe
    args = @("-u", "-B", $aceMcpPy)
    timeoutSeconds = 300
    tools = [ordered]@{
        read      = [ordered]@{ eager = $true }
        grep      = [ordered]@{ eager = $true }
        exec      = [ordered]@{ eager = $true }
        memory    = [ordered]@{ eager = $true }
        media     = [ordered]@{ eager = $false }
        graph     = [ordered]@{ eager = $true }
        vm        = [ordered]@{ eager = $true }
        branch    = [ordered]@{ eager = $false }
        admin     = [ordered]@{ eager = $false }
        ultracode = [ordered]@{ eager = $false }
    }
}
$mcpRoot = [ordered]@{}
$mcpServers = [ordered]@{}
if (Test-Path -LiteralPath $mcpPath -PathType Leaf) {
    try {
        $existingMcp = ([System.IO.File]::ReadAllText($mcpPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if ($existingMcp) {
            foreach ($topProp in $existingMcp.PSObject.Properties) {
                if ($topProp.Name -ne "mcpServers") {
                    $mcpRoot[$topProp.Name] = $topProp.Value
                }
            }
            if ($existingMcp.PSObject.Properties["mcpServers"] -and $existingMcp.mcpServers) {
                foreach ($prop in $existingMcp.mcpServers.PSObject.Properties) {
                    if ($prop.Name -ne "ace") {
                        $mcpServers[$prop.Name] = $prop.Value
                    }
                }
            }
        }
    } catch {
        Write-Warn "Existing mcp_config.json could not be parsed — writing clean file (original preserved in backup)."
    }
}
$mcpServers["ace"] = $aceServerEntry
$mcpRoot["mcpServers"] = $mcpServers
Write-Utf8NoBom $mcpPath (($mcpRoot | ConvertTo-Json -Depth 16) + "`n")
Write-Ok "mcp_config.json updated (ACE: 6 eager + 4 lazy media/branch/admin/ultracode, existing MCP servers preserved)"

# Probe native C++20 binary using isolated temp state.db, temp ACE_CACHE_DIR & default-mode config (zero live DB mutation)
$RunnerPath = Join-Path $ScriptsDir "quota_guard_runner.py"
$UseNativeFast = $false
if (Test-Path -LiteralPath $FastExePath -PathType Leaf) {
    $ProbeTmpDir    = Join-Path $env:TEMP ("antilimity_probe_" + [guid]::NewGuid().ToString("N"))
    $ProbeTmpDb     = Join-Path $ProbeTmpDir "state.db"
    $ProbeTmpAceDir = Join-Path $ProbeTmpDir "ace_cache"
    $ProbeTmpAceDb  = Join-Path $ProbeTmpAceDir "ace_state.db"
    $ProbeTmpCfg    = Join-Path $ProbeTmpDir "probe_config.json"
    New-Item -ItemType Directory -Path $ProbeTmpAceDir -Force | Out-Null
    Write-Utf8NoBom $ProbeTmpCfg ($qgDefaultRaw.TrimEnd() + "`n")
    $probeEnv = @{
        QUOTA_GUARD_STATE_DB  = $ProbeTmpDb
        ACE_CACHE_DIR         = $ProbeTmpAceDir
        ACE_ADMIN_CONFIG_PATH = $ProbeTmpCfg
    }
    try {
        $qDb    = Format-WinArg $ProbeTmpDb
        $qAceDb = Format-WinArg $ProbeTmpAceDb
        $qCfg   = Format-WinArg $ProbeTmpCfg
        $probeSelf = Invoke-ProcessStdin $FastExePath @("self_check") "" 10000 $probeEnv
        $probePre  = Invoke-ProcessStdin $FastExePath @("pre_invocation", "--state-db", $qDb, "--ace-db", $qAceDb, "--config", $qCfg) '{"conversationId":""}' 10000 $probeEnv
        $probePost = Invoke-ProcessStdin $FastExePath @("post_invocation", "--state-db", $qDb, "--ace-db", $qAceDb, "--config", $qCfg) '{"conversationId":""}' 10000 $probeEnv
        $probeStop = Invoke-ProcessStdin $FastExePath @("stop", "--state-db", $qDb, "--ace-db", $qAceDb, "--config", $qCfg) '{"conversationId":""}' 10000 $probeEnv
        $probeEdit = Invoke-ProcessStdin $FastExePath @("pre_tool_edit", "--state-db", $qDb, "--ace-db", $qAceDb, "--config", $qCfg) '{"conversationId":"","toolCall":{"name":"edit_file","args":{}}}' 10000 $probeEnv
        $probeAce  = Invoke-ProcessStdin $FastExePath @("pre_tool", "--state-db", $qDb, "--ace-db", $qAceDb, "--config", $qCfg) '{"conversationId":"","toolCall":{"name":"mcp_ace_read","args":{"path":"C:/dummy.py"}}}' 10000 $probeEnv
        $verRx = '"version"\s*:\s*"' + [regex]::Escape($AntiLimityVersion) + '"'
        if ($probeSelf.ExitCode -eq 0 -and $probeSelf.Stdout -match $verRx `
            -and $probePre.ExitCode -eq 0 -and $probePre.Stdout.Trim() -eq "{}" `
            -and $probePost.ExitCode -eq 0 -and $probePost.Stdout.Trim() -eq "{}" `
            -and $probeStop.ExitCode -eq 0 -and $probeStop.Stdout.Trim() -eq "{}" `
            -and $probeEdit.ExitCode -eq 0 -and $probeEdit.Stdout -match '"decision"\s*:\s*"allow"' `
            -and $probeAce.ExitCode -eq 0 -and $probeAce.Stdout -match '"decision"\s*:\s*"allow"') {
            $UseNativeFast = $true
            Write-Ok "Native C++20 hook accelerator active (v$AntiLimityVersion, 3 OS DLLs, WAL v12, <= 14 ms)!"
        } else {
            Write-Warn "Native .exe probe did not pass on this host — using pure-Python -S -B hook fallback."
        }
    } finally {
        if (Test-Path -LiteralPath $ProbeTmpDir) {
            Remove-Item -LiteralPath $ProbeTmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$preInvCmd     = if ($UseNativeFast) { "`"$FastExePath`" pre_invocation" }  else { "`"$PythonExe`" -S -B `"$RunnerPath`" pre_invocation" }
$postInvCmd    = if ($UseNativeFast) { "`"$FastExePath`" post_invocation" } else { "`"$PythonExe`" -S -B `"$RunnerPath`" post_invocation" }
$stopCmd       = if ($UseNativeFast) { "`"$FastExePath`" stop" }            else { "`"$PythonExe`" -S -B `"$RunnerPath`" stop" }
$preEditCmd    = if ($UseNativeFast) { "`"$FastExePath`" pre_tool_edit" }   else { "`"$PythonExe`" -S -B `"$RunnerPath`" pre_tool" }
$preFastAceCmd = if ($UseNativeFast) { "`"$FastExePath`" pre_tool" }        else { "`"$PythonExe`" -S -B `"$RunnerPath`" pre_tool" }
$postToolCmd   = if ($UseNativeFast) { "`"$FastExePath`" post_tool" }       else { "`"$PythonExe`" -S -B `"$RunnerPath`" post_tool" }
$preToolPyCmd  = "`"$PythonExe`" -S -B `"$RunnerPath`" pre_tool"

# hooks.json non-destructive merge (routes 19 native matchers incl. mcp_ace_admin/ultracode for SEC-11E/SEC-12B + Stop hook)
$hooksPath = Join-Path $ConfigDir "hooks.json"
$hooksRoot = [ordered]@{}
if (Test-Path -LiteralPath $hooksPath -PathType Leaf) {
    try {
        $existingHooks = ([System.IO.File]::ReadAllText($hooksPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if ($existingHooks) {
            foreach ($prop in $existingHooks.PSObject.Properties) {
                if ($prop.Name -ne "quota-guard") {
                    $hooksRoot[$prop.Name] = $prop.Value
                }
            }
        }
    } catch {}
}
$hooksRoot["quota-guard"] = [ordered]@{
    enabled = $true
    PreInvocation = @(
        [ordered]@{ type = "command"; command = $preInvCmd; timeout = 10 }
    )
    PostInvocation = @(
        [ordered]@{ type = "command"; command = $postInvCmd; timeout = 10 }
    )
    Stop = @(
        [ordered]@{ type = "command"; command = $stopCmd; timeout = 10 }
    )
    PreToolUse = @(
        [ordered]@{
            matcher = "edit_file"
            hooks = @(
                [ordered]@{ type = "command"; command = $preEditCmd; timeout = 10 }
            )
        },
        [ordered]@{
            matcher = "mcp_ace_read|mcp_ace_grep|mcp_ace_graph|mcp_ace_vm|mcp_ace_exec|mcp_ace_media|mcp_ace_memory|mcp_ace_admin|mcp_ace_admin_ui_action|mcp_ace_ultracode|mcp_ace_ultracode_ui_action|call_mcp_tool|read_file|write_file|run_command|search_web|manage_task|send_message|define_subagent|list_dir|find_by_name|grep_search|view_file|view_file_outline|view_code_item|replace_file_content|multi_replace_file_content|command_status|send_command_input|read_terminal|list_resources|read_resource|manage_subagents|schedule"
            hooks = @(
                [ordered]@{ type = "command"; command = $preFastAceCmd; timeout = 10 }
            )
        },
        [ordered]@{
            matcher = "invoke_subagent|swarm|run_workflow"
            hooks = @(
                [ordered]@{ type = "command"; command = $preToolPyCmd; timeout = 10 }
            )
        }
    )
    PostToolUse = @(
        [ordered]@{
            matcher = "edit_file|write_file"
            hooks = @(
                [ordered]@{ type = "command"; command = $postToolCmd; timeout = 5 }
            )
        }
    )
}
Write-Utf8NoBom $hooksPath (($hooksRoot | ConvertTo-Json -Depth 16) + "`n")
Write-Ok "hooks.json generated for this machine (zero-BOM UTF-8, 19 native pre_tool matchers + Stop hook, custom hooks preserved)"

# --- 8. Live Self-Test (Strictly Isolated Temp ACE_CACHE_DIR & Temp state.db — Zero Live DB Writes!) ---
Write-Info "[7/8] Running AntiLimity v$AntiLimityVersion isolated live self-test..."
$selfTestCode = @'
import ast, json, os, subprocess, sys, tempfile
from pathlib import Path

cfg_dir = Path(sys.argv[1])
py_exe = sys.argv[2]
use_fast = (sys.argv[3] == "1")
expected_ver = sys.argv[4]
scripts_dir = cfg_dir / "scripts"
runner = str(scripts_dir / "quota_guard_runner.py")
fast_exe = str(scripts_dir / "quota_guard_fast.exe")
qg_cfg_path = str(cfg_dir / "quota_guard_config.json")

# 1. Zero BOM & valid JSON / Python syntax (in-memory compile -> zero __pycache__)
for rel in ("hooks.json", "mcp_config.json", "quota_guard_config.json", "config.json"):
    p = cfg_dir / rel
    raw = p.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM in {p}"
    json.loads(raw.decode("utf-8"))

qg_cfg = json.loads((cfg_dir / "quota_guard_config.json").read_text(encoding="utf-8"))
assert qg_cfg.get("version") == expected_ver, f"Bad quota_guard_config version: {qg_cfg.get('version')}"
assert qg_cfg.get("product") == "AntiLimity", f"Bad product: {qg_cfg.get('product')}"
assert isinstance(qg_cfg.get("test_overrides"), dict), f"Bad test_overrides: {qg_cfg.get('test_overrides')}"
assert isinstance(qg_cfg.get("autonomy"), dict), f"Missing autonomy block: {qg_cfg}"
assert qg_cfg["autonomy"].get("forbid_os_elevation") is True, f"forbid_os_elevation must be True: {qg_cfg['autonomy']}"
assert isinstance(qg_cfg.get("ultracode"), dict), f"Missing ultracode block: {qg_cfg}"
assert qg_cfg["ultracode"].get("never_elevate_permissions") is True, f"never_elevate_permissions must be True: {qg_cfg['ultracode']}"

mcp_cfg = json.loads((cfg_dir / "mcp_config.json").read_text(encoding="utf-8"))
ace_tools = mcp_cfg["mcpServers"]["ace"]["tools"]
assert (
    ace_tools["media"]["eager"] is False
    and ace_tools["branch"]["eager"] is False
    and ace_tools["admin"]["eager"] is False
    and ace_tools["ultracode"]["eager"] is False
), ace_tools
assert sum(1 for v in ace_tools.values() if v.get("eager")) == 6, ace_tools

hooks_cfg = json.loads((cfg_dir / "hooks.json").read_text(encoding="utf-8"))
qg_hooks = hooks_cfg.get("quota-guard", {})
assert isinstance(qg_hooks.get("Stop"), list) and len(qg_hooks["Stop"]) >= 1, f"Missing Stop hook in hooks.json: {qg_hooks}"
pre_matchers_all = "|".join(str(e.get("matcher", "")) for e in qg_hooks.get("PreToolUse", []))
assert "mcp_ace_admin" in pre_matchers_all and "mcp_ace_admin_ui_action" in pre_matchers_all, f"Missing mcp_ace_admin/mcp_ace_admin_ui_action matcher in hooks.json: {pre_matchers_all}"
assert "mcp_ace_ultracode" in pre_matchers_all and "mcp_ace_ultracode_ui_action" in pre_matchers_all, f"Missing mcp_ace_ultracode/mcp_ace_ultracode_ui_action matcher in hooks.json: {pre_matchers_all}"

plugin_dir = cfg_dir / "plugins" / "antilimity"
if (plugin_dir / "plugin.json").is_file():
    pj = json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8"))
    assert pj.get("version") == expected_ver, f"Bad plugin.json version: {pj}"
    assert not (plugin_dir / "mcp_config.json").exists(), "Duplicate mcp_config.json inside global plugin folder!"
    assert not (plugin_dir / "hooks.json").exists(), "Duplicate hooks.json inside global plugin folder!"

for pyf in sorted(list(scripts_dir.glob("*.py")) + [cfg_dir / "workflows" / "ace_branch" / "__init__.py"]):
    raw = pyf.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM in {pyf}"
    flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT if pyf.name == "ace_branch_runner.py" else 0
    compile(raw.decode("utf-8"), str(pyf), "exec", flags=flags)

# 2 & 3. Strictly isolated temp ACE_CACHE_DIR + temp state.db (NEVER touches or wipes live ace_state.db!)
with tempfile.TemporaryDirectory(prefix="antilimity_st_") as td:
    td_path = Path(td)
    tmp_db = str(td_path / "state.db")
    tmp_ace_cache = td_path / "ace_cache"
    tmp_ace_cache.mkdir(parents=True, exist_ok=True)
    tmp_ace_db = str(tmp_ace_cache / "ace_state.db")
    tmp_json = td_path / "clean_sample.json"
    tmp_json.write_text('{"ok": true}\n', encoding="utf-8")
    # Default-mode + UltraCode-OFF copy of config so hook fast-path tests pass cleanly even when -AutonomyMode admin or -UltraCode was selected
    tmp_cfg_obj = json.loads(json.dumps(qg_cfg))
    tmp_cfg_obj.setdefault("autonomy", {})["mode"] = "default"
    tmp_cfg_obj.setdefault("ultracode", {})["enabled"] = False
    tmp_cfg_path = str(td_path / "selftest_config.json")
    Path(tmp_cfg_path).write_text(json.dumps(tmp_cfg_obj, indent=2) + "\n", encoding="utf-8")

    iso_env = dict(os.environ)
    iso_env["QUOTA_GUARD_STATE_DB"] = tmp_db
    iso_env["QUOTA_GUARD_EVENTS_LOG"] = str(td_path / "quota_guard_events.jsonl")
    iso_env["ACE_CACHE_DIR"] = str(tmp_ace_cache)
    iso_env["ACE_ADMIN_CONFIG_PATH"] = tmp_cfg_path
    iso_env["PYTHONIOENCODING"] = "utf-8"
    iso_env["PYTHONUTF8"] = "1"
    iso_env["PYTHONDONTWRITEBYTECODE"] = "1"

    def call_hook(mode, payload, native=False):
        if native and use_fast:
            cmd = [fast_exe, mode, "--state-db", tmp_db, "--ace-db", tmp_ace_db, "--config", tmp_cfg_path]
        else:
            cmd = [py_exe, "-S", "-B", runner, mode]
        res = subprocess.run(cmd, input=json.dumps(payload).encode("utf-8"), capture_output=True, env=iso_env, timeout=12)
        assert res.returncode == 0, f"{mode} rc={res.returncode} err={res.stderr!r}"
        return json.loads(res.stdout.decode("utf-8"))

    test_cid = "install-selftest-antilimity"
    assert call_hook("pre_invocation", {"conversationId": test_cid}, native=True) == {}
    assert call_hook("post_invocation", {"conversationId": test_cid}, native=True) == {}
    assert call_hook("stop", {"conversationId": test_cid}, native=True) == {}
    assert call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "mcp_ace_read", "args": {"path": "C:/dummy.py"}}}, native=True).get("decision") == "allow"
    assert call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "mcp_ace_memory", "args": {"action": "brief", "scope": "repo"}}}, native=True).get("decision") == "allow"
    assert call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "define_subagent", "args": {"Name": "selftest_helper"}}}, native=True).get("decision") == "allow"
    assert call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "write_file", "args": {"Path": str(td_path / "new.txt"), "Content": "hi", "Overwrite": False}}}, native=True).get("decision") == "allow"
    assert call_hook("pre_tool_edit", {"conversationId": test_cid, "toolCall": {"name": "edit_file", "args": {"Path": "C:/dummy.txt"}}}, native=True).get("decision") == "allow"
    assert call_hook("post_tool", {"conversationId": test_cid, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(tmp_json)}}}, native=True) == {}

    # Full reasoning model preserved for architecture & research; sleep-guard active
    r_res = call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Codebase Researcher", "Prompt": "Analyze architecture"}}})
    assert "overwrite" not in r_res and r_res.get("decision") == "allow", f"research wrongly downgraded: {r_res}"
    r_arc = call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "arch", "Role": "Senior Architect", "Prompt": "Design"}}})
    assert "overwrite" not in r_arc and r_arc.get("decision") == "allow", f"architect wrongly downgraded: {r_arc}"
    r_slp = call_hook("pre_tool", {"conversationId": test_cid, "toolCall": {"name": "run_command", "args": {"CommandLine": "Start-Sleep -Seconds 5"}}}, native=True)
    assert r_slp.get("decision") == "deny", f"sleep guard failed: {r_slp}"

    # Live stdio JSON-RPC check of ace_mcp.py + 6 eager tools (<= 3,316 B) + lazy ultracode + MCP App resource + ACE-VM sandbox
    p = subprocess.Popen(
        [py_exe, "-u", "-B", str(scripts_dir / "ace_mcp.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", env=iso_env
    )
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "antilimity-installer", "version": expected_ver}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "ui://antilimity/admin-panel.html"}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vm", "arguments": {"mode": "query", "path": str(scripts_dir), "code": "print(21 * 2)"}}},
    ]
    for r in reqs:
        p.stdin.write(json.dumps(r) + "\n")
    p.stdin.flush()
    p.stdin.close()
    lines = [ln.strip() for ln in p.stdout.read().splitlines() if ln.strip().startswith("{")]
    p.wait(timeout=20)
    msgs = [json.loads(ln) for ln in lines]
    init_r = next(m["result"] for m in msgs if m.get("id") == 1)
    tools = next(m["result"]["tools"] for m in msgs if m.get("id") == 2)
    res_list = next(m["result"] for m in msgs if m.get("id") == 3)
    res_read = next(m["result"] for m in msgs if m.get("id") == 4)
    vm_r = next(m["result"] for m in msgs if m.get("id") == 5)
    assert init_r.get("serverInfo", {}).get("version") == expected_ver, init_r
    assert "resources" in init_r.get("capabilities", {}), init_r
    names = {t["name"] for t in tools}
    assert {"read", "grep", "exec", "memory", "media", "graph", "vm", "branch", "admin", "ultracode", "admin_ui_action"}.issubset(names), names
    eager_tools = [t for t in tools if t["name"] not in ("branch", "media", "admin", "ultracode", "admin_ui_action")]
    assert len(eager_tools) == 6, [t["name"] for t in eager_tools]
    eager_bytes = len(json.dumps(eager_tools, separators=(",", ":")).encode("utf-8"))
    assert eager_bytes <= 3316, f"Expected <= 3316 B for 6 eager tools, got {eager_bytes}"
    uris = [r.get("uri") for r in res_list.get("resources", [])]
    assert "ui://antilimity/admin-panel.html" in uris, res_list
    contents = res_read.get("contents", [])
    assert contents and contents[0].get("mimeType") == "text/html;profile=mcp-app" and len(contents[0].get("text", "")) > 500, res_read
    vm_txt = "".join(c.get("text", "") for c in vm_r.get("content", []))
    assert "42" in vm_txt, f"VM self-test failed: {vm_txt}"

# Clean selftest-only event lines without ever touching live ace_state.db
ev = scripts_dir / "quota_guard_events.jsonl"
if ev.exists():
    kept = [l for l in ev.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip() and "install-selftest" not in l]
    if kept:
        ev.write_text("\n".join(kept) + "\n", encoding="utf-8")
    else:
        ev.unlink(missing_ok=True)
print(f"SELFTEST_ANTILIMITY_ALL_OK EAGER_BYTES={eager_bytes}")
'@

$fastFlag = if ($UseNativeFast) { "1" } else { "0" }
$stRes = Invoke-ProcessStdin $PythonExe @("-B", "-", (Format-WinArg $ConfigDir), (Format-WinArg $PythonExe), $fastFlag, $AntiLimityVersion) $selfTestCode 30000
if ($stRes.ExitCode -ne 0 -or ($stRes.Stdout -notmatch "SELFTEST_ANTILIMITY_ALL_OK")) {
    $stMsg = ($stRes.Stdout + "`n" + $stRes.Stderr).Trim()
    throw "Self-test failed:`n$stMsg"
}
# Commit backup pointers ONLY after transactional install & self-test succeed
if ($nextPreinstallPtr) {
    Write-Utf8NoBom $preinstallPtrPath $nextPreinstallPtr
}
Write-Utf8NoBom $lastPtrPath $BackupDir
Write-Ok "Self-test passed 100% (0 BOM, isolated ACE_CACHE_DIR & state.db, live MCP [6 eager <= 3,316 B + lazy ultracode], ACE-VM)!"
} catch {
    $errMsg = $_.Exception.Message
    Write-Err "Installation failed:`n$errMsg"
    Restore-PreInstallState
    Show-Popup "AntiLimity v$AntiLimityVersion — Installation Rolled Back" "Installation failed and your pre-install configuration has been restored automatically:`n$errMsg" "Error"
    exit 1
}

# --- 9. Optional Antigravity Restart ---
Write-Info "[8/8] Checking running Antigravity instance..."
$AgyExe = Find-AntigravityExe
$AgyRunning = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
$LsRunning  = @(Get-Process -Name "language_server" -ErrorAction SilentlyContinue)
$Restarted = $false

if (-not $NoRestart -and -not $NonInteractive) {
    if ($AgyRunning.Count -gt 0 -or $LsRunning.Count -gt 0) {
        Write-Warn "Antigravity is currently running — restart it to load AntiLimity v$AntiLimityVersion."
        $ansRs = Read-Host "Restart Antigravity now? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($ansRs) -or $ansRs -match "^[YyДд]") {
            Write-Info "Stopping Antigravity and language_server..."
            Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Get-Process -Name "language_server" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
            if ($AgyExe) {
                Write-Info "Starting Antigravity -> $AgyExe"
                Start-Process -FilePath $AgyExe
                $Restarted = $true
                Write-Ok "Antigravity restarted!"
            } else {
                Write-Warn "Antigravity.exe was not found automatically — launch it manually."
            }
        }
    } elseif ($AgyExe) {
        $ansLaunch = Read-Host "Antigravity is closed. Launch it now? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($ansLaunch) -or $ansLaunch -match "^[YyДд]") {
            Start-Process -FilePath $AgyExe
            $Restarted = $true
            Write-Ok "Antigravity launched!"
        }
    }
}

$engineLabel = if ($UseNativeFast) { "Native C++20 (<= 14 ms, 3 OS DLLs, WAL v12 + Stop hook) + Python -S -B" } else { "Python -S -B (portable fallback)" }
$ffLabel     = if ($FfmpegExe) { "ACTIVE (ffmpeg found)" } else { "Optional (install via: winget install Gyan.FFmpeg)" }
$modeLabel   = if ($Profile -eq "engineer") { "[2] Full Engineering Profile (Root-Cause First & Ground-Truth rules, no persona)" } else { "[1] Clean Engine (pure optimization & semantic tools, zero persona)" }
$autoRootNote = if ($AdminRoot) { " (locked: $AdminRoot)" } else { "" }
$autoLabel    = if (-not [string]::IsNullOrWhiteSpace($AutonomyMode)) { "$AutonomyMode$autoRootNote" } else { "default (switch anytime via Control Panel UI, /admin, or admin.bat)" }
$ucLabel      = if ($UltraCode) { "ON (orthogonal intelligence & orchestration layer, SEC-12)" } else { "OFF (toggle anytime via Control Panel UI, /ultracode, or ultracode.bat)" }
$rsNote      = if ($Restarted) { "Antigravity has been restarted — AntiLimity v$AntiLimityVersion is active!" } else { "Restart Antigravity (or run MCP Refresh) to activate AntiLimity v$AntiLimityVersion." }

$summary = @"
AntiLimity v$AntiLimityVersion installed successfully!

  Profile     : $modeLabel
  Autonomy    : $autoLabel
  UltraCode   : $ucLabel
  MCP Server  : ON (6 eager <= 3,316 B + 4 lazy media/branch/admin/ultracode + MCP App UI)
  Plugin      : plugins\antilimity\ (/admin + /ultracode skills + unified panel, zero duplicates)
  AST Indexer : $TsStatus
  Hook Engine : $engineLabel
  Media Sheets: $ffLabel
  Model Policy: Full 512k context & full reasoning tier preserved
  Backup Dir  : $BackupDir

$rsNote

Admin CLI   : admin.bat
UltraCode   : ultracode.bat
Health check: doctor.bat
Quota audit : check_quota_audit.bat
1-click undo: uninstall.bat
"@

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Green
Write-Host $summary -ForegroundColor White
Write-Host "====================================================================" -ForegroundColor Green

Show-Popup "AntiLimity v$AntiLimityVersion — Installed!" $summary "Information"
exit 0
