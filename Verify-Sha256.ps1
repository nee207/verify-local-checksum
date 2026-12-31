<#
.SYNOPSIS
    计算并校验文件哈希 (MD5/SHA1/SHA256/SHA384/SHA512)，支持交互、拖拽和命令行。
.EXAMPLE
    .\Verify-Sha256.ps1                                  # 全交互
.EXAMPLE
    .\Verify-Sha256.ps1 "D:\a.7z"                        # 计算后提示核对；同目录有清单时先提示
.EXAMPLE
    .\Verify-Sha256.ps1 "D:\checksum.txt"                # 按清单批量核对
.EXAMPLE
    .\Verify-Sha256.ps1 "D:\a.7z" "sha256:<64位哈希>"    # 直接核对，不提问
.EXAMPLE
    .\Verify-Sha256.ps1 -TargetFile "D:\a.7z" -NoPrompt  # 自动找清单，不提问
.EXAMPLE
    .\Verify-Sha256.ps1 -TargetFile "D:\hashes.txt" -AsTarget   # 强制按目标文件处理，不识别为清单
.EXAMPLE
    .\Verify-Sha256.ps1 -PairFile1 "D:\a.7z" -PairFile2 "D:\SHA256SUMS"  # 成对拖入（顺序不限）
.EXAMPLE
    .\Verify-Sha256.ps1 "D:\a.7z" -Strict   # 严格模式：计算期间禁止写入，被占用即报错
.EXAMPLE
    .\Verify-Sha256.ps1 -InputFiles "D:\a.7z|D:\b.bin|D:\SHA256SUMS"  # 多目标 + 一清单成组核对
.EXAMPLE
    .\Verify-Sha256.ps1 "D:\a.7z" -CopyHash   # 计算后复制 SHA256 到剪贴板（默认关）
.EXAMPLE
    .\Verify-Sha256.ps1 -GenerateChecksum -SearchDir "D:\dl" -Recurse  # 生成 SHA256SUMS
.NOTES
    退出码：0 匹配（或交互时主动退出）；1 不匹配；2 异常、文件缺失或清单有未解析/跳过记录；
            3 仅计算、未核对。批量时优先级 1 > 2 > 3 > 0。
    清单支持 GNU/BSD 格式、"文件名: 哈希"、"SHA256: 哈希"，编码支持
    UTF-8/UTF-16/UTF-32（含 BOM）及无 BOM 的 GB18030/GBK 中文文件名。
    PGP 签名清单只解析其中哈希，不验证签名，运行时会明确警告。
    并发写入默认尽力检测（长度/修改时间/创建时间比对），不是强保证；
    -Strict 时以禁止写入方式打开，被占用即报错，见 README。
#>
[CmdletBinding()]
param (
    [Parameter(Position = 0)][string]$TargetFile,
    [Parameter(Position = 1)][Alias('ExpectedHash')][string]$ExpectedSha256,
    [string]$ChecksumFile,
    [string]$SearchDir,
    [ValidateSet('MD5', 'SHA1', 'SHA256', 'SHA384', 'SHA512')]
    [string[]]$Algorithm = @('MD5', 'SHA1', 'SHA256', 'SHA512'),
    [switch]$NoPrompt,
    [switch]$Strict,
    [switch]$AsTarget,
    [switch]$AsChecksum,
    [string]$PairFile1,
    [string]$PairFile2,
    [string]$InputFiles,
    [switch]$CopyHash,
    [switch]$GenerateChecksum,
    [string]$OutputFile,
    [switch]$Recurse,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
try { if ([Console]::IsInputRedirected) { $NoPrompt = $true } } catch { }
$script:AlgorithmExplicit = $PSBoundParameters.ContainsKey('Algorithm')
$Algorithm = @($Algorithm | ForEach-Object { $_.ToUpper() } | Select-Object -Unique)

$algoByLength = @{ 32 = 'MD5'; 40 = 'SHA1'; 64 = 'SHA256'; 96 = 'SHA384'; 128 = 'SHA512' }
$lengthByAlgo = @{ 'MD5' = 32; 'SHA1' = 40; 'SHA256' = 64; 'SHA384' = 96; 'SHA512' = 128 }
$hashRx = '(?:[0-9a-f]{128}|[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})'
$sumNameHint = '(checksum|sha\d*sums?|md5sums?|(^|[._-])sums?(\.txt)?$|\.(md5|sha\d*)(sum)?(\.txt)?$)'

# ---------- 基础函数 ----------
function Format-InputPath([string]$Path) {
    $text = $Path.Trim()
    if ($text.Length -ge 2) {
        $first = $text[0]; $last = $text[$text.Length - 1]
        if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
            $text = $text.Substring(1, $text.Length - 2).Trim()
        }
    }
    return $text
}

function Expand-PathText([string]$Path) {
    $text = Format-InputPath $Path
    if ($text -eq '~' -or $text.StartsWith('~\') -or $text.StartsWith('~/')) {
        $text = $HOME + $text.Substring(1)
    }
    return [System.Environment]::ExpandEnvironmentVariables($text)
}

function Get-FullFilePath([string]$Path) {
    $clean = Expand-PathText $Path
    if (-not (Test-Path -LiteralPath $clean -PathType Leaf)) { throw "文件不存在或路径指向目录: $clean" }
    return (Get-Item -LiteralPath $clean -Force).FullName
}

# 把用户给的校验值规范化为大写哈希；不是哈希形态时返回 $null。
# 接受 "sha256:<哈希>" 前缀，以及带空格/连字符分组的哈希。
function ConvertTo-NormalizedHash([string]$Value) {
    $text = Format-InputPath $Value
    $prefixAlgo = $null
    if ($text -match '^(md5|sha-?1|sha-?256|sha-?384|sha-?512)\s*[:=]\s*(.+)$') {
        $prefixAlgo = ($Matches[1] -replace '-', '').ToUpper()
        $text = $Matches[2].Trim()
    }
    $bare = $text -replace '[\s-]', ''
    if ($bare -notmatch "^$hashRx$") {
        if ($prefixAlgo) { throw "哈希值格式无效（应为 32/40/64/96/128 位十六进制）" }
        return $null
    }
    if ($prefixAlgo -and $lengthByAlgo[$prefixAlgo] -ne $bare.Length) {
        throw "前缀算法 $prefixAlgo 与哈希长度 $($bare.Length) 不一致"
    }
    return $bare.ToUpper()
}

function Format-EntryName([string]$Name) {
    $text = Format-InputPath ([string]$Name)
    $text = $text -replace '\\', '/'
    while ($text.StartsWith('./')) { $text = $text.Substring(2) }
    return $text.Trim()
}

function ConvertFrom-ChecksumLine([string]$Line) {
    $hash = $null; $name = ""
    if ($Line -match "^\s*(MD5|SHA1|SHA256|SHA384|SHA512)\s*\((.+)\)\s*=\s*($hashRx)\s*$") {
        $name = $Matches[2]; $hash = $Matches[3]
        if ($lengthByAlgo[$Matches[1].ToUpper()] -ne $hash.Length) { return }
    }
    elseif ($Line -match "^\s*(?:MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)\s*[:=]\s*($hashRx)\s*$") {
        $hash = $Matches[1]
    }
    elseif ($Line -match "^\s*($hashRx)(?:\s+\*?(.+?))?\s*$") {
        $hash = $Matches[1]; $name = [string]$Matches[2]
    }
    elseif ($Line -match "^\s*(.+?)\s*[:=`t]\s*($hashRx)\s*$") {
        $name = $Matches[1]; $hash = $Matches[2]
    }
    else { return }
    [pscustomobject]@{
        Hash      = $hash.ToUpper()
        Name      = (Format-EntryName $name)
        Algorithm = $algoByLength[$hash.Length]
    }
}

function Get-ImpliedName([string]$SumPath) {
    $leaf = Split-Path -Leaf $SumPath
    if ($leaf -match '^(.+?)\.(md5|sha\d*)(sum)?(\.txt)?$') { return $Matches[1] }
    return ""
}

function Test-IgnorableLine([string]$Line) {
    if ($Line -match '^\s*([#;]|$)') { return $true }
    if ($Line -match '^\s*-{3,}.*-{3,}\s*$') { return $true }
    # 标题行，如 "SHA256 hashes:" / "Checksums:"（含关键词、以冒号结尾、无哈希）
    if ($Line -match '^\s*(md5|sha\d*|checksums?|hash(es)?)\b.*[:：]\s*$') { return $true }
    return $false
}

# 读取清单文本：BOM 判定 UTF-8/16/32；无 BOM 先严格 UTF-8，失败回退 GB18030/GBK。
function Read-TextLines([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) { return @() }
    $encoding = $null; $offset = 0
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE -and $bytes[2] -eq 0x00 -and $bytes[3] -eq 0x00) {
        $encoding = [System.Text.Encoding]::UTF32; $offset = 4
    }
    elseif ($bytes.Length -ge 4 -and $bytes[0] -eq 0x00 -and $bytes[1] -eq 0x00 -and $bytes[2] -eq 0xFE -and $bytes[3] -eq 0xFF) {
        $encoding = New-Object System.Text.UTF32Encoding($true, $false); $offset = 4
    }
    elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $encoding = [System.Text.Encoding]::UTF8; $offset = 3
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $encoding = [System.Text.Encoding]::Unicode; $offset = 2
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $encoding = [System.Text.Encoding]::BigEndianUnicode; $offset = 2
    }
    else {
        $probe = [math]::Min($bytes.Length, 8192)
        for ($i = 0; $i -lt $probe; $i++) {
            if ($bytes[$i] -eq 0) { throw "疑似二进制文件，不是文本校验清单: $Path" }
        }
        try {
            $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
            $text = $strictUtf8.GetString($bytes)
            return @($text -split "\r\n|\n|\r")
        }
        catch {
            foreach ($codePage in @(54936, 936)) {
                try { $encoding = [System.Text.Encoding]::GetEncoding($codePage); break } catch { }
            }
            if (-not $encoding) { $encoding = [System.Text.Encoding]::Default }
        }
    }
    $text = $encoding.GetString($bytes, $offset, $bytes.Length - $offset)
    return @(($text.TrimStart([char]0xFEFF)) -split "\r\n|\n|\r")
}

# 返回 Entries + Unparsed（未解析的非注释行）+ IsPgpSigned，不再静默丢弃坏行。
function Read-ChecksumFile([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Length -gt 1MB) { throw "校验清单超过 1MB，疑似传错文件: $Path" }
    $entries = @(); $unparsed = @(); $isPgp = $false; $state = 'body'
    foreach ($line in (Read-TextLines $Path)) {
        if ($state -eq 'signature') { continue }
        if ($line -match 'BEGIN PGP SIGNED MESSAGE') { $isPgp = $true; $state = 'header'; continue }
        if ($line -match 'BEGIN PGP SIGNATURE') { $isPgp = $true; $state = 'signature'; continue }
        if ($state -eq 'header') {
            if ($line -match '^\s*$') { $state = 'body' }
            continue
        }
        if (Test-IgnorableLine $line) { continue }
        $e = ConvertFrom-ChecksumLine $line
        if (-not $e) { $unparsed += $line.Trim(); continue }
        if (-not $e.Name) { $e.Name = Get-ImpliedName $Path }
        $entries += $e
    }
    [pscustomobject]@{
        Entries     = @($entries)
        Unparsed    = @($unparsed)
        IsPgpSigned = $isPgp
        Path        = $Path
    }
}

function Write-ChecksumWarnings($Parsed) {
    if ($Parsed.IsPgpSigned) {
        Write-Warning "检测到 PGP 签名清单，本脚本未验证签名，仅核对其中哈希: $($Parsed.Path)"
    }
    if ($Parsed.Unparsed.Count -gt 0) {
        Write-Warning "清单中有 $($Parsed.Unparsed.Count) 行未解析（可能损坏或格式不支持）: $($Parsed.Path)"
        foreach ($line in ($Parsed.Unparsed | Select-Object -First 5)) {
            Write-Warning "  未解析: $line"
        }
    }
}

function Test-IsChecksumFile([string]$Path) {
    try {
        $length = (Get-Item -LiteralPath $Path -Force).Length
        if ($length -eq 0 -or $length -gt 1MB) { return $false }
        $parsed = Read-ChecksumFile $Path
        if ($parsed.Entries.Count -eq 0) { return $false }
        if ((Split-Path -Leaf $Path) -match $sumNameHint) { return $true }
        return ($parsed.Unparsed.Count -eq 0)
    }
    catch { return $false }
}

# 单次读取计算多种哈希；创建失败的算法回退到 Get-FileHash。
# 并发写入：默认尽力检测，以 FileShare.ReadWrite 打开（允许其他进程
# 写入，避免文件被占用时无法计算），计算前后比对长度/修改时间/创建
# 时间，变化则报错。等长覆盖且时间戳未变化或被还原、文件系统时间
# 分辨率粗（如 FAT/部分网络盘）等情形可能漏检，不得表述为强保证。
# -Strict 时以 FileShare.Read 打开，计算期间禁止其他进程写入/删除，
# 文件已被写入进程占用则直接报错；保证范围以 Windows 文件共享语义
# 为限（特权/内核级写入不在内），且不做稳定快照。
function Get-Digests([string]$FilePath, [string[]]$Names) {
    $Names = @($Names | ForEach-Object { $_.ToUpper() } | Select-Object -Unique)
    $hashers = @{}
    $fallback = @()
    $result = @{}

    foreach ($n in $Names) {
        try {
            $obj = switch ($n) {
                'MD5'    { [System.Security.Cryptography.MD5]::Create() }
                'SHA1'   { [System.Security.Cryptography.SHA1]::Create() }
                'SHA256' { [System.Security.Cryptography.SHA256]::Create() }
                'SHA384' { [System.Security.Cryptography.SHA384]::Create() }
                'SHA512' { [System.Security.Cryptography.SHA512]::Create() }
            }
            if ($null -eq $obj) { throw "Create() 返回空对象" }
            $hashers[$n] = $obj
        }
        catch {
            Write-Warning "$n 流式计算初始化失败，改用 Get-FileHash。原因: $($_.Exception.Message)"
            $fallback += $n
        }
    }

    if ($hashers.Count -gt 0) {
        $before = Get-Item -LiteralPath $FilePath -Force
        $stream = $null
        try {
            $shareMode = [System.IO.FileShare]::ReadWrite
            if ($Strict) { $shareMode = [System.IO.FileShare]::Read }
            try {
                $stream = New-Object System.IO.FileStream(
                    $FilePath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    $shareMode,
                    1048576,
                    [System.IO.FileOptions]::SequentialScan)
            }
            catch {
                if ($Strict) {
                    throw "严格模式：文件已被占用或正在写入，无法禁止写入读取，请关闭占用程序后重试: $FilePath（$($_.Exception.Message)）"
                }
                throw
            }
            $buffer = New-Object byte[] (4MB)
            $total = [math]::Max($before.Length, 1)
            $done = [long]0
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                foreach ($h in $hashers.Values) { [void]$h.TransformBlock($buffer, 0, $read, $null, 0) }
                $done += $read
                if ($before.Length -gt 32MB -and $timer.ElapsedMilliseconds -ge 300) {
                    $percent = [int][math]::Floor([math]::Min(99, 100 * $done / $total))
                    Write-Progress -Activity "正在计算哈希" -PercentComplete $percent
                    $timer.Restart()
                }
            }
            $after = Get-Item -LiteralPath $FilePath -Force
            if ($done -ne $before.Length -or $after.Length -ne $before.Length -or
                $after.LastWriteTimeUtc -ne $before.LastWriteTimeUtc -or
                $after.CreationTimeUtc -ne $before.CreationTimeUtc) {
                throw "文件在计算期间发生变化，结果不可信，请待文件稳定后重试: $FilePath"
            }
            foreach ($n in @($hashers.Keys)) {
                [void]$hashers[$n].TransformFinalBlock($buffer, 0, 0)
                $result[$n] = [System.BitConverter]::ToString($hashers[$n].Hash).Replace('-', '')
            }
        }
        finally {
            if ($stream) { $stream.Dispose() }
            foreach ($h in $hashers.Values) { $h.Dispose() }
            Write-Progress -Activity "正在计算哈希" -Completed
        }
    }

    foreach ($n in $fallback) {
        try { $result[$n] = (Get-FileHash -LiteralPath $FilePath -Algorithm $n).Hash }
        catch { Write-Warning "$n 计算失败: $($_.Exception.Message)" }
    }

    if ($result.Count -eq 0) { throw "所有哈希算法均计算失败，请查看上方原因" }
    return $result
}

function Show-Digests([string]$FilePath, [hashtable]$Cache) {
    Write-Host "`n文件: $FilePath"
    $digests = Get-Digests $FilePath $Algorithm
    foreach ($n in $Algorithm) {
        if ($digests.ContainsKey($n)) {
            $Cache[$n] = $digests[$n]
            Write-Host ("{0,-7}: {1}" -f $n, $digests[$n])
        }
    }
    return $Cache
}

# 记录与目标文件的匹配等级：1 解析路径完全一致；2 路径后缀一致；3 仅文件名一致；99 不匹配。
function Get-EntryTier($Entry, [string]$FilePath, [string]$BaseDir) {
    if (-not $Entry.Name) { return 99 }
    $name = Format-EntryName $Entry.Name
    if ($BaseDir) {
        try {
            $resolved = $name
            if (-not [System.IO.Path]::IsPathRooted($resolved)) {
                $resolved = Join-Path $BaseDir $resolved
            }
            $resolved = [System.IO.Path]::GetFullPath($resolved)
            if ($resolved -eq $FilePath) { return 1 }
        }
        catch { }
    }
    $normalizedTarget = $FilePath -replace '\\', '/'
    if ($name.Contains('/') -and $normalizedTarget.EndsWith('/' + $name)) { return 2 }
    $leaf = ($name -split '/')[-1]
    if ($leaf -eq (Split-Path -Leaf $FilePath)) { return 3 }
    return 99
}

# 从清单中挑出目标文件的记录：先按匹配等级，再取最强算法；同级同强度冲突则报错。
function Select-Entry([object[]]$Entries, [string]$FilePath, [string]$BaseDir, [switch]$NoUniqueFallback) {
    $scored = @($Entries | ForEach-Object {
        [pscustomobject]@{ Entry = $_; Tier = (Get-EntryTier $_ $FilePath $BaseDir) }
    })
    $hit = @($scored | Where-Object { $_.Tier -lt 99 })
    if ($hit.Count -eq 0 -and $Entries.Count -eq 1 -and -not $NoUniqueFallback) {
        Write-Warning "清单文件名与目标不一致，按唯一记录比对"
        $hit = $scored
    }
    if ($hit.Count -eq 0) { throw "清单中没有 '$(Split-Path -Leaf $FilePath)' 的记录" }
    $bestTier = ($hit | Measure-Object -Property Tier -Minimum).Minimum
    $hit = @($hit | Where-Object { $_.Tier -eq $bestTier } | ForEach-Object { $_.Entry })
    $hit = @($hit | Sort-Object { $_.Hash.Length } -Descending)
    $same = @($hit | Where-Object { $_.Hash.Length -eq $hit[0].Hash.Length } | Select-Object -ExpandProperty Hash -Unique)
    if ($same.Count -gt 1) { throw "清单中 '$(Split-Path -Leaf $FilePath)' 存在相互冲突的记录" }
    return $hit[0].Hash
}

# 扫描目录内含目标文件记录的清单；未找到返回 $null。
# 先扫文件名像清单的（常见情形免于逐个嗅探目录内全部文件），无果再扫其余文件；
# 单个候选文件读不了只跳过，不中断。自动匹配只接受解析路径一致，
# 显式 -SearchDir 时放宽为文件名一致（清单目录与目标目录本就不同）。
function Find-ExpectedHash([string]$FilePath, [string]$Dir, [bool]$AllowLeaf) {
    $candidates = @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $FilePath -and $_.Length -gt 0 -and $_.Length -le 1MB })
    $hinted = @($candidates | Where-Object { $_.Name -match $sumNameHint })
    $others = @($candidates | Where-Object { $_.Name -notmatch $sumNameHint })

    foreach ($group in @($hinted, $others)) {
        $found = @()
        foreach ($c in $group) {
            try { $parsed = Read-ChecksumFile $c.FullName } catch { continue }
            if ($parsed.Entries.Count -eq 0) { continue }
            if ($c.Name -notmatch $sumNameHint -and $parsed.Unparsed.Count -gt 0) { continue }
            foreach ($e in $parsed.Entries) {
                $tier = Get-EntryTier $e $FilePath $Dir
                if ($tier -eq 1 -or ($AllowLeaf -and $tier -eq 3)) {
                    $found += [pscustomobject]@{
                        Hash = $e.Hash; Source = $c.FullName
                        IsPgpSigned = $parsed.IsPgpSigned; UnparsedCount = $parsed.Unparsed.Count
                    }
                }
            }
        }
        if ($found.Count -eq 0) { continue }
        $found = @($found | Sort-Object { $_.Hash.Length } -Descending)
        $same = @($found | Where-Object { $_.Hash.Length -eq $found[0].Hash.Length } | Select-Object -ExpandProperty Hash -Unique)
        if ($same.Count -gt 1) { throw "多个清单哈希冲突，请手动指定: $(($found.Source | Select-Object -Unique) -join '; ')" }
        return $found[0]
    }
    return $null
}

# 解析用户输入：哈希值（可带 sha256: 前缀）或清单路径
function Resolve-Expected([string]$Value, [string]$FilePath) {
    $hash = ConvertTo-NormalizedHash $Value
    if ($hash) { return $hash }
    $path = Get-FullFilePath $Value
    if ($path -eq $FilePath) { throw "清单路径与目标文件相同" }
    $parsed = Read-ChecksumFile $path
    if ($parsed.Entries.Count -eq 0) { throw "该文件中未识别到哈希记录" }
    Write-ChecksumWarnings $parsed
    return Select-Entry $parsed.Entries $FilePath (Split-Path -Parent $path)
}

# $Cache 为已算出的结果，缺少所需算法时补算
function Test-OneFile([string]$FilePath, [string]$Expected, [hashtable]$Cache = @{}) {
    $Expected = $Expected.ToUpper()
    $algo = $algoByLength[$Expected.Length]
    if (-not $Cache.ContainsKey($algo)) {
        Write-Host "`n正在计算 ${algo}: $FilePath"
        $Cache[$algo] = (Get-Digests $FilePath @($algo))[$algo]
    }
    $actual = $Cache[$algo]
    Write-Host "`n文件: $FilePath"
    if ($algo -in 'MD5', 'SHA1') { Write-Warning "$algo 仅适合检测传输损坏，不能防篡改" }
    if ($actual -eq $Expected) {
        Write-Host "状态: 匹配成功 (MATCH)" -ForegroundColor Green
        Write-Host "${algo}: $actual"
        return $true
    }
    Write-Host "状态: 校验失败 (MISMATCH)" -ForegroundColor Red
    Write-Host "预期值: $Expected"
    Write-Host "实际值: $actual"
    return $false
}

# 退出码聚合：优先级 1 不匹配 > 2 异常/缺失 > 3 仅计算 > 0 正常；未知码按 2。
function Merge-ExitCode([int]$Current, [int]$New) {
    $priority = @{ 0 = 0; 3 = 1; 2 = 2; 1 = 3 }
    if (-not $priority.ContainsKey($New)) { $New = 2 }
    if ($priority[$New] -gt $priority[$Current]) { return $New }
    return $Current
}

# 成对拖入判定：ListPath 能否作为 TargetPath 的校验清单。
# 清单含目标记录（任一匹配等级）即可；或清单本身可识别且只有一条记录（唯一记录回退）。
# 即使清单单独拖入时不被识别（带标题/坏行），成对语境下含目标记录也成立。
function Test-ListMatchesTarget([string]$ListPath, [string]$TargetPath) {
    try {
        if ((Get-Item -LiteralPath $ListPath -Force).Length -gt 1MB) { return $false }
        $parsed = Read-ChecksumFile $ListPath
        if ($parsed.Entries.Count -eq 0) { return $false }
        $baseDir = Split-Path -Parent $ListPath
        foreach ($e in $parsed.Entries) {
            if ((Get-EntryTier $e $TargetPath $baseDir) -lt 99) { return $true }
        }
        # 唯一记录回退只用于目标不是清单的情形（文件改名后成对拖入）；
        # 两个清单互拖时不靠回退互认，避免误判方向。
        return ($parsed.Entries.Count -eq 1 -and (Test-IsChecksumFile $ListPath) -and
                -not (Test-IsChecksumFile $TargetPath))
    }
    catch { return $false }
}

# 单个目标文件处理，返回退出码（不直接 exit，供成对/独立多文件复用）。
function Invoke-SingleTarget([string]$FilePath, [string]$ExpectedValue, [string]$ChecksumPath) {
    if ($ExpectedValue -and $ChecksumPath) { throw "-ExpectedSha256 与 -ChecksumFile 不可同时使用" }
    $cache = @{}
    $expected = $null

    if ($ExpectedValue) {
        $expected = ConvertTo-NormalizedHash $ExpectedValue
        if (-not $expected) {
            # 第二个位置参数给了清单路径时按清单处理
            if (Test-Path -LiteralPath (Expand-PathText $ExpectedValue) -PathType Leaf) {
                $ChecksumPath = $ExpectedValue
            }
            else { throw "哈希值格式无效（应为 32/40/64/96/128 位十六进制），且不是存在的清单路径" }
        }
    }
    if (-not $expected -and $ChecksumPath) {
        $expected = Resolve-Expected $ChecksumPath $FilePath
    }

    if (-not $expected) {
        $dir = $SearchDir
        if (-not $dir) { $dir = Split-Path -Parent $FilePath }

        $auto = $null
        try { $auto = Find-ExpectedHash $FilePath $dir ([bool]$SearchDir) }
        catch {
            if ($NoPrompt) { throw }
            Write-Warning $_.Exception.Message
        }
        if ($auto -and ($auto.IsPgpSigned -or $auto.UnparsedCount -gt 0)) {
            Write-Warning "自动匹配的清单存在未解析行或 PGP 签名（签名未验证）: $($auto.Source)"
        }

        if ($auto -and $NoPrompt) {
            Write-Host "使用清单: $($auto.Source)"
            $expected = $auto.Hash
        }
        elseif ($auto -and -not $script:AlgorithmExplicit) {
            # 先提问再计算：回车核对只算清单所需的一种算法，避免大文件先算四种哈希。
            Write-Host "`n文件: $FilePath"
            Write-Host "检测到清单: $($auto.Source)"
            $shown = $false
            while (-not $expected) {
                $hint = "回车使用该清单核对；粘贴校验和/其他清单路径；输入 a 显示全部哈希；输入 n 仅计算不核对"
                if ($shown) { $hint = "回车使用该清单核对；粘贴校验和/其他清单路径；输入 n 跳过核对" }
                $answer = (Read-Host $hint).Trim()
                if (-not $answer) { $expected = $auto.Hash; break }
                if ($answer -eq 'n' -or $answer -eq 'no') {
                    if (-not $shown) { $cache = Show-Digests $FilePath $cache }
                    break
                }
                if ($answer -eq 'a' -and -not $shown) {
                    $cache = Show-Digests $FilePath $cache
                    $shown = $true
                    continue
                }
                try { $expected = Resolve-Expected $answer $FilePath }
                catch { Write-Warning "$($_.Exception.Message)，请重新输入" }
            }
        }
        else {
            $cache = Show-Digests $FilePath $cache
            if (-not $NoPrompt) {
                $hint = "粘贴校验和或清单路径 (回车跳过)"
                if ($auto) {
                    Write-Host "`n检测到清单: $($auto.Source)"
                    $hint = "回车使用该清单；或粘贴校验和/其他清单路径；输入 n 跳过"
                }
                while (-not $expected) {
                    $answer = (Read-Host $hint).Trim()
                    if (-not $answer) {
                        if ($auto) { $expected = $auto.Hash }
                        break
                    }
                    if ($answer -eq 'n' -or $answer -eq 'no') { break }
                    try { $expected = Resolve-Expected $answer $FilePath }
                    catch { Write-Warning "$($_.Exception.Message)，请重新输入" }
                }
            }
        }
    }

    if (-not $expected) {
        Write-Host "`n状态: 仅计算，未核对" -ForegroundColor Yellow
        Copy-HashToClipboard $FilePath $cache
        return 3
    }
    $matched = Test-OneFile $FilePath $expected $cache
    Copy-HashToClipboard $FilePath $cache
    if ($matched) { return 0 } else { return 1 }
}

# 按清单批量核对，返回退出码。
function Invoke-ChecksumBatch([string]$ChecksumPath) {
    if ($CopyHash) { Write-Warning "批量模式不复制剪贴板（-CopyHash 仅用于单文件）" }
    $ChecksumPath = Get-FullFilePath $ChecksumPath
    $parsed = Read-ChecksumFile $ChecksumPath
    if ($parsed.Entries.Count -eq 0) { throw "清单中未识别到任何哈希记录: $ChecksumPath" }
    Write-ChecksumWarnings $parsed

    $baseDir = $SearchDir
    if (-not $baseDir) { $baseDir = Split-Path -Parent $ChecksumPath }
    $basePrefix = $baseDir.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar

    $ok = 0; $bad = 0; $missing = 0; $skipped = $parsed.Unparsed.Count; $duplicates = 0
    $seen = @{}
    $cachesByPath = @{}
    foreach ($e in $parsed.Entries) {
        $key = "$($e.Name)`n$($e.Hash)"
        if ($seen.ContainsKey($key)) { $duplicates++; continue }
        $seen[$key] = $true

        if (-not $e.Name) {
            Write-Warning "记录缺少文件名，已跳过: $($e.Hash)"
            $skipped++; continue
        }
        $resolved = $e.Name
        if (-not [System.IO.Path]::IsPathRooted($resolved)) {
            $resolved = Join-Path $baseDir $resolved
        }
        try { $resolved = [System.IO.Path]::GetFullPath($resolved) }
        catch {
            Write-Warning "记录路径无效，已跳过: '$($e.Name)'"
            $skipped++; continue
        }
        if (-not $resolved.StartsWith($basePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Warning "记录路径超出清单目录，已跳过（如确需核对请用 -SearchDir 指定根目录）: '$($e.Name)'"
            $skipped++; continue
        }
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            Write-Warning "文件缺失: $resolved"
            $missing++; continue
        }
        if (-not $cachesByPath.ContainsKey($resolved)) { $cachesByPath[$resolved] = @{} }
        if (Test-OneFile $resolved $e.Hash $cachesByPath[$resolved]) { $ok++ } else { $bad++ }
    }

    Write-Host "`n汇总: 匹配 $ok | 不匹配 $bad | 缺失 $missing | 跳过/未解析 $skipped | 重复记录 $duplicates"
    if ($bad -gt 0) { return 1 }
    if ($missing -gt 0 -or $skipped -gt 0) { return 2 }
    return 0
}

# -CopyHash 时把单文件实际 SHA256 复制到剪贴板（默认关，避免覆盖用户剪贴板）。
# 复制失败只警告，不改变校验退出码；批量/成组多文件不复制。
function Copy-HashToClipboard([string]$FilePath, [hashtable]$Cache) {
    if (-not $CopyHash) { return }
    try {
        if (-not $Cache.ContainsKey('SHA256')) {
            $Cache['SHA256'] = (Get-Digests $FilePath @('SHA256'))['SHA256']
        }
        Set-Clipboard -Value $Cache['SHA256']
        Write-Host "SHA256 已复制到剪贴板: $($Cache['SHA256'])"
    }
    catch { Write-Warning "复制 SHA256 到剪贴板失败: $($_.Exception.Message)" }
}

# 多目标 + 一清单成组核对：每个目标必须在清单中有对应记录，
# 不使用单条记录唯一回退（否则多个目标会误比同一哈希）。
function Invoke-GroupTargets([string]$ListPath, [string[]]$Targets) {
    $parsed = Read-ChecksumFile $ListPath
    if ($parsed.Entries.Count -eq 0) { throw "清单中未识别到任何哈希记录: $ListPath" }
    Write-ChecksumWarnings $parsed
    $baseDir = Split-Path -Parent $ListPath
    $aggregate = 0
    if ($parsed.Unparsed.Count -gt 0) { $aggregate = Merge-ExitCode $aggregate 2 }
    foreach ($target in $Targets) {
        try {
            $expected = Select-Entry $parsed.Entries $target $baseDir -NoUniqueFallback
        }
        catch {
            Write-Warning $_.Exception.Message
            $aggregate = Merge-ExitCode $aggregate 2
            continue
        }
        $cache = @{}
        if (Test-OneFile $target $expected $cache) { $code = 0 } else { $code = 1 }
        $aggregate = Merge-ExitCode $aggregate $code
    }
    Write-Host "`n成组核对汇总: 目标 $($Targets.Count) 个 | 清单 $ListPath | 退出码 $aggregate"
    return $aggregate
}

# 为目录生成校验清单（默认 SHA256SUMS，GNU 格式，UTF-8 无 BOM，LF）。
# 先全部算完再经临时文件落盘：失败时不产生半成品、不动已有清单。
function Invoke-GenerateChecksum([string]$Dir) {
    $algo = 'SHA256'
    if ($script:AlgorithmExplicit) {
        if ($Algorithm.Count -ne 1) { throw "生成清单时 -Algorithm 只能指定一种算法" }
        $algo = $Algorithm[0]
    }
    $output = $OutputFile
    if ($output) {
        $output = [System.IO.Path]::GetFullPath((Expand-PathText $output))
    }
    else {
        $output = Join-Path $Dir ($algo + 'SUMS')
    }
    if ((Test-Path -LiteralPath $output -PathType Leaf) -and -not $Force) {
        throw "输出清单已存在，如需覆盖请加 -Force: $output"
    }
    $outputDir = Split-Path -Parent $output
    if (-not (Test-Path -LiteralPath $outputDir -PathType Container)) {
        throw "输出目录不存在: $outputDir"
    }
    $files = @(Get-ChildItem -LiteralPath $Dir -File -Recurse:$Recurse -ErrorAction Stop |
        Where-Object { $_.FullName -ne $output } |
        Sort-Object FullName)
    if ($files.Count -eq 0) { throw "目录中没有可生成清单的文件: $Dir" }

    $lines = @()
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($Dir.Length).TrimStart('\', '/') -replace '\\', '/'
        Write-Host "正在计算 ${algo}: $relative"
        $digest = (Get-Digests $file.FullName @($algo))[$algo]
        $lines += ('{0}  {1}' -f $digest.ToLower(), $relative)
    }

    $temp = Join-Path $outputDir ('.verify-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [System.IO.File]::WriteAllText($temp, (($lines -join "`n") + "`n"),
            (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $output -PathType Leaf) {
            $backup = Join-Path $outputDir ('.verify-' + [guid]::NewGuid().ToString('N') + '.bak')
            try { [System.IO.File]::Replace($temp, $output, $backup) }
            finally {
                if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force }
            }
        }
        else {
            [System.IO.File]::Move($temp, $output)
        }
    }
    finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
    }
    Write-Host "`n已生成清单: $output（$algo，$($files.Count) 个文件$(if ($Recurse) { '，含子目录' })）"
    return 0
}

# ---------- 主流程 ----------
try {
    if ($AsTarget -and $AsChecksum) { throw "-AsTarget 与 -AsChecksum 不可同时使用" }

    if ($SearchDir) {
        $expandedDir = Expand-PathText $SearchDir
        if (-not (Test-Path -LiteralPath $expandedDir -PathType Container)) { throw "目录不存在: $SearchDir" }
        $SearchDir = (Get-Item -LiteralPath $expandedDir -Force).FullName
    }

    # 生成清单模式
    if ($GenerateChecksum) {
        if ($PairFile1 -or $PairFile2 -or $InputFiles -or $ExpectedSha256 -or $ChecksumFile -or
            $AsTarget -or $AsChecksum -or $CopyHash) {
            throw "生成模式不可与成对/成组/核对参数或 -CopyHash 同时使用"
        }
        $genDir = $SearchDir
        if (-not $genDir -and $TargetFile) {
            $expandedTarget = Expand-PathText $TargetFile
            if (-not (Test-Path -LiteralPath $expandedTarget -PathType Container)) {
                throw "生成模式需要目录（-SearchDir 或位置参数给目录）: $TargetFile"
            }
            $genDir = (Get-Item -LiteralPath $expandedTarget -Force).FullName
        }
        if (-not $genDir) { $genDir = (Get-Location).Path }
        $code = Invoke-GenerateChecksum $genDir
        exit $code
    }
    if ($OutputFile -or $Recurse -or $Force) {
        throw "-OutputFile/-Recurse/-Force 仅用于生成模式（-GenerateChecksum）"
    }

    # 成组拖入：三个及以上文件（Verify.cmd 以 | 连接传入，Windows 文件名不含 |）。
    if ($InputFiles) {
        if ($TargetFile -or $ExpectedSha256 -or $ChecksumFile -or $PairFile1 -or $PairFile2 -or
            $AsTarget -or $AsChecksum) {
            throw "成组模式不可与 -TargetFile/-ExpectedSha256/-ChecksumFile/成对参数同时使用"
        }
        $groupFiles = @($InputFiles -split '\|' | Where-Object { $_ } |
            ForEach-Object { Get-FullFilePath $_ } | Select-Object -Unique)
        if ($groupFiles.Count -lt 2) { throw "成组模式至少需要两个文件" }
        $candidates = @()
        foreach ($file in $groupFiles) {
            $matches = 0
            foreach ($other in $groupFiles) {
                if ($other -ne $file -and (Test-ListMatchesTarget $file $other)) { $matches++ }
            }
            if ((Test-IsChecksumFile $file) -or $matches -gt 0) { $candidates += $file }
        }
        if ($candidates.Count -eq 1) {
            $list = $candidates[0]
            $targets = @($groupFiles | Where-Object { $_ -ne $list })
            Write-Host "识别为成组核对：$($targets.Count) 个目标 + 清单 $list"
            if ($CopyHash) { Write-Warning "成组模式不复制剪贴板（-CopyHash 仅用于单文件）" }
            $code = Invoke-GroupTargets $list $targets
            exit $code
        }
        if ($candidates.Count -gt 1) {
            Write-Host "检测到多个清单，按独立文件处理"
        }
        $aggregate = 0
        foreach ($file in $groupFiles) {
            if (Test-IsChecksumFile $file) { $code = Invoke-ChecksumBatch $file }
            else { $code = Invoke-SingleTarget $file "" "" }
            $aggregate = Merge-ExitCode $aggregate $code
        }
        exit $aggregate
    }

    # 成对拖入：Verify.cmd 恰好收到两个参数时走这里，顺序不限。
    if ($PairFile1 -or $PairFile2) {
        if (-not $PairFile1 -or -not $PairFile2) { throw "-PairFile1 与 -PairFile2 须同时提供" }
        if ($TargetFile -or $ExpectedSha256 -or $ChecksumFile -or $AsTarget -or $AsChecksum) {
            throw "成对模式不可与 -TargetFile/-ExpectedSha256/-ChecksumFile/-AsTarget/-AsChecksum 同时使用"
        }
        $hash1 = ConvertTo-NormalizedHash $PairFile1
        $hash2 = ConvertTo-NormalizedHash $PairFile2
        if ($hash1 -and $hash2) { throw "两个参数都是哈希值，没有目标文件" }
        if ($hash1 -or $hash2) {
            $pairTarget = Get-FullFilePath $(if ($hash1) { $PairFile2 } else { $PairFile1 })
            $pairHash = $(if ($hash1) { $hash1 } else { $hash2 })
            Write-Host "识别为成对输入：目标文件 + 校验和"
            $code = Invoke-SingleTarget $pairTarget $pairHash ""
            exit $code
        }
        $file1 = Get-FullFilePath $PairFile1
        $file2 = Get-FullFilePath $PairFile2
        if ($file1 -eq $file2) { throw "两个参数指向同一文件: $file1" }
        $list1For2 = Test-ListMatchesTarget $file1 $file2
        $list2For1 = Test-ListMatchesTarget $file2 $file1
        if ($list1For2 -xor $list2For1) {
            $pairList = $(if ($list1For2) { $file1 } else { $file2 })
            $pairTarget = $(if ($list1For2) { $file2 } else { $file1 })
            Write-Host "识别为成对拖入：目标 $pairTarget"
            Write-Host "校验清单: $pairList"
            $code = Invoke-SingleTarget $pairTarget "" $pairList
            exit $code
        }
        if ($list1For2 -and $list2For1) {
            Write-Warning "两个文件互含对方的哈希记录，无法判定成对方向，按两个独立文件处理"
        }
        elseif ((Test-IsChecksumFile $file1) -xor (Test-IsChecksumFile $file2)) {
            Write-Host "清单中没有另一文件的记录，按两个独立文件处理"
        }
        $aggregate = 0
        foreach ($file in @($file1, $file2)) {
            if (Test-IsChecksumFile $file) { $code = Invoke-ChecksumBatch $file }
            else { $code = Invoke-SingleTarget $file "" "" }
            $aggregate = Merge-ExitCode $aggregate $code
        }
        exit $aggregate
    }

    if (-not $TargetFile -and -not $ChecksumFile) {
        if ($NoPrompt) { throw "未提供任何路径" }
        while (-not $TargetFile) {
            $answer = Format-InputPath (Read-Host "请输入或拖入文件路径 (回车退出)")
            if (-not $answer) { exit 0 }
            if (Test-Path -LiteralPath (Expand-PathText $answer) -PathType Leaf) { $TargetFile = $answer }
            else { Write-Warning "文件不存在: $answer" }
        }
    }

    if ($TargetFile) { $TargetFile = Get-FullFilePath $TargetFile }

    if ($AsChecksum -and $TargetFile) {
        if ($ChecksumFile) { throw "-AsChecksum 与 -ChecksumFile 不可同时使用" }
        $ChecksumFile = $TargetFile
        $TargetFile = ""
    }
    elseif ($TargetFile -and -not $ChecksumFile -and -not $ExpectedSha256 -and
            -not $AsTarget -and (Test-IsChecksumFile $TargetFile)) {
        Write-Host "识别为校验清单，进入批量核对模式"
        $ChecksumFile = $TargetFile
        $TargetFile = ""
    }

    if ($TargetFile) {
        $code = Invoke-SingleTarget $TargetFile $ExpectedSha256 $ChecksumFile
        exit $code
    }
    if ($ExpectedSha256) { throw "-ExpectedSha256 与 -ChecksumFile 不可同时使用" }
    $code = Invoke-ChecksumBatch $ChecksumFile
    exit $code
}
catch {
    Write-Host "执行异常: $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}
