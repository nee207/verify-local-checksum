<#
.SYNOPSIS
    Verify-Sha256.ps1 非交互回归自测：在临时目录造文件，逐项断言退出码。
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-Verify.ps1
.EXAMPLE
    .\Test-Verify.ps1 -KeepTemp   # 保留临时目录便于排查失败用例
.NOTES
    退出码：0 全部通过；1 有用例失败。全部用例均为非交互，不会提问。
    兼容 Windows PowerShell 5.1 与 PowerShell 7。
#>
[CmdletBinding()]
param (
    [string]$ScriptPath = (Join-Path $PSScriptRoot 'Verify-Sha256.ps1'),
    [switch]$KeepTemp
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
    Write-Host "找不到被测脚本: $ScriptPath" -ForegroundColor Red
    exit 1
}
$ScriptPath = (Get-Item -LiteralPath $ScriptPath).FullName
$exe = (Get-Process -Id $PID).Path
if (-not $exe) { $exe = 'powershell' }

$root = Join-Path ([System.IO.Path]::GetTempPath()) ('verify-selftest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$script:pass = 0
$script:fail = 0

function Write-TestFile([string]$Relative, [string]$Text) {
    $path = Join-Path $root $Relative
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

function Invoke-Case([string]$Name, [int]$ExpectedExit, [string[]]$Arguments) {
    $output = & $exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath @Arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    if ($code -eq $ExpectedExit) {
        $script:pass++
        Write-Host "PASS [$code] $Name"
    }
    else {
        $script:fail++
        Write-Host "FAIL want=$ExpectedExit got=$code $Name" -ForegroundColor Red
        Write-Host $output
    }
}

try {
    $a = Write-TestFile 'dl/a.7z' 'hello world'
    $hashA = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash
    $zero = '0' * 64
    $sums = Write-TestFile 'sums/SHA256SUMS' "$hashA  a.7z`n"

    # 单文件 / 直接核对
    Invoke-Case 'direct hash match' 0 @($a, $hashA)
    Invoke-Case 'prefix hash match' 0 @($a, "sha256:$hashA")
    Invoke-Case 'prefix/length mismatch' 2 @($a, "sha512:$hashA")
    Invoke-Case 'hash mismatch' 1 @($a, $zero)
    Invoke-Case 'compute only' 3 @('-TargetFile', $a, '-NoPrompt')
    Invoke-Case 'second positional is checksum path' 0 @($a, $sums)

    # 清单批量
    Copy-Item -LiteralPath $a -Destination (Join-Path $root 'sums/a.7z')
    Invoke-Case 'batch match' 0 @($sums)
    $bad = Write-TestFile 'sums/bad.sha256' "$hashA  a.7z`nnot-a-hash  b.bin`n"
    Invoke-Case 'unparsed line not silent' 2 @($bad)
    $header = Write-TestFile 'sums/hashes.txt' "SHA256 hashes:`n$hashA  a.7z`n"
    Invoke-Case 'header list' 0 @($header)
    $rev = Write-TestFile 'sums/rev.sha256' "a.7z: $hashA`n"
    Invoke-Case 'reversed format' 0 @($rev)
    Invoke-Case 'AsTarget forces compute' 3 @('-TargetFile', $header, '-AsTarget', '-NoPrompt')

    # GBK 中文文件名清单
    $cn = Write-TestFile 'gbk/中文文件.bin' 'x'
    $hashCn = (Get-FileHash -LiteralPath $cn -Algorithm SHA256).Hash
    $gbkList = Join-Path $root 'gbk/SHA256SUMS'
    [System.IO.File]::WriteAllBytes($gbkList,
        [System.Text.Encoding]::GetEncoding(936).GetBytes("$hashCn  中文文件.bin`n"))
    Invoke-Case 'GBK filename list' 0 @($gbkList)

    # 成对拖入（-PairFile1/-PairFile2，顺序不限）
    Invoke-Case 'pair target+list' 0 @('-PairFile1', $a, '-PairFile2', $sums)
    Invoke-Case 'pair list+target' 0 @('-PairFile1', $sums, '-PairFile2', $a)
    Invoke-Case 'pair target+hash' 0 @('-PairFile1', $a, '-PairFile2', $hashA)
    $renamed = Join-Path $root 'dl/renamed.bin'
    Copy-Item -LiteralPath $a -Destination $renamed
    $one = Write-TestFile 'sums/one.sha256' "$hashA  original.7z`n"
    Invoke-Case 'pair single-entry renamed' 0 @('-PairFile1', $renamed, '-PairFile2', $one)
    $c = Write-TestFile 'dl/c.bin' 'qq'
    Invoke-Case 'pair two targets compute' 3 @('-PairFile1', $c, '-PairFile2', $renamed, '-NoPrompt')
    Invoke-Case 'pair same file rejected' 2 @('-PairFile1', $a, '-PairFile2', $a)

    # 严格模式：禁止写入读取
    Invoke-Case 'strict match' 0 @($a, $hashA, '-Strict')
    if ($env:OS -eq 'Windows_NT') {
        # Windows 文件共享语义下：写入进程占用时严格模式报错，默认模式可算。
        $writer = New-Object System.IO.FileStream($a,
            [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::ReadWrite)
        try {
            Invoke-Case 'strict locked by writer fails' 2 @($a, $hashA, '-Strict')
            Invoke-Case 'non-strict locked by writer ok' 0 @($a, $hashA)
        }
        finally { $writer.Dispose() }
    }
    else {
        Write-Host 'SKIP strict locked cases (Windows sharing semantics only)'
    }

    # 成组核对：多目标 + 一清单
    $b = Write-TestFile 'dl/b.bin' 'second file'
    $hashB = (Get-FileHash -LiteralPath $b -Algorithm SHA256).Hash
    $groupList = Write-TestFile 'sums/group.txt' "$hashA  a.7z`n$hashB  b.bin`n"
    Invoke-Case 'group two targets + list' 0 @('-InputFiles', "$a|$b|$groupList")
    Invoke-Case 'group list first' 0 @('-InputFiles', "$groupList|$a|$b")
    $badGroup = Write-TestFile 'sums/group-bad.txt' "$hashA  a.7z`n$('0' * 64)  b.bin`n"
    Invoke-Case 'group one mismatch' 1 @('-InputFiles', "$a|$b|$badGroup")
    $singleGroupList = Write-TestFile 'sums/group-single.txt' "$hashA  a.7z`n"
    Invoke-Case 'group target without record avoids unique fallback' 2 @('-InputFiles', "$a|$c|$singleGroupList")

    # 复制剪贴板（默认关，-CopyHash 开；失败不改退出码）
    Invoke-Case 'copy hash exit ok' 0 @($a, $hashA, '-CopyHash')
    if ($env:OS -eq 'Windows_NT') {
        if ((Get-Clipboard) -eq $hashA) { $script:pass++; Write-Host 'PASS clipboard content' }
        else { $script:fail++; Write-Host 'FAIL clipboard content' -ForegroundColor Red }
    }

    # 生成清单
    $gen1 = Write-TestFile 'gen/one.bin' 'one'
    $gen2 = Write-TestFile 'gen/sub/two.bin' 'two'
    $genDir = Join-Path $root 'gen'
    Invoke-Case 'generate SHA256SUMS' 0 @('-GenerateChecksum', '-SearchDir', $genDir)
    $genList = Join-Path $genDir 'SHA256SUMS'
    Invoke-Case 'verify generated list' 0 @($genList)
    Invoke-Case 'generate refuses overwrite' 2 @('-GenerateChecksum', '-SearchDir', $genDir)
    Invoke-Case 'generate rejects CopyHash' 2 @('-GenerateChecksum', '-SearchDir', $genDir, '-CopyHash')
    Invoke-Case 'generate recurse force' 0 @('-GenerateChecksum', '-SearchDir', $genDir, '-Recurse', '-Force')
    if (Select-String -LiteralPath $genList -Pattern '  sub/two\.bin$') {
        $script:pass++
        Write-Host 'PASS recursive entry included'
    }
    else {
        $script:fail++
        Write-Host 'FAIL recursive entry missing' -ForegroundColor Red
    }
    Invoke-Case 'verify recursive generated list' 0 @($genList)

    Write-Host "`n汇总: 通过 $script:pass | 失败 $script:fail"
    if ($script:fail -gt 0) { exit 1 }
    exit 0
}
finally {
    if ($KeepTemp) { Write-Host "临时目录保留: $root" }
    elseif (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
