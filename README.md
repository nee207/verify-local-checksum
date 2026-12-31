# Verify 本地文件校验工具

Windows 本地文件哈希计算与校验工具：双击、拖拽、成对/成组拖入、清单批量与生成、命令行自动化，支持 MD5 / SHA1 / SHA256 / SHA384 / SHA512。

设计目标：

- 日常校验零记忆负担：把文件拖到图标上即可，同目录有清单自动核对。
- 结果可信：清单坏行不静默成功、同名文件不误匹配、PGP 签名未验证时明确警告；计算期间文件变化默认尽力检测，`-Strict` 时禁止写入（见「安全与边界」）。
- 自动化友好：稳定退出码、`-NoPrompt` / `/NoPause`、输入重定向时自动不提问。

当前基线：2026-12-31 版（优化版 + 成对拖入识别）。历史背景与逐项修复记录见同目录 `2026-12-31-本地校验脚本优化说明.md`。

## 文件清单

| 文件 | 作用 | 备注 |
|---|---|---|
| `Verify.cmd` | 双击/拖拽入口，转发给 PowerShell 脚本 | ASCII + CRLF；必须与 ps1 同目录 |
| `Verify-Sha256.ps1` | 全部逻辑：交互、识别、计算、核对 | UTF-8 with BOM + CRLF；兼容 Windows PowerShell 5.1 与 PowerShell 7 |
| `Test-Verify.ps1` | 非交互回归自测（31 项，Windows 上 34 项） | 修订后先跑它，见「测试与回归」 |
| `README.md` | 本文档 | 使用与修订参考 |
| `2026-12-31-本地校验脚本优化说明.md` | 2026-12-31 优化的逐项记录 | 历史文档，不必随修订更新 |
| `LICENSE` | MIT License | 允许按许可证条款使用、修改和分发 |
| `SECURITY.md` | 漏洞报告政策 | 请通过 GitHub 私密漏洞报告，不要公开披露未修复的问题 |
| `.github/workflows/windows-tests.yml` | Windows 回归 CI | 在 Windows PowerShell 5.1 与 PowerShell 7 上运行自测 |

部署：把 `Verify.cmd` 与 `Verify-Sha256.ps1` 放在同一目录即可，无安装、无依赖（系统自带 Windows PowerShell 5.1 即可运行，cmd 固定调用 `powershell`）。

## 快速开始

| 操作 | 结果 |
|---|---|
| 双击 `Verify.cmd` | 提示输入或拖入文件路径；直接回车退出 |
| 拖一个文件到 `Verify.cmd` 图标 | 同目录有匹配清单则提示回车核对；无清单则显示四种哈希再提示核对 |
| 同时拖「目标文件 + 校验清单」到图标 | 成对识别，直接核对，不提问；顺序不限、可在不同目录 |
| 拖一个校验清单到图标 | 按清单批量核对同目录文件 |
| 同时拖多个目标 + 一清单（三个及以上） | 成组核对，顺序不限 |
| 同时拖三个及以上但无单一清单 | 逐个独立处理，退出码聚合 |

## 交互流程细节

单文件、无匹配清单时：先显示 MD5/SHA1/SHA256/SHA512，再提示粘贴校验和或清单路径；直接回车或输入 `n` 则仅展示（退出码 3）。粘贴内容可以是：

- 裸哈希（32/40/64/96/128 位十六进制，大小写不限，可带空格/连字符分组）
- 带前缀哈希，如 `sha256:<64位哈希>`
- 清单文件路径（可把清单文件拖进窗口）

输入无效会提示重新输入，不退出。

同目录检测到匹配清单时**先提问、后计算**（避免大文件先算四种哈希）：

| 输入 | 行为 |
|---|---|
| 回车 | 用该清单核对，只计算清单所需的一种算法 |
| `a` | 先显示全部四种哈希，再回到提示（回车仍可用清单核对） |
| `n` | 仅计算显示，不核对 |
| 粘贴校验和/其他清单路径 | 改用粘贴内容核对 |

显式指定 `-Algorithm` 时不走先提问流程，保持先显示所选算法。

## 命令行用法

### Verify.cmd

```bat
Verify.cmd                              :: 全交互
Verify.cmd "D:\a.7z"                    :: 单文件（同目录有清单先提示）
Verify.cmd "D:\a.7z" "D:\SHA256SUMS"    :: 成对核对（顺序不限）
Verify.cmd "D:\a.7z" <64位哈希>          :: 目标 + 校验和
Verify.cmd "D:\SHA256SUMS"              :: 批量核对
Verify.cmd /NoPause "D:\a.7z" "D:\SHA256SUMS"   :: 不暂停，适合命令行/自动化
Verify.cmd /Strict "D:\a.7z" "D:\SHA256SUMS"    :: 严格模式：计算期间禁止写入
Verify.cmd /CopyHash "D:\a.7z"                   :: 计算后复制 SHA256 到剪贴板
Verify.cmd /Generate "D:\dl"                     :: 为目录生成 SHA256SUMS
Verify.cmd /Generate /Recurse /Force "D:\dl"     :: 含子目录，覆盖已有清单
```

选项 `/NoPause`、`/Strict`、`/CopyHash`、`/Generate`、`/Recurse`、`/Force` 须放在文件参数之前，支持的组合顺序不限。`/CopyHash` 仅用于单文件模式，不可与 `/Generate` 同用；`/Recurse`、`/Force` 仅用于 `/Generate`。`/NoPause`、`/Strict`、`/CopyHash` 也可以用环境变量 `VERIFY_NO_PAUSE=1`、`VERIFY_STRICT=1`、`VERIFY_COPY_HASH=1` 代替。注意：命令行只给目标文件时仍会提问；自动化请用 ps1 的 `-NoPrompt`，或确保成对/清单/哈希齐全不触发提问。

### Verify-Sha256.ps1

```powershell
.\Verify-Sha256.ps1                                        # 全交互
.\Verify-Sha256.ps1 "D:\a.7z"                              # 计算后提示核对
.\Verify-Sha256.ps1 "D:\a.7z" "sha256:<64位哈希>"          # 直接核对
.\Verify-Sha256.ps1 "D:\a.7z" "D:\SHA256SUMS"              # 第二参数给清单路径
.\Verify-Sha256.ps1 -TargetFile "D:\a.7z" -ChecksumFile "D:\SHA256SUMS"
.\Verify-Sha256.ps1 -TargetFile "D:\a.7z" -NoPrompt        # 自动找清单，不提问
.\Verify-Sha256.ps1 -ChecksumFile "D:\SHA256SUMS"          # 批量
.\Verify-Sha256.ps1 -InputFiles "D:\a.7z|D:\b.bin|D:\SHA256SUMS"  # 成组
.\Verify-Sha256.ps1 "D:\a.7z" -CopyHash                    # 复制 SHA256 到剪贴板
.\Verify-Sha256.ps1 -GenerateChecksum -SearchDir "D:\dl" -Recurse -Force
.\Verify-Sha256.ps1 -PairFile1 "D:\a.7z" -PairFile2 "D:\SHA256SUMS"   # 成对
Get-Help .\Verify-Sha256.ps1 -Examples                     # 内置帮助
```

### 参数表

| 参数 | 类型 | 说明 |
|---|---|---|
| `-TargetFile` | string，位置 0 | 目标文件；若识别为校验清单则转批量模式（除非 `-AsTarget`） |
| `-ExpectedSha256`（别名 `-ExpectedHash`） | string，位置 1 | 期望哈希（任意算法长度，可带 `sha256:` 前缀）；也可给清单路径 |
| `-ChecksumFile` | string | 校验清单路径；与 `-ExpectedSha256` 不可同时使用 |
| `-SearchDir` | string | 自动查找清单的目录（默认目标文件所在目录）；批量时为清单记录的根目录 |
| `-Algorithm` | string[] | 仅计算展示时算哪些算法，默认 `MD5,SHA1,SHA256,SHA512`；大文件可用 `-Algorithm SHA256` 提速 |
| `-NoPrompt` | switch | 不提问：有清单自动核对，无清单仅计算；输入被重定向时自动开启 |
| `-Strict` | switch | 严格模式：以禁止写入方式打开文件计算，被写入进程占用即报错（退出码 2）；默认尽力检测 |
| `-AsTarget` | switch | 强制按目标文件处理，不识别为清单 |
| `-AsChecksum` | switch | 强制按清单批量处理 |
| `-PairFile1` / `-PairFile2` | string | 成对模式，须同时提供；不可与 `-TargetFile` 等参数混用 |
| `-InputFiles` | string | 成组模式，文件路径以 `|` 连接（Windows 文件名不含 `|`）；cmd 拖入 3+ 文件时自动组装 |
| `-CopyHash` | switch | 单文件计算/核对后复制实际 SHA256 到剪贴板；**默认关**，批量/成组不复制 |
| `-GenerateChecksum` | switch | 生成清单模式；目录由 `-SearchDir` 或位置参数给出，缺省当前目录 |
| `-OutputFile` | string | 生成清单的输出路径，默认 `<目录>\SHA256SUMS`；仅生成模式 |
| `-Recurse` | switch | 生成时含子目录（记录相对路径）；仅生成模式 |
| `-Force` | switch | 生成时覆盖已有输出清单；仅生成模式 |

路径输入支持成对引号、`~`、环境变量（如 `%USERPROFILE%\file`）；含方括号等通配符字符的路径按字面处理。

## 成对与成组判定规则

恰好两个参数时判定，顺序不限：

| 情形 | 行为 |
|---|---|
| 一方清单含另一方记录 | 成对核对；清单单独拖入时不被识别的（带标题/坏行），成对语境下也成立，坏行照常警告 |
| 一方是单条记录清单、另一方不是清单 | 成对核对，文件名不一致按唯一记录比对并警告（文件改名后成对拖入） |
| 一方目标文件、另一方哈希值 | 成对核对 |
| 多条记录清单且无另一方记录 | 按两个独立文件处理，并明确提示 |
| 两个目标 / 两个清单 | 各自独立处理，退出码聚合 |
| 两个清单互含对方记录 | 方向无法判定，警告后独立处理 |
| 两参数指向同一文件 / 都是哈希 | 报错，退出码 2 |

三个及以上文件拖入走成组判定：恰好识别出一份清单（可识别为清单，或含其他文件的记录）时，其余文件全部作为目标成组核对，顺序不限、清单与目标可在不同目录；每个目标必须在清单中有对应记录，**不使用单条记录唯一回退**（避免多个目标误比同一哈希），无记录的目标计退出码 2，其余目标照常核对。识别出零份或多份清单时逐个独立处理、退出码聚合。成对入口为 `-PairFile1` / `-PairFile2`，成组入口为 `-InputFiles`，均不可与 `-TargetFile` 等参数混用。

## 复制到剪贴板

默认**不复制**，避免覆盖剪贴板内容。加 `-CopyHash`（cmd 入口 `/CopyHash`，或 `VERIFY_COPY_HASH=1`）后，单文件计算/核对完成时把实际 SHA256 复制到剪贴板（不匹配时复制实际值，便于贴出比对）；若本次未算 SHA256 会补算一次。复制失败只警告，不改变退出码。批量与成组多文件不复制并给出警告。

## 生成校验清单

```bat
Verify.cmd /Generate "D:\dl"
Verify.cmd /Generate /Recurse /Force "D:\dl" "D:\dl\checksums.txt"
```

```powershell
.\Verify-Sha256.ps1 -GenerateChecksum -SearchDir "D:\dl"
.\Verify-Sha256.ps1 -GenerateChecksum "D:\dl" -Recurse -Force
.\Verify-Sha256.ps1 -GenerateChecksum -SearchDir "D:\dl" -Algorithm SHA512   # 生成 SHA512SUMS
```

- 默认生成 `<目录>\SHA256SUMS`，GNU 格式（小写哈希 + 两个空格 + 相对路径），UTF-8 无 BOM、LF，与 `sha256sum` 兼容；本工具可直接拖入批量核对。
- 默认只含目录顶层文件，`-Recurse` 含子目录（记录相对路径，`/` 分隔）；隐藏/系统文件不含；输出清单自身自动排除。
- 输出已存在时拒绝覆盖，加 `-Force` 才覆盖；先全部算完再经临时文件落盘，失败不产生半成品、不动已有清单。
- `-Algorithm` 指定单一算法时生成对应 `<算法>SUMS`；指定多种算法报错。`-Strict` 同样生效。
- 目录为空或不存在、输出目录不存在时报错，退出码 2。

## 清单格式与编码

支持的记录格式（每行一条）：

```text
<哈希>  <文件名>                  GNU 格式（*文件名 表示二进制模式，也支持）
SHA256 (<文件名>) = <哈希>        BSD 格式
<文件名>: <哈希>                  反序格式（= 或 Tab 分隔也可）
SHA256: <哈希>                    裸哈希带算法前缀
<哈希>                            裸哈希；文件名由清单名推断，如 a.7z.sha256 → a.7z
```

- 注释行（`#`、`;` 开头）、空行、标题行（如 `SHA256 hashes:`）忽略。
- 文件名可含子目录（`sub/file.bin`、`sub\file.bin` 均可），可带引号，`./` 前缀自动去除。
- 编码：UTF-8 / UTF-16 / UTF-32（含 BOM 自动判定）；无 BOM 时先严格 UTF-8，失败回退 GB18030/GBK，因此 GBK 保存的中文文件名清单可直接用。
- 清单大小上限 1MB，超过视为传错文件报错。
- **未解析行不静默丢弃**：非注释行若无法解析，逐行警告（最多列 5 行）；批量模式计入「跳过/未解析」并以退出码 2 结束，单文件核对时警告但仍按已选记录判定。
- PGP 签名清单（`SHASUMS256.txt` 等）只解析其中哈希，**不验证签名**，运行时明确警告。
- 完全重复的记录去重计数，不重复核对。

清单自动识别（拖入单个文件时）：文件名像清单（`SHA256SUMS`、`checksums.txt`、`*.sha256` 等）且含至少一条记录，或全部非注释行都是记录。哈希列表类文本文件可能被误识别为清单，此时用 `-AsTarget`；反之清单未被识别时用 `-AsChecksum` 或直接 `-ChecksumFile` 指定。

## 匹配规则

清单多条记录同名时按等级选记录，同等级取最强算法（按哈希长度），同等级同强度哈希冲突则报错要求手动指定：

1. 记录解析路径与目标文件完全一致
2. 记录路径是目标路径的后缀（如记录 `x/same.bin`，目标 `...\x\same.bin`）
3. 仅文件名一致

自动查找同目录清单时只接受等级 1（避免子目录同名记录误配）；显式 `-SearchDir` 时放宽到等级 3。自动查找先扫文件名像清单的，无果再扫同目录其余 ≤1MB 文件；单个候选读不了只跳过。多个清单给出冲突哈希时报错（交互模式改为警告后手动粘贴）。

批量模式路径边界：记录路径规范化后必须落在清单目录（或 `-SearchDir` 根目录）内，越界记录跳过并警告；`sub/../a.7z` 这类最终落在目录内的放行。符号链接/目录联接点指向目录外不在检查范围内。

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 匹配；或交互时主动回车退出 |
| 1 | 不匹配 |
| 2 | 异常、文件缺失、清单有未解析/跳过记录、参数冲突 |
| 3 | 仅计算，未核对 |

多文件/批量聚合优先级：**1 > 2 > 3 > 0**（任一不匹配即 1；否则有缺失/跳过即 2；否则有仅计算即 3）。未知码按 2 处理。`Verify.cmd` 与 ps1 内部聚合规则一致，修订时两处须同步（cmd 的 `:merge` 子程序与 ps1 的 `Merge-ExitCode`）。

自动化示例：

```bat
Verify.cmd /NoPause "D:\a.7z" "D:\SHA256SUMS"
if errorlevel 1 echo 校验未通过
```

```powershell
.\Verify-Sha256.ps1 -TargetFile "D:\a.7z" -NoPrompt
if ($LASTEXITCODE -ne 0) { throw "校验未通过，退出码 $LASTEXITCODE" }
```

## 性能与算法

- 多算法单次读取流式计算（4MB 缓冲、顺序扫描），IO 只读一遍，CPU 按算法数叠加。
- 默认展示四种哈希；大文件且无清单时用 `-Algorithm SHA256` 只算一种。
- 有匹配清单时回车核对只算所需一种算法，是大文件最快路径。
- 批量同文件多条记录复用缓存，每种算法至多整读一次。
- 文件 >32MB 时显示进度。
- 计算前后比对文件长度、修改时间与创建时间，检出变化则报错「结果不可信」，待文件稳定后重试。此为尽力检测，盲区见「安全与边界」。

## 安全与边界

- MD5/SHA1 仅适合检测传输损坏，不能防篡改，核对时会有警告；重要文件请用 SHA256 及以上，并从可信渠道取得清单/哈希本身。
- PGP 签名不验证（见上）；需要签名验证时先用 GnuPG 验签，再用本工具核对哈希。
- `Verify.cmd` 使用 `-ExecutionPolicy Bypass`，仅作用于该次 PowerShell 进程，不改系统策略。
- 路径含 `&` 且无空格时，拖到图标上可能被 cmd 截断：改为双击启动，再把文件拖进窗口。
- Windows 通常禁止向管理员权限窗口拖放文件，请用普通权限运行。
- 清单只被解析为文本，不执行其中任何内容；批量越界路径跳过（见「匹配规则」）。
- **并发写入：默认尽力检测，`-Strict` 禁止写入**。默认以 `FileShare.ReadWrite` 打开（允许其他进程写入，避免文件被占用时无法计算），靠计算前后长度/修改时间/创建时间比对检出变化；等长覆盖且时间戳未变化或被还原、文件系统时间分辨率粗（FAT 约 2 秒、部分网络盘更粗）、写入后又恢复原内容等情形可能漏检，哈希可能对应计算期间某个中间状态，不是强保证。`-Strict`（cmd 入口 `/Strict`）改以 `FileShare.Read` 打开，计算期间其他进程写入/删除被 Windows 共享语义拒绝，文件已被写入进程占用时直接报错（退出码 2），正在下载/被程序占用的文件将无法计算；保证范围以 Windows 文件共享语义为限，特权/内核级写入不在内，且仍不做稳定快照（VSS 等）。批量/成对模式下严格模式逐文件生效。

## 故障排查

| 现象 | 可能原因 | 处置 |
|---|---|---|
| 拖入文件后只显示哈希、没自动核对 | 同目录无清单，或清单记录与目标路径不一致 | 把清单一起拖入（成对），或在提示处粘贴清单路径；检查记录文件名 |
| 「清单中有 N 行未解析」 | 清单含损坏行或不支持的格式 | 打开清单核对该行；批量退出码 2 是预期行为，不要忽略 |
| 中文文件名报缺失 | 清单编码异常或文件名确已改名 | 确认清单为 UTF-8/GBK；改名文件用成对拖入（单条记录回退） |
| 哈希列表文本被当清单批量 | 自动识别歧义 | `-AsTarget` 强制按目标文件 |
| 清单拖入后被当普通文件算哈希 | 文件名不像清单且含非记录行 | `-AsChecksum` 或 `-ChecksumFile` 指定；或与目标成对拖入 |
| 「文件在计算期间发生变化」 | 文件仍在下载/写入 | 待文件稳定后重试；反之未报错也不等于期间一定未变化（默认尽力检测，见「安全与边界」） |
| 「严格模式：文件已被占用或正在写入」 | `-Strict` 下文件被写入进程占用 | 关闭占用程序/待下载完成后重试，或去掉 `-Strict` 按尽力检测计算 |
| 双击无反应或闪退 | ps1 与 cmd 不在同目录 | 两文件放同一目录；cmd 会明确报 ps1 缺失 |
| 自动化任务卡住等输入 | 未加 `-NoPrompt` / `/NoPause` | 自动化一律加；或确保参数齐全不触发提问 |

## 项目结构与代码导览

### Verify.cmd（入口层，不含业务逻辑）

1. 解析 `/NoPause`、`/Strict`（或对应环境变量），检查 ps1 同目录存在。
2. 无参数：直接启动 ps1 全交互。
3. 恰好两个参数：以 `-PairFile1/-PairFile2` 交 ps1 判定成对；三个及以上：以 `|` 连接后以 `-InputFiles` 交 ps1 判定成组。
4. `/Generate` 时交 ps1 生成模式（目录 + 可选输出路径）。
5. `:merge` 子程序聚合退出码；未设 `/NoPause` 时 `pause` 保留窗口。

注意：cmd 中 `shift` 不改变 `%*`，因此成对参数用 `%~1`/`%~2` 显式传递，不要改回 `%*` 拼接；`DisableDelayedExpansion` 是为保护路径中的 `!`，不要开启延迟展开。

### Verify-Sha256.ps1（逻辑层）

按函数名定位（行号随修订漂移，不在此固定）：

| 分组 | 函数 | 职责 |
|---|---|---|
| 输入规范化 | `Format-InputPath`、`Expand-PathText`、`Get-FullFilePath`、`ConvertTo-NormalizedHash` | 引号/环境变量/路径展开、哈希前缀与分组规范化 |
| 清单解析 | `ConvertFrom-ChecksumLine`、`Read-TextLines`、`Read-ChecksumFile`、`Test-IgnorableLine`、`Get-ImpliedName` | 多格式行解析、编码判定、未解析行收集、PGP 状态机 |
| 清单识别 | `Test-IsChecksumFile`、`Write-ChecksumWarnings` | 自动识别判定、PGP/未解析警告 |
| 哈希计算 | `Get-Digests`、`Show-Digests`、`Test-OneFile` | 单次读取多算法、文件变化尽力检测、单文件判定 |
| 记录匹配 | `Get-EntryTier`、`Select-Entry`、`Find-ExpectedHash`、`Resolve-Expected` | 三级匹配、自动查找、用户输入解析 |
| 成对/成组与聚合 | `Test-ListMatchesTarget`、`Invoke-GroupTargets`、`Merge-ExitCode` | 成对方向判定、多目标成组核对、退出码聚合 |
| 剪贴板与生成 | `Copy-HashToClipboard`、`Invoke-GenerateChecksum` | 可选复制 SHA256、目录清单生成（临时文件落盘） |
| 流程 | `Invoke-SingleTarget`、`Invoke-ChecksumBatch`、主流程 | 单文件/批量返回退出码（不直接 `exit`），主流程负责参数校验、成对分发与最终 `exit` |

数据流：参数 → 主流程分发（成对 / 单文件 / 批量）→ 清单解析为 `Entries + Unparsed + IsPgpSigned` → 匹配选记录 → `Get-Digests` 计算 → `Test-OneFile` 判定 → 退出码聚合返回。

## 修订不变量（改代码前先读）

1. **编码与换行**：ps1 必须 UTF-8 with BOM + CRLF（无 BOM 时 Windows PowerShell 5.1 按 ANSI 解析中文会错位）；cmd 必须 ASCII + CRLF（LF 会让 cmd 标签跳转失败）。每次交付前核对。
2. **PowerShell 5.1 兼容**：不用三元运算符、`??`、`&&`/`||`、`ForEach-Object -Parallel` 等 7 专有语法；.NET API 只用 .NET Framework 可用者。
3. **退出码语义**：0/1/2/3 含义与聚合优先级 1 > 2 > 3 > 0 不变；cmd `:merge` 与 ps1 `Merge-ExitCode` 同步修改。
4. **未解析行永不静默**：清单坏行必须警告，批量必须非 0 退出。
5. **匹配等级不降级**：自动查找只接受解析路径一致（显式 `-SearchDir` 除外）；不要退回仅文件名匹配。
6. **成对唯一记录回退条件**：单条记录清单只对「非清单」目标回退；两个清单互拖不靠回退互认。
7. **先提问后计算**：有匹配清单的交互路径不要改回先算四种哈希。
8. **PGP 警告保留**：未实现验签前，签名清单必须警告未验证。
9. **基于附件/现行版修订**：改动以当前交付版为基线，交付时列明改动处；不要用旧版覆盖新版逻辑。
10. **并发写入口径**：默认 `FileShare.ReadWrite` + 长度/时间比对是尽力检测，存在等长覆盖等盲区，不得表述为强保证；`-Strict` 的 `FileShare.Read` 禁止写入是唯一强保证路径，改动其语义须同步 README、帮助文本与自测锁定用例。
11. **成组不用唯一回退、生成不覆盖、复制默认关**：成组每个目标必须有对应记录；生成清单无 `-Force` 不覆盖且失败不留半成品；`-CopyHash` 默认关，改默认前须确认剪贴板覆盖预期。
12. 修订后跑 `Test-Verify.ps1` 全绿，并按下方清单做 Windows 实机抽测，再更新本文档与变更记录。

## 测试与回归

### 自动自测

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-Verify.ps1
# 失败排查时保留临时目录：
.\Test-Verify.ps1 -KeepTemp
```

31 项非交互断言（Windows 上另加 2 项锁定用例与 1 项剪贴板内容断言，共 34 项），覆盖：直接/前缀哈希、前缀长度不一致、不匹配、仅计算、第二参数清单路径、批量、未解析行、标题清单、反序格式、`-AsTarget`、GBK 中文文件名、成对（两种顺序/目标+哈希/改名唯一记录/两个目标/同文件拒绝）、严格模式、成组（两种顺序/一目标不匹配/目标无记录且禁止唯一回退）、复制剪贴板退出码、生成清单（生成后批量核对/拒绝覆盖/拒绝与复制剪贴板冲突/递归覆盖并断言子目录条目）。全部通过退出码 0，有失败退出码 1 并打印该用例输出。

GitHub Actions workflow 在 Windows PowerShell 5.1 和 PowerShell 7 上运行该自测，触发于对 `main` 的 push/PR，也可手动触发；workflow 仅授予 `contents: read`。`main` ruleset 暂未要求该状态检查；workflow 首次成功后，可在 Rulesets 中将其设为必需检查。漏洞披露方式见 `SECURITY.md`。

新增功能时同步往 `Test-Verify.ps1` 加用例（用 `Invoke-Case` 断言退出码；用例必须非交互，单文件类加 `-NoPrompt`）。

### Windows 实机抽测清单（自动自测覆盖不到）

- [ ] 双击 `Verify.cmd`，回车退出；拖入文件路径后核对
- [ ] 拖 `.7z` 到图标（同目录有清单 / 无清单各一次），含 `a`、`n` 输入
- [ ] 目标 + 清单一起拖到图标，顺序互换各一次
- [ ] 拖清单到图标批量核对；输入错误哈希看不匹配提示
- [ ] 多文件（3+）同时拖入，窗口保留、结果齐全
- [ ] 路径含空格、中文、`&` 的文件各一例（`&` 无空格时双击后拖进窗口）
- [ ] `Verify.cmd /Strict` 对正在下载/被占用文件报错、对普通文件正常核对
- [ ] 多目标 + 一清单一起拖到图标成组核对；`/CopyHash` 后粘贴为 SHA256
- [ ] `Verify.cmd /Generate` 生成清单后拖入批量核对

### 历史验证记录

- 2026-12-31：PowerShell 7.4.6（Linux）实跑非交互 21 项 + 交互 5 项 + 成对 14 项全部通过；自测脚本 18 项通过。Windows 实机拖拽待抽测（见上清单），完成后在此登记日期与结果。

## 变更记录

| 日期 | 变更 |
|---|---|
| 2026-12-31 | 初版优化：未解析行报告、三级匹配、GBK/UTF-16/32 清单解码、标题/反序格式、PGP 警告、先提问后计算、批量缓存去重、`-AsTarget`/`-AsChecksum`、退出码聚合、`/NoPause` |
| 2026-12-31 | 成对拖入识别：恰好两文件顺序不限、不同目录、目标+哈希、无法成对时独立处理聚合 |
| 2026-12-31 | 新增 README 与 `Test-Verify.ps1` 回归自测（18 项） |
| 2026-12-31 | 并发写入检测明确限定为尽力检测（等长覆盖且时间戳未变可能漏检）；比对项增加创建时间 |
| 2026-12-31 | 新增严格模式 `-Strict` / `/Strict`：`FileShare.Read` 禁止写入，被占用即报错；自测增至 19 项（Windows 21 项） |
| 2026-12-31 | 实现后续候选三项：多目标+一清单成组核对、`-CopyHash` 复制 SHA256（默认关）、生成清单模式（`/Generate`，拒绝覆盖/递归/临时文件落盘）；自测增至 29 项（Windows 32 项） |
| 2026-12-31 | 明确 `/Generate` 与 `/CopyHash` 不兼容、`/Recurse` 和 `/Force` 仅用于生成，并让 CMD 入口拒绝或传递这些参数冲突；补强成组唯一回退和递归清单断言，自测增至 31 项（Windows 34 项） |

## 后续候选

暂无。原三项候选（成组核对、复制剪贴板、生成清单）已于 2026-12-31 实现，剪贴板默认行为定为默认关、`-CopyHash` 开启。
