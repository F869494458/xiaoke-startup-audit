<#
.SYNOPSIS
    Audit-Startup.ps1 的自动化测试（静态 / 只读性 / 单元 / 参数矩阵 / 输出一致性 / 脱敏）
.NOTES
    本测试本身也是只读的：对系统只做读取，输出写到 $env:TEMP 下的临时目录，结束后清理。
#>
[CmdletBinding()]
param([string]$Script = '')

if (-not $Script) { $Script = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Audit-Startup.ps1' }
$ErrorActionPreference = 'Continue'
$results = New-Object System.Collections.Generic.List[object]
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $results.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    $mark = if ($Ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1} {2}" -f $mark, $Name, $Detail) -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}

$work = Join-Path $env:TEMP ('audit-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
[void][IO.Directory]::CreateDirectory($work)

# ============ A. 静态检查 ============
Write-Host "`n=== A. 静态检查 ===" -ForegroundColor Cyan
$tokens = $null; $perr = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$tokens, [ref]$perr)
Check 'A1 语法解析无错误' ($perr.Count -eq 0) ("错误数=" + $perr.Count)
$bytes = [IO.File]::ReadAllBytes($Script)
Check 'A2 文件为 UTF-8 BOM（PS5.1 中文不乱码）' ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)

# 只读性：所有被调用的命令必须在白名单内（任何 Set-/Remove-/Stop-/Disable-... 都会被拦下）
$allowed = @(
    'Get-Item', 'Get-ItemProperty', 'Get-ChildItem', 'Get-Process', 'Get-ScheduledTask', 'Get-CimInstance', 'Get-Command',
    'Get-AuthenticodeSignature', 'Get-Date', 'Test-Path', 'Join-Path', 'Select-Object', 'Where-Object', 'Sort-Object',
    'Group-Object', 'ForEach-Object', 'Measure-Object', 'New-Object', 'Export-Csv', 'ConvertTo-Json',
    'Write-Host', 'Read-Host', 'Start-Process'
)
$userFuncs = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
$cmds = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique
$bad = @($cmds | Where-Object { ($_ -notin $allowed) -and ($_ -notin $userFuncs) -and ($_ -ne 'Add-Entry') })
Check 'A3 调用的命令全部在只读白名单内' ($bad.Count -eq 0) ("越界命令=" + ($bad -join ','))
$sp = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Start-Process' }, $true)
$spOk = $true; foreach ($c in $sp) { if ($c.Extent.Text -notmatch 'explorer\.exe') { $spOk = $false } }
Check 'A4 Start-Process 只用于打开资源管理器' $spOk
$writes = Select-String -Path $Script -Pattern 'WriteAllText|CreateDirectory|Export-Csv' | ForEach-Object { $_.Line.Trim() }
$writeBad = @($writes | Where-Object { $_ -notmatch 'runDir|\$OutDir' })
Check 'A5 所有写入语句目标均为 OutDir / runDir' ($writeBad.Count -eq 0) ($writeBad -join ' ; ')

# ============ B. 单元测试（抽取函数） ============
Write-Host "`n=== B. 单元测试 ===" -ForegroundColor Cyan
$src = [IO.File]::ReadAllText($Script)
$i1 = $src.IndexOf('$KnownRules = @(')
$i2 = $src.IndexOf('$items = New-Object System.Collections.Generic.List')
$sysRoot = $env:SystemRoot; $SkipSignature = $true; $NoRedact = $false
Invoke-Expression ($src.Substring($i1, $i2 - $i1))

function ExpectExe($cmd, $want) {
    $got = Get-ExePath $cmd
    Check ("B 路径解析: " + $cmd) ($got -ieq $want) ("得到=" + $got)
}
ExpectExe '"C:\Program Files\A B\app.exe" --x' 'C:\Program Files\A B\app.exe'
ExpectExe 'C:\Program Files\A B\app.exe --x' 'C:\Program Files\A B\app.exe'
ExpectExe '%SystemRoot%\system32\cmd.exe /c foo' (Join-Path $env:SystemRoot 'system32\cmd.exe')
ExpectExe 'rundll32.exe x.dll,Foo' (Join-Path $env:SystemRoot 'System32\rundll32.exe')
ExpectExe 'C:\Windows\system32\svchost.exe -k netsvcs -p' 'C:\Windows\system32\svchost.exe'
ExpectExe '\??\C:\Windows\x.sys' 'C:\Windows\x.sys'
ExpectExe '' ''
$ps = Get-ExePath 'powershell.exe -File x'
Check 'B 路径解析: powershell.exe 能解析到真实文件' (Test-Path -LiteralPath $ps) ("得到=" + $ps)

$msMeta = [pscustomobject]@{ Exists = $true; Company = 'Microsoft Corporation'; Product = ''; Signer = 'Microsoft Windows'; SigStatus = 'Valid' }
$tpMeta = [pscustomobject]@{ Exists = $true; Company = 'Foo Inc'; Product = ''; Signer = 'Foo Inc'; SigStatus = 'Valid' }
$unMeta = [pscustomobject]@{ Exists = $true; Company = ''; Product = ''; Signer = ''; SigStatus = 'NotSigned' }
$noMeta = [pscustomobject]@{ Exists = $false; Company = ''; Product = ''; Signer = ''; SigStatus = '文件不存在' }
function ExpectLevel($name, $exe, $meta, $cat, $want) {
    $g = (Get-Level $name $exe $meta $cat).Level
    Check ("B 分级: [{0}] {1} -> {2}" -f $cat, $name, $want) ($g -eq $want) ("得到=" + $g)
}
ExpectLevel 'MoUsoCoreWorker' '' $unMeta '进程(快照)' '红'
ExpectLevel 'MoUsoCoreWorker' 'C:\Windows\System32\MoUsoCoreWorker.exe' $msMeta '进程(快照)' '红'
ExpectLevel 'notepad' 'C:\Windows\System32\notepad.exe' $msMeta '进程(快照)' '红'
ExpectLevel 'MyTask' 'C:\Windows\System32\wscript.exe' $msMeta '计划任务' '黄'
ExpectLevel 'MyTask' 'C:\Windows\System32\powershell.exe' $msMeta '计划任务' '黄'
ExpectLevel 'ghost' 'C:\Foo\ghost.exe' $noMeta '注册表启动项' '黄'
ExpectLevel 'dl' 'C:\Users\x\Downloads\a.exe' $unMeta '注册表启动项' '黄'
ExpectLevel 'tmp' 'C:\Users\x\AppData\Local\Temp\a.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'FooUpdater' 'C:\Program Files\Foo\FooUpdater.exe' $tpMeta '注册表启动项' '绿'
ExpectLevel 'Bar' 'C:\Program Files\Foo\bar.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'MicrosoftEdgeUpdate' 'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe' $msMeta '服务' '绿'
ExpectLevel 'OneDrive' 'C:\Program Files\Microsoft OneDrive\OneDrive.exe' $msMeta '注册表启动项' '黄'
ExpectLevel '360tray' 'C:\Program Files\360\360Safe\360tray.exe' $tpMeta '注册表启动项' '红'
ExpectLevel 'ctfmon' 'C:\Windows\system32\ctfmon.exe' $msMeta '注册表启动项' '红'
# 误伤检测：名字里只是碰巧含有安全软件关键词的普通程序，不应被判红
ExpectLevel 'ResetTool' 'C:\Program Files\Foo\ResetTool.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'Presets' 'C:\Program Files\Foo\Presets\bar.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'Xbox360Controller' 'C:\Program Files\Foo\Xbox360Controller.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'SteamVR' 'C:\Program Files\Foo\vr.exe' $tpMeta '注册表启动项' '绿'
ExpectLevel 'Larkspur' 'C:\Program Files\Foo\Larkspur.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'ACE-Tray' 'C:\Program Files\AntiCheatExpert\ACE-Tray.exe' $tpMeta '注册表启动项' '黄'
ExpectLevel 'EasyAntiCheat' 'C:\Program Files\EAC\EasyAntiCheat.exe' $tpMeta '服务' '黄'

# 脱敏
$NoRedact = $false
$p1 = Protect-Text ("$env:USERPROFILE\AppData\x.exe")
Check 'B 脱敏: 用户目录' ($p1 -like '%USERPROFILE%*' -and $p1 -notlike "*$env:USERNAME\*") $p1
$p2 = Protect-Text ('C:\Program Files\Foo\8.exe')
Check 'B 脱敏: 过短用户名(<3)不误替换' ($p2 -eq 'C:\Program Files\Foo\8.exe') $p2

# ============ C. 只读性：运行前后系统状态快照对比 ============
Write-Host "`n=== C. 只读性（运行前后状态快照） ===" -ForegroundColor Cyan
function Get-StateSnapshot {
    $cv = 'Software\Microsoft\Windows\CurrentVersion'
    $keys = @("HKCU:\$cv\Run", "HKCU:\$cv\RunOnce", "HKLM:\$cv\Run", "HKLM:\$cv\RunOnce", "HKLM:\SOFTWARE\WOW6432Node\$cv\Run",
        "HKCU:\$cv\Explorer\StartupApproved\Run", "HKLM:\$cv\Explorer\StartupApproved\Run", "HKLM:\$cv\Explorer\StartupApproved\Run32",
        "HKCU:\$cv\Explorer\StartupApproved\StartupFolder", "HKLM:\$cv\Explorer\StartupApproved\StartupFolder",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in $keys) {
        [void]$sb.AppendLine("## $k")
        if (Test-Path -LiteralPath $k) {
            $it = Get-Item -LiteralPath $k
            foreach ($n in ($it.GetValueNames() | Sort-Object)) {
                $v = $it.GetValue($n)
                if ($v -is [byte[]]) { $v = ($v | ForEach-Object { $_.ToString('x2') }) -join '' }
                [void]$sb.AppendLine("$n=$v")
            }
        }
    }
    foreach ($d in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        [void]$sb.AppendLine("## $d")
        Get-ChildItem -LiteralPath $d -Force | Sort-Object Name | ForEach-Object { [void]$sb.AppendLine($_.Name + '|' + $_.Length + '|' + $_.LastWriteTimeUtc.Ticks) }
    }
    [void]$sb.AppendLine('## tasks')
    Get-ScheduledTask | Sort-Object TaskPath, TaskName | ForEach-Object { [void]$sb.AppendLine($_.TaskPath + $_.TaskName + '|' + ($_.State -eq 'Disabled')) }
    [void]$sb.AppendLine('## services')
    Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object { [void]$sb.AppendLine($_.Name + '|' + $_.StartMode + '|' + $_.PathName) }
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-', '')
    return [pscustomobject]@{ Hash = $hash; Text = $sb.ToString() }
}
$before = Get-StateSnapshot
$out1 = Join-Path $work '启动 体检 测试'     # 带空格 + 中文路径
$log1 = & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -OutDir $out1 -NoOpen -NoPause 2>&1 | Out-String
$code1 = $LASTEXITCODE
$after = Get-StateSnapshot
Check 'C1 默认参数运行成功（退出码 0 且打印完成）' ($code1 -eq 0 -and $log1 -match '完成：共') ("退出码=$code1")
Check 'C2 运行前后 启动项/StartupApproved/启动文件夹/计划任务启停/服务启动类型 完全一致' ($before.Hash -eq $after.Hash)
if ($before.Hash -ne $after.Hash) {
    Compare-Object ($before.Text -split "`r?`n") ($after.Text -split "`r?`n") | Select-Object -First 10 | ForEach-Object { Write-Host ("   差异: " + $_.SideIndicator + ' ' + $_.InputObject) -ForegroundColor Yellow }
}
$stderrFree = ($log1 -notmatch 'Exception|异常|无法将|Cannot ')
Check 'C3 控制台输出中没有异常字样' $stderrFree
$runDirs = @(Get-ChildItem -LiteralPath $out1 -Directory)
Check 'C4 OutDir 下只生成 1 个时间戳文件夹，内含 3 个文件' ($runDirs.Count -eq 1 -and @(Get-ChildItem -LiteralPath $runDirs[0].FullName -File).Count -eq 3) ((@(Get-ChildItem -LiteralPath $runDirs[0].FullName -File | ForEach-Object Name)) -join ',')

# ============ D. 输出一致性 + 与独立计数交叉核对 ============
Write-Host "`n=== D. 输出一致性与交叉核对 ===" -ForegroundColor Cyan
$rd = $runDirs[0].FullName
$json = Get-Content -LiteralPath (Join-Path $rd 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$csv = @(Import-Csv -LiteralPath (Join-Path $rd 'audit.csv') -Encoding UTF8)
$mdText = Get-Content -LiteralPath (Join-Path $rd 'audit_summary.md') -Raw -Encoding UTF8
Check 'D1 JSON 可解析，Meta 字段齐全' ($json.Meta.GeneratedAt -and $json.Meta.Windows -ne $null -and $json.Items.Count -gt 0) ("Items=" + $json.Items.Count)
Check 'D2 JSON 与 CSV 条数一致' ($json.Items.Count -eq $csv.Count) ("json=" + $json.Items.Count + " csv=" + $csv.Count)
$mdRows = @($mdText -split "`r?`n" | Where-Object { $_ -match '^\| (注册表启动项|启动文件夹|计划任务|服务|进程\(快照\)|登录关键项) \|'  -and $_ -notmatch '\| \d+ \| \d+ \| \d+ \| \d+ \|\s*$' })
Check 'D3 Markdown 明细行数 = 条目数' ($mdRows.Count -eq $json.Items.Count) ("md=" + $mdRows.Count)
$badCols = @($mdRows | Where-Object { ([regex]::Split($_, '(?<!\\)\|').Count - 2) -ne 8 })
Check 'D4 Markdown 每行恰好 8 列（转义正确）' ($badCols.Count -eq 0) ("异常行=" + $badCols.Count)
$lvOk = @($json.Items | Where-Object { $_.Level -notin @('红', '黄', '绿') }).Count -eq 0
Check 'D5 每条都有合法的红/黄/绿级别' $lvOk
$noReason = @($json.Items | Where-Object { [string]::IsNullOrWhiteSpace($_.Reason) }).Count
Check 'D6 每条都有初判理由' ($noReason -eq 0) ("缺失=$noReason")

# 独立计数
$cv = 'Software\Microsoft\Windows\CurrentVersion'
$regCount = 0
foreach ($p in @("HKCU:\$cv\Run", "HKCU:\$cv\RunOnce", "HKLM:\$cv\Run", "HKLM:\$cv\RunOnce", "HKLM:\SOFTWARE\WOW6432Node\$cv\Run")) {
    if (Test-Path -LiteralPath $p) { $regCount += @((Get-Item -LiteralPath $p).GetValueNames() | Where-Object { $_ }).Count }
}
$jsonReg = @($json.Items | Where-Object Category -eq '注册表启动项').Count
Check 'D7 注册表启动项数量 = 独立计数' ($jsonReg -eq $regCount) ("脚本=$jsonReg 独立=$regCount")
$folderCount = 0
foreach ($d in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    $folderCount += @(Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ine 'desktop.ini' }).Count
}
$jsonFolder = @($json.Items | Where-Object Category -eq '启动文件夹').Count
Check 'D8 启动文件夹条目数 = 独立计数' ($jsonFolder -eq $folderCount) ("脚本=$jsonFolder 独立=$folderCount")
$taskCount = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' -and $_.Actions -and ($_.Actions | Select-Object -First 1).Execute }).Count
$jsonTask = @($json.Items | Where-Object Category -eq '计划任务').Count
Check 'D9 非系统计划任务数量 = 独立计数' ($jsonTask -eq $taskCount) ("脚本=$jsonTask 独立=$taskCount")
$sysTasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -like '\Microsoft\Windows\*' }).Count
Check 'D10 Meta 中系统计划任务数量正确' ($json.Meta.SystemTaskCount -eq $sysTasks) ("脚本=" + $json.Meta.SystemTaskCount + " 独立=$sysTasks")
# 启停状态解码：把脚本判为“禁用”的 Run 项，核对原始字节首字节确为奇数
$decodeBad = 0
foreach ($it in ($json.Items | Where-Object { $_.Category -eq '注册表启动项' -and $_.Location -eq 'HKCU\Run' })) {
    $raw = (Get-ItemProperty -LiteralPath "HKCU:\$cv\Explorer\StartupApproved\Run" -Name $it.Name -ErrorAction SilentlyContinue).($it.Name)
    $expectEnabled = $true
    if ($raw -is [byte[]] -and $raw.Length -gt 0) { $expectEnabled = (($raw[0] -band 1) -eq 0) }
    if ([bool]$it.Enabled -ne $expectEnabled) { $decodeBad++ }
}
Check 'D11 HKCU Run 启停状态与 StartupApproved 原始字节一致' ($decodeBad -eq 0) ("不一致=$decodeBad")
$badSvc = @($json.Items | Where-Object { $_.Category -eq '服务' -and ($_.Location -match 'Unknown' -or $_.Name -eq 'LSM') })
Check 'D12 受保护系统服务(如 LSM)通过注册表补全，不会以 Unknown 漏进列表' ($badSvc.Count -eq 0) (($badSvc | ForEach-Object Name) -join ',')

# ============ E. 脱敏检查 ============
Write-Host "`n=== E. 脱敏检查 ===" -ForegroundColor Cyan
$userProfile = $env:USERPROFILE
foreach ($f in @('audit_summary.md', 'audit.csv', 'audit.json')) {
    $txt = Get-Content -LiteralPath (Join-Path $rd $f) -Raw -Encoding UTF8
    Check ("E " + $f + " 不含原始用户目录") ($txt.IndexOf($userProfile, [StringComparison]::OrdinalIgnoreCase) -lt 0)
    if ($env:COMPUTERNAME.Length -ge 3) { Check ("E " + $f + " 不含计算机名") ($txt.IndexOf($env:COMPUTERNAME, [StringComparison]::OrdinalIgnoreCase) -lt 0) }
}

# ============ F. 参数矩阵 ============
Write-Host "`n=== F. 参数矩阵 ===" -ForegroundColor Cyan
function RunVariant([string]$tag, [string[]]$extra) {
    $o = Join-Path $work $tag
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $log = & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -OutDir $o -NoOpen -NoPause @extra 2>&1 | Out-String
    $sw.Stop()
    $d = Get-ChildItem -LiteralPath $o -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    $j = $null
    if ($d) { $j = Get-Content -LiteralPath (Join-Path $d.FullName 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json }
    return [pscustomobject]@{ Log = $log; Json = $j; Sec = [math]::Round($sw.Elapsed.TotalSeconds, 1); Dir = $d }
}
$vSkip = RunVariant 'skip' @('-SkipSignature')
Check 'F1 -SkipSignature 可运行、签名状态均为“未检查/文件不存在/无路径”' ($vSkip.Json -and @($vSkip.Json.Items | Where-Object { $_.SigStatus -notin @('未检查', '文件不存在', '无路径') }).Count -eq 0) ("耗时=" + $vSkip.Sec + "s")
$vSys = RunVariant 'systasks' @('-IncludeSystemTasks')
Check 'F2 -IncludeSystemTasks 条目数增加' ($vSys.Json -and $vSys.Json.Items.Count -gt $json.Items.Count) ("默认=" + $json.Items.Count + " 展开=" + $(if ($vSys.Json) { $vSys.Json.Items.Count }))
$vTop = RunVariant 'top3' @('-TopProcesses', '3')
$procDefault = @($json.Items | Where-Object Category -eq '进程(快照)').Count
$procTop3 = if ($vTop.Json) { @($vTop.Json.Items | Where-Object Category -eq '进程(快照)').Count } else { -1 }
Check 'F3 -TopProcesses 3 进程条目明显少于默认 25' ($procTop3 -gt 0 -and $procTop3 -lt $procDefault) ("默认=$procDefault top3=$procTop3")
$vRaw = RunVariant 'noredact' @('-NoRedact')
$rawTxt = if ($vRaw.Dir) { Get-Content -LiteralPath (Join-Path $vRaw.Dir.FullName 'audit.json') -Raw -Encoding UTF8 } else { '' }
$hasRaw = ($rawTxt.IndexOf($userProfile.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -ge 0)
Check 'F4 -NoRedact 确实保留原始路径（对照脱敏有效）' $hasRaw
$deep = Join-Path $work 'a\b\c'
$null = & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -OutDir $deep -NoOpen -NoPause 2>&1
Check 'F5 不存在的多级 OutDir 会被自动创建' (@(Get-ChildItem -LiteralPath $deep -Directory -ErrorAction SilentlyContinue).Count -eq 1)
$rc = Join-Path $work 'rightclick'
$cmdRC = "if((Get-ExecutionPolicy) -ne 'AllSigned'){Set-ExecutionPolicy -Scope Process Bypass}; & '$Script' -OutDir '$rc' -NoOpen -NoPause"
$null = & powershell -NoProfile -Command $cmdRC 2>&1
Check 'F6 模拟“右键·用 PowerShell 运行”的调用方式可用' (@(Get-ChildItem -LiteralPath $rc -Directory -ErrorAction SilentlyContinue).Count -eq 1)
$zi = Join-Path $work 'zone'; [void][IO.Directory]::CreateDirectory($zi)
$zcopy = Join-Path $zi 'Audit-Startup.ps1'; Copy-Item -LiteralPath $Script -Destination $zcopy
Set-Content -LiteralPath $zcopy -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
$null = & powershell -NoProfile -ExecutionPolicy Bypass -File $zcopy -OutDir (Join-Path $zi 'out') -NoOpen -NoPause 2>&1
Check 'F7 带“来自互联网”标记（Zone.Identifier）的副本在 Bypass 下可运行' (@(Get-ChildItem -LiteralPath (Join-Path $zi 'out') -Directory -ErrorAction SilentlyContinue).Count -eq 1)
$pw7 = Get-Command pwsh -ErrorAction SilentlyContinue
if ($pw7) {
    $o7 = Join-Path $work 'pwsh7'
    $null = & pwsh -NoProfile -File $Script -OutDir $o7 -NoOpen -NoPause 2>&1
    Check 'F8 PowerShell 7 兼容' (@(Get-ChildItem -LiteralPath $o7 -Directory -ErrorAction SilentlyContinue).Count -eq 1)
} else { Write-Host '[SKIP] F8 本机无 PowerShell 7，未测' -ForegroundColor DarkYellow }
$full = $vRaw.Sec
Write-Host ("耗时参考：-SkipSignature={0}s，-NoRedact(含签名)={1}s" -f $vSkip.Sec, $full)

# ============ 汇总 ============
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
$fail = @($results | Where-Object { -not $_.Ok })
Write-Host ("`n=== 汇总：{0} 项，通过 {1}，失败 {2} ===" -f $results.Count, ($results.Count - $fail.Count), $fail.Count) -ForegroundColor $(if ($fail.Count) { 'Red' } else { 'Green' })
$fail | ForEach-Object { Write-Host (" FAIL: " + $_.Name + ' ' + $_.Detail) -ForegroundColor Red }
exit $fail.Count
