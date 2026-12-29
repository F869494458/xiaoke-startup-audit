<#
.SYNOPSIS
    Windows 开机自启 + 后台常驻 只读体检脚本（小克 EP04 配套）

.DESCRIPTION
    只做「读」，不做「改」：
      - 读取：注册表 Run/RunOnce、启动文件夹、StartupApproved 启停状态、计划任务、自启/运行中的第三方服务、内存占用靠前的进程、Winlogon 关键值；
      - 不会：禁用 / 删除 / 停止 / 修改 任何启动项、服务、任务、进程或注册表；
      - 唯一的写入：在 -OutDir 下新建一个带时间戳的结果文件夹，保存 audit.json / audit.csv / audit_summary.md。
    默认对输出做隐私脱敏（用户目录、用户名、计算机名）。普通权限即可运行，管理员权限下读到的进程路径更完整。

    红 / 黄 / 绿 只是「本地规则初判」，不是最终结论：
      红 = 系统或安全核心，别动
      黄 = 先弄清用途再决定
      绿 = 可考虑「先禁用、不删除」的候选（随时可恢复）
    最终分级请把 audit_summary.md 交给 AI 二次判断，并由你本人确认。

.PARAMETER OutDir
    结果输出目录，默认桌面下的 Startup-Audit。

.PARAMETER SkipSignature
    跳过数字签名校验（更快，断网环境或签名校验卡顿时使用；此时只能靠文件属性里的公司名判断微软组件）。

.PARAMETER TopProcesses
    内存占用靠前的进程组数量，默认 25。

.PARAMETER IncludeSystemTasks
    同时列出 \Microsoft\Windows\ 下的系统计划任务（默认只统计数量，避免刷屏）。

.PARAMETER NoOpen
    运行结束后不自动打开结果文件夹（自动化测试 / 录屏前想自己手动打开时使用）。

.PARAMETER NoPause
    运行结束后不等待按回车（双击或右键运行时默认会停一下，避免窗口一闪而过）。

.PARAMETER NoOutput
    不写任何文件、不打开文件夹、不暂停，只把体检结果（Meta + Items 对象）返回给调用者（图形面板内部使用）。

.PARAMETER NoRedact
    关闭脱敏（不建议；仅留在本机自己看时使用）。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Audit-Startup.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Startup-Audit'),
    [switch]$SkipSignature,
    [int]$TopProcesses = 25,
    [switch]$IncludeSystemTasks,
    [switch]$NoRedact,
    [switch]$NoOpen,
    [switch]$NoPause,
    [switch]$NoOutput
)

$ErrorActionPreference = 'SilentlyContinue'
$sysRoot = $env:SystemRoot
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ------------------------------------------------------------------
# 一、已知「容易被误会」的组件规则（顺序即优先级，越具体越靠前）
# ------------------------------------------------------------------
$KnownRules = @(
    @{ P = 'MoUSOCoreWorker|MusNotification|UsoClient|UsoSvc|Update Orchestrator'; L = '红'
       W = 'Windows 更新协调器(Update Orchestrator)的工作进程，System32 下微软签名。占用高≠病毒；想管更新请用「设置→Windows 更新→暂停」，别杀别删。' },
    @{ P = 'WaaSMedic|sedsvc|TiWorker|TrustedInstaller'; L = '红'
       W = 'Windows 更新修复 / 安装组件，更新期间占用高属正常，别动。' },
    @{ P = 'MsMpEng|WinDefend|SecurityHealth|SgrmBroker|MpCmdRun|\bSense\b|Windows Defender'; L = '红'
       W = 'Windows 安全中心 / Defender 组件，别动。' },
    @{ P = 'ctfmon|TextInputHost|msctf'; L = '红'
       W = '系统输入法框架，禁了可能导致输入法失灵。' },
    @{ P = '360(Tray|Safe|sd|Total|Speedld)|QQPCRTP|HipsDaemon|huorong|火绒|Kaspersky|Norton|McAfee|Avast|Bitdefender|\bESET\b|ekrn\.exe'; L = '红'
       W = '第三方安全软件：不要用本方案去禁用，要卸载请走官方卸载入口。' },
    @{ P = 'AntiCheatExpert|ACE-Tray|ACE-Guard|EasyAntiCheat|BattlEye|\bvgc\b|vgtray|RiotClient'; L = '黄'
       W = '游戏反作弊 / 平台安全组件：如果你常玩对应游戏请勿禁用，否则可能无法进游戏。' },
    @{ P = 'NVDisplay\.Container|NvContainerLocalSystem'; L = '红'
       W = '显卡驱动核心服务，禁了可能影响显卡控制面板和多显示器设置。' },
    @{ P = 'NvBackend|NvTray|nvsphelper|NVIDIA Share|NVIDIA GeForce Experience'; L = '黄'
       W = '显卡配套助手（录制/更新/托盘），非驱动核心；需要 ShadowPlay / 驱动更新提醒就别关。' },
    @{ P = 'RtkAudU|RAVCpl|RtkNGUI|Realtek'; L = '黄'
       W = '声卡驱动配套助手，多数只影响音频控制面板，但先确认声音正常后再动。' },
    @{ P = 'igfx|IntelCpHDCP|Intel.*Graphics'; L = '黄'
       W = '英特尔显卡配套组件，先弄清用途。' },
    @{ P = 'CompatTelRunner|DiagTrack|UsbCeip|Consolidator|ProgramDataUpdater|Compatibility Appraiser'; L = '黄'
       W = '微软兼容性 / 遥测相关，禁用一般不影响日常使用，但大版本升级前可能需要；建议先禁用观察，不要删。' },
    @{ P = 'OneDrive'; L = '黄'
       W = '云同步。不想自启请在 OneDrive 设置里关，别直接卸载（可能牵扯桌面/文档文件夹重定向）。' },
    @{ P = 'MicrosoftEdgeUpdate|edgeupdate'; L = '绿'
       W = 'Edge 更新器，禁用后需要自己定期更新浏览器。' },
    @{ P = 'GoogleUpdate|GoogleUpdater'; L = '绿'
       W = 'Chrome 更新器，禁用后需要自己定期更新浏览器。' },
    @{ P = 'wpscloud|wpsupdate|wpsnotify|wpsaddon|ksolaunch|WpsUpdateTask'; L = '绿'
       W = 'WPS 云 / 更新 / 推送类后台，纯离线使用者可先禁用。' },
    @{ P = 'Adobe.*(ARM|Update|Genuine)|AGSService|AdobeGCInvoker|AdobeAAMUpdater'; L = '绿'
       W = 'Adobe 更新 / 正版校验类后台，先禁用观察。' },
    @{ P = 'jusched|jucheck|Java.*Update'; L = '绿'
       W = 'Java 更新检查器。' },
    @{ P = 'Steam|EpicGames|EpicOnlineServices|Battle\.net|Spotify|Discord'; L = '绿'
       W = '游戏平台 / 娱乐软件自启，关了只是不会开机自己打开。' },
    @{ P = 'WeChat|WXWork|QQ\.exe|Tencent|DingTalk|Feishu|Lark|Telegram'; L = '黄'
       W = '聊天 / 办公软件自启：关了会收不到即时消息直到手动打开，按你的使用习惯取舍。' }
)
$LolBins = 'rundll32|cmd|powershell|pwsh|wscript|cscript|mshta|regsvr32|msiexec|conhost|wmic'

# ------------------------------------------------------------------
# 二、工具函数
# ------------------------------------------------------------------
$script:MetaCache = @{}

function Protect-Text([string]$s) {
    if ($NoRedact -or [string]::IsNullOrEmpty($s)) { return $s }
    $r = $s
    if ($env:USERPROFILE) { $r = [regex]::Replace($r, [regex]::Escape($env:USERPROFILE), '%USERPROFILE%', 'IgnoreCase') }
    if ($env:USERNAME -and $env:USERNAME.Length -ge 3) { $r = [regex]::Replace($r, [regex]::Escape($env:USERNAME), '<用户名>', 'IgnoreCase') }
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 3) { $r = [regex]::Replace($r, [regex]::Escape($env:COMPUTERNAME), '<计算机名>', 'IgnoreCase') }
    return $r
}

function Get-ExePath([string]$Cmd) {
    if ([string]::IsNullOrWhiteSpace($Cmd)) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
    $c = $c -replace '^\\\?\?\\', ''
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '^(.+?\.(?:exe|bat|cmd|com|lnk|vbs|ps1|msc|cpl))(?:\s|$)') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    if ($p -and -not [IO.Path]::IsPathRooted($p)) {
        $cand = Join-Path $sysRoot ("System32\" + $p)
        if (Test-Path -LiteralPath $cand) { $p = $cand }
        else {
            # 兜底：按 PATH 查找（只读），例如 powershell.exe 实际在 WindowsPowerShell\v1.0 下
            $cmdInfo = Get-Command $p -CommandType Application | Select-Object -First 1
            if ($cmdInfo -and $cmdInfo.Source) { $p = $cmdInfo.Source }
        }
    }
    return $p
}

function Get-FileMeta([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Exists = $false; Company = ''; Product = ''; Signer = ''; SigStatus = '无路径' }
    }
    $key = $Path.ToLowerInvariant()
    if ($script:MetaCache.ContainsKey($key)) { return $script:MetaCache[$key] }
    $exists = Test-Path -LiteralPath $Path -PathType Leaf
    $company = ''; $product = ''; $signer = ''; $sig = '未检查'
    if ($exists) {
        try { $vi = (Get-Item -LiteralPath $Path).VersionInfo; $company = [string]$vi.CompanyName; $product = [string]$vi.ProductName } catch {}
        if (-not $SkipSignature) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $Path
                $sig = [string]$s.Status
                if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^.*?CN="?([^,"]+).*$', '$1') }
            } catch { $sig = '检查失败' }
        }
    } else { $sig = '文件不存在' }
    $m = [pscustomobject]@{ Exists = $exists; Company = $company; Product = $product; Signer = $signer; SigStatus = $sig }
    $script:MetaCache[$key] = $m
    return $m
}

function Test-MicrosoftMeta($Meta) {
    return (($Meta.Company -match 'Microsoft') -or ($Meta.Signer -match 'Microsoft (Windows|Corporation)'))
}

function Get-Level([string]$Name, [string]$Exe, $Meta, [string]$Category) {
    $leaf = ''
    if ($Exe) { $leaf = [IO.Path]::GetFileName($Exe) }
    $hay = "$Name|$leaf|$Exe"
    foreach ($k in $KnownRules) {
        if ($hay -match $k.P) { return @{ Level = $k.L; Reason = $k.W } }
    }
    if (-not $Exe) {
        if ($Name -match '^(System|Idle|Registry|Memory Compression|Secure System|dwm|csrss|smss|wininit|winlogon|services|lsass|fontdrvhost|SearchIndexer|WmiPrvSE|LSM|spoolsv|audiodg)$') {
            return @{ Level = '红'; Reason = 'Windows 内核 / 核心系统进程或服务，别动。' }
        }
        return @{ Level = '黄'; Reason = '读不到程序路径（权限不足或内核组件）：用管理员权限重跑可补全，再判断。' }
    }
    $isMs = Test-MicrosoftMeta $Meta
    $inWin = ($Exe -and $Exe.StartsWith($sysRoot, [StringComparison]::OrdinalIgnoreCase))
    # 借系统解释器启动的「启动项 / 计划任务」不能因为解释器是微软签名就放行，必须先于系统组件规则判断
    if ($Category -ne '进程(快照)' -and $leaf -match "^($LolBins)(\.exe)?$") { return @{ Level = '黄'; Reason = '借系统解释器启动：解释器本身是系统的，真正跑什么请看下方「启动命令」（或 audit.json 的 Command 字段）。' } }
    if ($isMs -and $inWin) { return @{ Level = '红'; Reason = '微软签名且位于 Windows 目录：系统组件，别动。' } }
    if (-not $Meta.Exists) { return @{ Level = '黄'; Reason = '指向的文件不存在（残留项）：多半可清理，但先禁用观察，别急着删。' } }
    if ($isMs) { return @{ Level = '黄'; Reason = '微软自家应用（非系统核心）：按需取舍。' } }
    if ($Exe -match '\\Temp\\|\\Downloads\\|\\Users\\Public\\') { return @{ Level = '黄'; Reason = '位于临时 / 下载 / 公共目录：来源需核实，疑似异常请先杀毒扫描，不要仅凭本脚本下结论。' } }
    if ($Meta.SigStatus -notin @('Valid', '未检查')) { return @{ Level = '黄'; Reason = '无有效数字签名：个人 / 开源小工具也常见，需核实来源。' } }
    if ("$Name|$leaf" -match '(?i)update|updater|helper|assist|launcher|agent|daemon|tray|notify|sync|cloud') {
        return @{ Level = '绿'; Reason = '第三方「更新 / 助手 / 托盘」类后台，通常可先禁用（可回滚）；先确认不是你要用的功能。' }
    }
    return @{ Level = '黄'; Reason = '第三方软件：需结合用途判断（交给 AI 做二次分级）。' }
}

$items = New-Object System.Collections.Generic.List[object]

function Add-Entry {
    param($Category, $Name, $Location, $Command, $Enabled, $Extra = '', $ForceLevel = $null, $ForceReason = '', $OpKind = 'none', $OpKey = '', $OpName = '')
    if ($ForceLevel) { $exe = '' } else { $exe = Get-ExePath $Command }
    $meta = Get-FileMeta $exe
    if ($ForceLevel) { $cls = @{ Level = $ForceLevel; Reason = $ForceReason } } else { $cls = Get-Level $Name $exe $meta $Category }
    $cmdText = Protect-Text ([string]$Command)
    if ($cmdText.Length -gt 240) { $cmdText = $cmdText.Substring(0, 240) + '…' }
    $items.Add([pscustomobject][ordered]@{
        Category  = $Category
        Name      = Protect-Text ([string]$Name)
        Location  = Protect-Text ([string]$Location)
        Enabled   = $Enabled
        Level     = $cls.Level
        Reason    = $cls.Reason
        ExePath   = Protect-Text $exe
        Company   = $meta.Company
        Signer    = $meta.Signer
        SigStatus = $meta.SigStatus
        Extra     = Protect-Text ([string]$Extra)
        Command   = $cmdText
        OpKind    = $OpKind
        OpKey     = [string]$OpKey
        OpName    = [string]$OpName
    })
}

function Get-ApprovedEnabled($ApprovedKey, [string]$ValueName) {
    # StartupApproved：首字节奇数（如 03 / 07）= 已被用户在任务管理器里禁用；02 / 06 = 启用
    try {
        $b = (Get-ItemProperty -LiteralPath $ApprovedKey -Name $ValueName -ErrorAction Stop).$ValueName
        if ($b -is [byte[]] -and $b.Length -gt 0) { return (($b[0] -band 1) -eq 0) }
    } catch {}
    return $true
}

# ------------------------------------------------------------------
# 三、采集（全部只读）
# ------------------------------------------------------------------
Write-Host '== 小克 · Windows 启动项与后台只读体检 ==' -ForegroundColor Cyan
Write-Host ("管理员权限：{0}（普通权限可运行，管理员下进程路径更完整）" -f $isAdmin)

# 1) 注册表 Run / RunOnce
Write-Host '[1/6] 读取注册表启动项...'
$cv = 'Software\Microsoft\Windows\CurrentVersion'
$runSets = @(
    @{ Path = "HKCU:\$cv\Run";                              Appr = "HKCU:\$cv\Explorer\StartupApproved\Run";   Label = 'HKCU\Run' },
    @{ Path = "HKCU:\$cv\RunOnce";                          Appr = $null;                                        Label = 'HKCU\RunOnce' },
    @{ Path = "HKLM:\$cv\Run";                              Appr = "HKLM:\$cv\Explorer\StartupApproved\Run";   Label = 'HKLM\Run' },
    @{ Path = "HKLM:\$cv\RunOnce";                          Appr = $null;                                        Label = 'HKLM\RunOnce' },
    @{ Path = "HKLM:\SOFTWARE\WOW6432Node\$cv\Run";         Appr = "HKLM:\$cv\Explorer\StartupApproved\Run32"; Label = 'HKLM\Run(32位)' }
)
foreach ($rs in $runSets) {
    if (-not (Test-Path -LiteralPath $rs.Path)) { continue }
    $key = Get-Item -LiteralPath $rs.Path
    foreach ($vn in $key.GetValueNames()) {
        if ([string]::IsNullOrEmpty($vn)) { continue }
        $val = [string]$key.GetValue($vn)
        $en = $true
        if ($rs.Appr) { $en = Get-ApprovedEnabled $rs.Appr $vn }
        $ok = 'none'; if ($rs.Appr) { $ok = 'approved' }
        Add-Entry '注册表启动项' $vn $rs.Label $val $en -OpKind $ok -OpKey $rs.Appr -OpName $vn
    }
}

# 2) 启动文件夹
Write-Host '[2/6] 读取启动文件夹...'
$wsh = $null
try { $wsh = New-Object -ComObject WScript.Shell } catch {}
$folders = @(
    @{ Path = [Environment]::GetFolderPath('Startup');       Label = '用户启动文件夹';   Appr = "HKCU:\$cv\Explorer\StartupApproved\StartupFolder" },
    @{ Path = [Environment]::GetFolderPath('CommonStartup'); Label = '所有用户启动文件夹'; Appr = "HKLM:\$cv\Explorer\StartupApproved\StartupFolder" }
)
foreach ($f in $folders) {
    if (-not $f.Path -or -not (Test-Path -LiteralPath $f.Path)) { continue }
    foreach ($file in (Get-ChildItem -LiteralPath $f.Path -File -Force)) {
        if ($file.Name -ieq 'desktop.ini') { continue }
        $target = $file.FullName
        if ($file.Extension -ieq '.lnk' -and $wsh) {
            try { $lnk = $wsh.CreateShortcut($file.FullName); if ($lnk.TargetPath) { $target = $lnk.TargetPath } } catch {}
        }
        $en = Get-ApprovedEnabled $f.Appr $file.Name
        Add-Entry '启动文件夹' $file.Name $f.Label $target $en -OpKind 'approved' -OpKey $f.Appr -OpName $file.Name
    }
}

# 3) 计划任务
Write-Host '[3/6] 读取计划任务...'
$sysTaskCount = 0
foreach ($t in (Get-ScheduledTask)) {
    $isSysTask = $t.TaskPath -like '\Microsoft\Windows\*'
    if ($isSysTask) { $sysTaskCount++ }
    if ($isSysTask -and -not $IncludeSystemTasks) { continue }
    $trg = @($t.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$', '') }) | Select-Object -Unique
    $act = $t.Actions | Select-Object -First 1
    if (-not $act -or -not $act.Execute) { continue }
    $cmd = ($act.Execute + ' ' + $act.Arguments).Trim()
    $en = ($t.State -ne 'Disabled')
    Add-Entry '计划任务' ($t.TaskPath + $t.TaskName) ('状态=' + $t.State) $cmd $en ('触发器=' + ($trg -join ',')) -OpKind 'task' -OpKey $t.TaskPath -OpName $t.TaskName
}

# 4) 服务（自启或正在运行的「非微软」服务；微软系统服务只统计数量）
Write-Host '[4/6] 读取服务...'
$msSvcCount = 0
$svcExeMap = @{}
foreach ($s in (Get-CimInstance Win32_Service)) {
    $pathName = [string]$s.PathName
    $mode = [string]$s.StartMode
    $regSvc = $null
    if ([string]::IsNullOrWhiteSpace($pathName) -or [string]::IsNullOrWhiteSpace($mode) -or $mode -eq 'Unknown' -or $mode -eq 'Auto') {
        $regSvc = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s.Name) -ErrorAction SilentlyContinue
    }
    if ([string]::IsNullOrWhiteSpace($pathName) -and $regSvc -and $regSvc.ImagePath) {
        $pathName = [string]$regSvc.ImagePath
    }
    if (([string]::IsNullOrWhiteSpace($mode) -or $mode -eq 'Unknown') -and $regSvc -and ($null -ne $regSvc.Start)) {
        switch ([int]$regSvc.Start) {
            0 { $mode = 'Auto' }
            1 { $mode = 'Auto' }
            2 { $mode = 'Auto' }
            3 { $mode = 'Manual' }
            4 { $mode = 'Disabled' }
        }
    }
    $exe = Get-ExePath $pathName
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        $stem = [IO.Path]::GetFileNameWithoutExtension($exe).ToLowerInvariant()
        if ($stem -and $stem -ne 'svchost' -and -not $svcExeMap.ContainsKey($stem)) { $svcExeMap[$stem] = $exe }
    }
    if ($mode -ne 'Auto' -and $s.State -ne 'Running') { continue }
    $meta = Get-FileMeta $exe
    if ((Test-MicrosoftMeta $meta) -and $exe -and $exe.StartsWith($sysRoot, [StringComparison]::OrdinalIgnoreCase)) { $msSvcCount++; continue }
    $en = ($mode -eq 'Auto')
    $opMode = $mode
    if ($opMode -eq 'Auto' -and $regSvc -and $regSvc.DelayedAutostart -eq 1) { $opMode = 'Auto-Delayed' }
    Add-Entry '服务' $s.Name ('启动类型=' + $mode + ' 状态=' + $s.State) $pathName $en ('显示名=' + $s.DisplayName) -OpKind 'service' -OpKey $opMode -OpName $s.Name
}

# 5) 进程快照（按进程名聚合，内存占用靠前）
Write-Host '[5/6] 读取进程快照...'
$procGroups = Get-Process | Group-Object ProcessName | ForEach-Object {
    $first = $_.Group | Where-Object { $_.Path } | Select-Object -First 1
    [pscustomobject]@{
        Name  = $_.Name
        Count = $_.Count
        MemMB = [math]::Round((($_.Group | Measure-Object WorkingSet64 -Sum).Sum) / 1MB, 1)
        Path  = $(if ($first) { $first.Path } else { '' })
    }
} | Sort-Object MemMB -Descending
$watch = 'MoUSOCoreWorker|MusNotification|TiWorker|CompatTelRunner|SearchIndexer|OneDrive|msedgewebview2|wpscloud|WmiPrvSE'
$selected = @($procGroups | Select-Object -First $TopProcesses) + @($procGroups | Where-Object { $_.Name -match $watch })
$selected = $selected | Sort-Object Name -Unique | Sort-Object MemMB -Descending
foreach ($p in $selected) {
    $exe = $p.Path
    if (-not $exe) {
        $stem = $p.Name.ToLowerInvariant()
        if ($svcExeMap.ContainsKey($stem)) { $exe = $svcExeMap[$stem] } else { $exe = '' }
    }
    Add-Entry '进程(快照)' $p.Name ('实例数=' + $p.Count) $exe $true ('内存合计MB=' + $p.MemMB)
}

# 6) Winlogon 关键值（只核对是否为默认值）
Write-Host '[6/6] 核对 Winlogon 关键值...'
$wl = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
if ($wl) {
    $shellOk = ($wl.Shell -ieq 'explorer.exe')
    $uiOk = ($wl.Userinit -match '(?i)^' + [regex]::Escape((Join-Path $sysRoot 'system32\userinit.exe')) + ',?$')
    $lv = '红'; $why = '与系统默认值一致，别动。'
    if (-not ($shellOk -and $uiOk)) { $lv = '黄'; $why = '与常见默认值不同：请核实是否为你信任的软件改的（不要自行修改，先问 AI / 官方）。' }
    Add-Entry '登录关键项' 'Winlogon Shell / Userinit' 'HKLM\...\Winlogon' ("Shell=" + $wl.Shell + "; Userinit=" + $wl.Userinit) $true '' $lv $why
}

# ------------------------------------------------------------------
# 四、输出（仅写入 OutDir 下的新建子文件夹）
# ------------------------------------------------------------------
if ($NoOutput) {
    $os0 = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        Meta  = [pscustomobject]@{ Windows = ('{0} (build {1})' -f $os0.Caption, $os0.BuildNumber); IsAdmin = $isAdmin; SystemTaskCount = $sysTaskCount; MsServiceCount = $msSvcCount }
        Items = $items.ToArray()
    }
    return
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runDir = Join-Path $OutDir $stamp
[void][IO.Directory]::CreateDirectory($runDir)
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

$os = (Get-CimInstance Win32_OperatingSystem)
$meta = [ordered]@{
    GeneratedAt     = (Get-Date).ToString('s')
    Windows         = ('{0} (build {1})' -f $os.Caption, $os.BuildNumber)
    IsAdmin         = $isAdmin
    Redacted        = (-not $NoRedact)
    SignatureCheck  = (-not $SkipSignature)
    SystemTaskCount = $sysTaskCount
    MsServiceCount  = $msSvcCount
    Note            = '红/黄/绿为本地规则初判，不是最终结论；本脚本只读，没有修改任何系统设置。'
}
[IO.File]::WriteAllText((Join-Path $runDir 'audit.json'), (([ordered]@{ Meta = $meta; Items = $items }) | ConvertTo-Json -Depth 5), $utf8Bom)
$items | Export-Csv -LiteralPath (Join-Path $runDir 'audit.csv') -NoTypeInformation -Encoding UTF8

$dot = @{
    '红' = [char]::ConvertFromUtf32(0x1F534)
    '黄' = [char]::ConvertFromUtf32(0x1F7E1)
    '绿' = [char]::ConvertFromUtf32(0x1F7E2)
}
function Esc([string]$s) { if ($null -eq $s) { return '' }; return ($s -replace '\|', '\|' -replace '[\r\n]+', ' ') }

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine('# Windows 启动项与后台体检摘要（只读采集）')
[void]$md.AppendLine('')
[void]$md.AppendLine(('- 时间：{0}　系统：{1}　管理员：{2}　已脱敏：{3}' -f $meta.GeneratedAt, $meta.Windows, $isAdmin, (-not $NoRedact)))
[void]$md.AppendLine(('- 未展开的微软系统服务：{0} 个；未展开的 \Microsoft\Windows\ 系统计划任务：{1} 个' -f $msSvcCount, $sysTaskCount))
[void]$md.AppendLine('- 分级含义：红=系统/安全核心别动；黄=先弄清用途；绿=可考虑「先禁用不删除」的候选。以下均为**本地规则初判**，请结合用途二次判断。')
[void]$md.AppendLine('')
[void]$md.AppendLine('## 统计')
[void]$md.AppendLine('')
[void]$md.AppendLine('| 类别 | 红 | 黄 | 绿 | 合计 |')
[void]$md.AppendLine('|---|---|---|---|---|')
foreach ($g in ($items | Group-Object Category)) {
    $r = @($g.Group | Where-Object Level -eq '红').Count
    $y = @($g.Group | Where-Object Level -eq '黄').Count
    $gr = @($g.Group | Where-Object Level -eq '绿').Count
    [void]$md.AppendLine(('| {0} | {1} | {2} | {3} | {4} |' -f $g.Name, $r, $y, $gr, $g.Count))
}
foreach ($lv in @('绿', '黄', '红')) {
    $sel = @($items | Where-Object Level -eq $lv)
    [void]$md.AppendLine('')
    [void]$md.AppendLine(('## {0} {1}级（{2} 项）' -f $dot[$lv], $lv, $sel.Count))
    [void]$md.AppendLine('')
    if ($sel.Count -eq 0) { [void]$md.AppendLine('（无）'); continue }
    [void]$md.AppendLine('| 类别 | 名称 | 当前启用 | 公司 | 签名 | 程序路径 | 初判理由 | 附加信息 |')
    [void]$md.AppendLine('|---|---|---|---|---|---|---|---|')
    foreach ($i in $sel) {
        [void]$md.AppendLine(('| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} |' -f `
            (Esc $i.Category), (Esc $i.Name), $(if ($i.Enabled) { '是' } else { '否' }), (Esc $i.Company), (Esc $i.SigStatus), (Esc $i.ExePath), (Esc $i.Reason), (Esc $i.Extra)))
    }
}
[IO.File]::WriteAllText((Join-Path $runDir 'audit_summary.md'), $md.ToString(), $utf8Bom)

Write-Host ''
Write-Host ('完成：共 {0} 项（红 {1} / 黄 {2} / 绿 {3}）' -f $items.Count, @($items | Where-Object Level -eq '红').Count, @($items | Where-Object Level -eq '黄').Count, @($items | Where-Object Level -eq '绿').Count) -ForegroundColor Green
Write-Host ('结果目录：' + $runDir)
Write-Host '提示：把 audit_summary.md（已脱敏）发给 AI 即可；audit.json 含完整命令行，请只留在本机。' -ForegroundColor Yellow
Write-Host '本脚本全程只读，没有禁用 / 删除 / 修改任何东西。'

if (-not $NoOpen) { try { Start-Process -FilePath explorer.exe -ArgumentList ('"' + $runDir + '"') } catch {} }
if (-not $NoPause -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) { [void](Read-Host '按回车键退出') }
