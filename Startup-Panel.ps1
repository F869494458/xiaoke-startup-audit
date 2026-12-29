<#
.SYNOPSIS
    启动项体检面板（图形界面）：体检 → 看结果 → 在面板里直接禁用 / 恢复，所有改动可撤销

.DESCRIPTION
    - 体检阶段：调用同目录的 Audit-Startup.ps1（只读）。
    - 操作阶段：只有你点按钮才会改动，且只做「可逆」的事：
        * 开机自启项（注册表 Run / 启动文件夹）：和任务管理器「启动」页同一个开关（StartupApproved），不删除任何东西；
        * 计划任务：禁用 / 启用；
        * 后台服务：「改为手动启动」，不卸载、不停止正在运行的服务；
      每次改动都会记录原始状态，可在「操作记录」里逐条或全部恢复。
    - 红色（系统核心 / 安全软件）一律不提供任何操作按钮。
    - 需要管理员权限的项目（HKLM 自启项、服务、部分任务），在普通权限下会明确提示，不会硬改。
#>
[CmdletBinding()]
param()

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
try {
    if (-not ('HajimiWinHelper' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HajimiWinHelper {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string AppID);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadImage(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);
    [DllImport("user32.dll", CharSet = CharSet.Auto)] public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
}
'@ -ErrorAction Stop
    }
    [void][HajimiWinHelper]::SetProcessDPIAware()
    [void][HajimiWinHelper]::SetCurrentProcessExplicitAppUserModelID('Hajimi.StartupAuditPanel.v1')
} catch {}
try { [Windows.Forms.Application]::EnableVisualStyles() } catch {}

function Set-FormCustomIcon($Form, [string]$IcoPath) {
    if (-not (Test-Path -LiteralPath $IcoPath)) { return }
    try { $Form.Icon = New-Object Drawing.Icon($IcoPath) } catch {}
    $apply = {
        try {
            $hBig = [HajimiWinHelper]::LoadImage([IntPtr]::Zero, $IcoPath, 1, 48, 48, 0x0010)
            $hSmall = [HajimiWinHelper]::LoadImage([IntPtr]::Zero, $IcoPath, 1, 16, 16, 0x0010)
            if ($hBig -ne [IntPtr]::Zero) { [void][HajimiWinHelper]::SendMessage($Form.Handle, 0x0080, [IntPtr]1, $hBig) }
            if ($hSmall -ne [IntPtr]::Zero) { [void][HajimiWinHelper]::SendMessage($Form.Handle, 0x0080, [IntPtr]0, $hSmall) }
        } catch {}
    }.GetNewClosure()
    $Form.Add_HandleCreated($apply)
    if ($Form.IsHandleCreated) { & $apply }
}

$script:DpiScale = 1.0
try {
    $g0 = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
    if ($g0.DpiX -gt 0) { $script:DpiScale = [Math]::Max(1.0, $g0.DpiX / 96.0) }
    $g0.Dispose()
} catch {}
function S([int]$Px) { return [int][Math]::Round($Px * $script:DpiScale) }

$script:Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:Engine = Join-Path $script:Here 'Audit-Startup.ps1'
$script:LogDir = Join-Path $env:LOCALAPPDATA 'HajimiStartupPanel'
$script:LogFile = Join-Path $script:LogDir 'changes.json'
$script:Data = $null
$script:UI = @{}

# =====================================================================
# 一、基础工具
# =====================================================================
function Test-IsAdmin {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-Hex($Bytes) {
    if ($null -eq $Bytes) { return '' }
    return (($Bytes | ForEach-Object { ([byte]$_).ToString('x2') }) -join '')
}
function ConvertFrom-Hex([string]$Hex) {
    $o = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $o.Length; $i++) { $o[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
    return , $o
}

function Protect-ForShare([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return $s }
    $r = $s
    if ($env:USERPROFILE) { $r = [regex]::Replace($r, [regex]::Escape($env:USERPROFILE), '%USERPROFILE%', 'IgnoreCase') }
    if ($env:USERNAME -and $env:USERNAME.Length -ge 3) { $r = [regex]::Replace($r, [regex]::Escape($env:USERNAME), '<用户名>', 'IgnoreCase') }
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 3) { $r = [regex]::Replace($r, [regex]::Escape($env:COMPUTERNAME), '<计算机名>', 'IgnoreCase') }
    return $r
}

# =====================================================================
# 二、操作记录（用于撤销）
# =====================================================================
function Read-ChangeLog {
    if (-not (Test-Path -LiteralPath $script:LogFile)) { return @() }
    try {
        $j = Get-Content -LiteralPath $script:LogFile -Raw -Encoding UTF8 | ConvertFrom-Json
        return @($j)
    } catch { return @() }
}
function Save-ChangeLog($List) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $script:LogFile))
    $json = ConvertTo-Json -InputObject @($List) -Depth 4
    [IO.File]::WriteAllText($script:LogFile, $json, (New-Object Text.UTF8Encoding($true)))
}
function Get-ItemIdentity($Kind, $Key, $Name) {
    if ($Kind -eq 'service') { $Key = '' }
    return ("{0}|{1}|{2}" -f $Kind, $Key, $Name).ToLowerInvariant()
}
function Find-ActiveRecord($Item) {
    $id = Get-ItemIdentity $Item.OpKind $Item.OpKey $Item.OpName
    $hit = Read-ChangeLog | Where-Object { -not $_.Undone -and (Get-ItemIdentity $_.Kind $_.Key $_.Name) -eq $id } | Select-Object -Last 1
    return $hit
}

# =====================================================================
# 三、读写「某一类启动项」的当前状态（全部可逆）
# =====================================================================
function Get-CurrentState([string]$Kind, [string]$Key, [string]$Name) {
    switch ($Kind) {
        'approved' {
            if (-not (Test-Path -LiteralPath $Key)) { return '' }
            $b = (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue).$Name
            if ($b -is [byte[]]) { return (ConvertTo-Hex $b) }
            return ''
        }
        'task' {
            $t = Get-ScheduledTask -TaskPath $Key -TaskName $Name -ErrorAction Stop
            if ($t.State -eq 'Disabled') { return 'disabled' } else { return 'enabled' }
        }
        'service' {
            $s = Get-CimInstance Win32_Service -Filter ("Name='" + ($Name -replace "'", "''") + "'") -ErrorAction Stop
            $mode = [string]$s.StartMode
            if ($mode -eq 'Auto') {
                $da = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name) -ErrorAction SilentlyContinue).DelayedAutostart
                if ($da -eq 1) { $mode = 'Auto-Delayed' }
            }
            return $mode
        }
    }
    return ''
}

function Set-State([string]$Kind, [string]$Key, [string]$Name, [string]$State) {
    switch ($Kind) {
        'approved' {
            if ($State -eq '') {
                if (Test-Path -LiteralPath $Key) { Remove-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue }
            } else {
                if (-not (Test-Path -LiteralPath $Key)) { [void](New-Item -Path $Key -Force -ErrorAction Stop) }
                Set-ItemProperty -LiteralPath $Key -Name $Name -Value (ConvertFrom-Hex $State) -Type Binary -ErrorAction Stop
            }
        }
        'task' {
            if ($State -eq 'enabled') { [void](Enable-ScheduledTask -TaskPath $Key -TaskName $Name -ErrorAction Stop) }
            else { [void](Disable-ScheduledTask -TaskPath $Key -TaskName $Name -ErrorAction Stop) }
        }
        'service' {
            $map = @{ 'Auto' = 'auto'; 'Auto-Delayed' = 'delayed-auto'; 'Manual' = 'demand'; 'Disabled' = 'disabled' }
            if (-not $map.ContainsKey($State)) { throw "未知的服务启动类型：$State" }
            $out = & sc.exe config $Name start= $map[$State] 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { throw ("sc.exe 返回 {0}：{1}" -f $LASTEXITCODE, $out.Trim()) }
        }
    }
}

function Get-EnabledFromState([string]$Kind, [string]$State) {
    switch ($Kind) {
        'approved' { if ($State.Length -ge 2) { return (([Convert]::ToInt32($State.Substring(0, 2), 16) -band 1) -eq 0) } else { return $true } }
        'task' { return ($State -eq 'enabled') }
        'service' { return ($State -like 'Auto*') }
    }
    return $true
}

function Get-DisabledTarget($Item) {
    switch ($Item.OpKind) {
        'approved' { return (ConvertTo-Hex (([byte[]](3, 0, 0, 0)) + [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc()))) }
        'task' { return 'disabled' }
        'service' { return 'Manual' }
    }
}
function Get-EnabledTarget($Item) {
    switch ($Item.OpKind) {
        'approved' { return '020000000000000000000000' }
        'task' { return 'enabled' }
        'service' { if ($Item.OpKey -like 'Auto*') { return $Item.OpKey } else { return 'Auto' } }
    }
}

function Test-AccessError([string]$Msg) {
    return ($Msg -match '拒绝访问|denied|Access|权限|PermissionDenied|returned 5|返回 5')
}
function Get-FriendlyError([string]$Msg) {
    if (Test-AccessError $Msg) {
        return '需要管理员权限。请点右上角「以管理员身份重新打开」后再试。'
    }
    return $Msg
}

function Test-NeedAdmin($Kind, $Key) {
    return (($Kind -eq 'service') -or ($Kind -eq 'approved' -and $Key -like 'HKLM:*'))
}

function Invoke-Undo($Rec) {
    # 把一条记录恢复到「改动之前」的原始状态
    if (Test-NeedAdmin $Rec.Kind $Rec.Key) {
        if (-not (Test-IsAdmin)) { return [pscustomobject]@{ Ok = $false; Message = '恢复这一项需要管理员权限。请点右上角「以管理员身份重新打开」。' } }
    }
    try {
        Set-State $Rec.Kind $Rec.Key $Rec.Name ([string]$Rec.Before)
        $now = Get-CurrentState $Rec.Kind $Rec.Key $Rec.Name
        if ($now -ne [string]$Rec.Before) { return [pscustomobject]@{ Ok = $false; Message = '恢复后复核不一致，请重新体检确认当前状态。' } }
        $all = @(Read-ChangeLog)
        foreach ($r in $all) {
            if ($r.Id -eq $Rec.Id) { $r.Undone = $true; $r.UndoneAt = (Get-Date).ToString('s') }
        }
        Save-ChangeLog $all
        return [pscustomobject]@{ Ok = $true; Message = ('已恢复：' + $Rec.Display); State = $now }
    } catch {
        $msg = $_.Exception.Message
        return [pscustomobject]@{ Ok = $false; NeedAdmin = (Test-AccessError $msg); Message = (Get-FriendlyError $msg) }
    }
}

function Invoke-ItemChange {
    param($Item, [bool]$Enable)
    $kind = $Item.OpKind
    if (Test-NeedAdmin $kind $Item.OpKey) {
        if (-not (Test-IsAdmin)) { return [pscustomobject]@{ Ok = $false; NeedAdmin = $true; Message = ('「' + $Item.Name + '」需要管理员权限。请点右上角「以管理员身份重新打开」。') } }
    }
    try {
        if ($Enable) {
            $rec = Find-ActiveRecord $Item
            if ($rec) {
                $r = Invoke-Undo $rec
                if ($r.Ok) { $Item.Enabled = (Get-EnabledFromState $kind $r.State) }
                return $r
            }
        }
        $before = Get-CurrentState $kind $Item.OpKey $Item.OpName
        if ($Enable) { $target = Get-EnabledTarget $Item } else { $target = Get-DisabledTarget $Item }
        Set-State $kind $Item.OpKey $Item.OpName $target
        $after = Get-CurrentState $kind $Item.OpKey $Item.OpName
        if ($after -ne $target) { return [pscustomobject]@{ Ok = $false; Message = ('改动后复核不一致：' + $Item.Name) } }
        $log = @(Read-ChangeLog)
        $keyForLog = $Item.OpKey
        if ($kind -eq 'service') { $keyForLog = '' }
        $log += [pscustomobject]@{
            Id = [guid]::NewGuid().ToString('N'); Time = (Get-Date).ToString('s'); Kind = $kind; Key = $keyForLog; Name = $Item.OpName
            Display = $Item.Name; Category = $Item.Category; Action = $(if ($Enable) { '启用' } else { '禁用' })
            Before = $before; After = $target; Undone = $false; UndoneAt = ''
        }
        Save-ChangeLog $log
        $Item.Enabled = (Get-EnabledFromState $kind $after)
        $verb = '已禁用'
        if ($kind -eq 'service') { $verb = '已改为手动启动' }
        if ($Enable) { $verb = '已启用' }
        return [pscustomobject]@{ Ok = $true; Message = ($verb + '：' + $Item.Name) }
    } catch {
        $msg = $_.Exception.Message
        return [pscustomobject]@{ Ok = $false; NeedAdmin = (Test-AccessError $msg); Message = (Get-FriendlyError $msg) }
    }
}

# =====================================================================
# 四、给小白看的文字
# =====================================================================
$script:LevelName = @{ '绿' = '可先关闭'; '黄' = '先弄清用途'; '红' = '系统核心 · 别动' }
$script:LevelColor = @{
    '绿' = [Drawing.Color]::FromArgb(232, 245, 233)
    '黄' = [Drawing.Color]::FromArgb(255, 248, 225)
    '红' = [Drawing.Color]::FromArgb(253, 236, 234)
}
$script:LevelAccent = @{
    '绿' = [Drawing.Color]::FromArgb(46, 125, 50)
    '黄' = [Drawing.Color]::FromArgb(176, 112, 0)
    '红' = [Drawing.Color]::FromArgb(183, 28, 28)
}

function Get-CatGroup([string]$Cat) {
    switch ($Cat) {
        '注册表启动项' { return 'startup' }
        '启动文件夹' { return 'startup' }
        '计划任务' { return 'task' }
        '服务' { return 'service' }
        '进程(快照)' { return 'proc' }
        default { return 'sys' }
    }
}
function Get-CatLabel([string]$Cat) {
    switch ($Cat) {
        '注册表启动项' { return '开机自启' }
        '启动文件夹' { return '开机自启（启动文件夹）' }
        '计划任务' { return '定时 / 登录任务' }
        '服务' { return '后台服务' }
        '进程(快照)' { return '正在运行' }
        default { return '系统关键项' }
    }
}
function Get-StateLabel($It) {
    if ($It.Category -eq '进程(快照)') { return '运行中' }
    if ($It.Category -eq '服务') {
        if ($It.Enabled) { return '自动启动' }
        if ($It.Location -match '状态=Running') { return '手动(运行中)' }
        return '手动启动'
    }
    if ($It.Category -eq '登录关键项') { return '—' }
    if ($It.Enabled) { return '已启用' } else { return '已禁用' }
}
function Get-DisplayName($It) {
    $n = [string]$It.Name
    if ($It.Category -eq '计划任务' -and $It.OpName) { $n = [string]$It.OpName }
    if ($It.Category -eq '服务' -and $It.Extra -match '显示名=(.+)$') {
        $dn = $Matches[1]
        if ($dn -and $dn -ne $n) { $n = $n + '（' + $dn + '）' }
    }
    return $n
}
function Get-ConsequenceText($It) {
    if ($It.Level -eq '红') { return '这是系统 / 安全 / 驱动的核心部分，面板不提供任何操作，请不要动它。' }
    switch ($It.OpKind) {
        'approved' { return '禁用后：下次开机不会自动启动，软件本身还在，需要时手动打开即可。和任务管理器「启动」页的开关是同一个，随时可以恢复。' }
        'task' { return '禁用后：这个定时 / 登录任务不再自动执行（已经在运行的不会被停止）。随时可以恢复。' }
        'service' { return '改为手动启动后：开机不再自动启动，需要时系统或软件仍可自己拉起；已经在运行的不会被立刻停止。需要管理员权限，随时可以恢复。' }
    }
    if ($It.Category -eq '进程(快照)') { return '这是「此刻正在运行」的快照，面板不直接结束它。想让它不再常驻，请在上面的「开机自启 / 后台服务 / 定时任务」里找到对应项关闭，或在软件自己的设置里关闭。' }
    return '面板暂不提供对这一类项目的操作（例如一次性启动项、系统关键值）。'
}
function Get-SigText([string]$s) {
    switch ($s) {
        'Valid' { return '数字签名有效' }
        'NotSigned' { return '没有数字签名（个人 / 开源小工具常见，需自行核实来源）' }
        '文件不存在' { return '程序文件不存在' }
        '无路径' { return '读不到路径（普通权限看不到，管理员身份可补全）' }
        default { return $s }
    }
}

# =====================================================================
# 五、能否操作
# =====================================================================
function Test-Operable($It) {
    return ($It.Level -ne '红' -and $It.OpKind -in @('approved', 'task', 'service') -and -not [string]::IsNullOrEmpty($It.OpName))
}
function Test-CanDisable($It) { return ((Test-Operable $It) -and [bool]$It.Enabled) }
function Test-CanEnable($It) {
    if (-not (Test-Operable $It)) { return $false }
    if ($It.Enabled) { return $false }
    if ($It.OpKind -eq 'service') { return [bool](Find-ActiveRecord $It) }
    return $true
}

# =====================================================================
# 六、复制给 AI 的内容（已脱敏）
# =====================================================================
$script:AiPrompt = @'
你是一位谨慎的 Windows 运维顾问。下面是我电脑上「只读体检」导出的开机自启与后台项目摘要（已脱敏）。请帮我逐条复核分级，目标是让电脑更干净，但绝不翻车。
分级：红=系统/安全/驱动核心，别动；黄=用途不明，先告诉我它是做什么的、关掉会失去什么；绿=更新器/助手/托盘等，可以先「禁用」观察。
规则：只给「禁用」方案，严禁建议删除文件、删注册表、卸载驱动或结束系统进程；每个建议要写明怎么禁用、怎么恢复、可能的副作用；拿不准的归入黄色并说明需要我补充什么；一次建议不超过 10 项，按“收益大且风险低”排序。
输出：先 3 行总体判断；再用表格列出 名称 | 最终分级 | 它是做什么的 | 禁用后会失去什么 | 怎么禁用 | 怎么恢复；最后列出你拿不准的项目。
以下是体检摘要：
'@

function Build-AiText {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine($script:AiPrompt)
    $startups = @($script:Data.Items | Where-Object { $_.Level -ne '红' -and $_.Category -notin @('登录关键项', '进程(快照)') })
    $procs = @($script:Data.Items | Where-Object { $_.Level -ne '红' -and $_.Category -eq '进程(快照)' })
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 一、开机自启与后台常驻（可考虑禁用）')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 级别 | 类型 | 名称 | 当前状态 | 公司 | 签名 | 程序路径 | 初判理由 |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
    foreach ($i in $startups) {
        $cells = @($i.Level, (Get-CatLabel $i.Category), (Get-DisplayName $i), (Get-StateLabel $i), $i.Company, $i.SigStatus, $i.ExePath, $i.Reason) |
            ForEach-Object { (Protect-ForShare ([string]$_)) -replace '\|', '\|' -replace '[\r\n]+', ' ' }
        [void]$sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 二、当前运行进程（只读参考，不直接结束）')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 级别 | 进程名 | 内存占用 | 公司 | 签名 | 程序路径 | 初判理由 |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|')
    foreach ($i in ($procs | Sort-Object @{ Expression = { Get-ProcMemMB $_ }; Descending = $true })) {
        $cells = @($i.Level, (Get-DisplayName $i), (Get-ProcMemText $i), $i.Company, $i.SigStatus, $i.ExePath, $i.Reason) |
            ForEach-Object { (Protect-ForShare ([string]$_)) -replace '\|', '\|' -replace '[\r\n]+', ' ' }
        [void]$sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
    }
    return $sb.ToString()
}

# =====================================================================
# 七、界面
# =====================================================================
function New-Btn([string]$Text, [int]$W = 150, [int]$H = 34) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $Text; $b.Width = (S $W); $b.Height = (S $H)
    $b.FlatStyle = 'Flat'; $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(200, 200, 200)
    $b.BackColor = [Drawing.Color]::White; $b.Cursor = 'Hand'
    return $b
}

function Set-Status([string]$Text, [bool]$Warn = $false) {
    $script:UI.Status.Text = $Text
    if ($Warn) { $script:UI.Status.ForeColor = [Drawing.Color]::FromArgb(183, 28, 28) } else { $script:UI.Status.ForeColor = [Drawing.Color]::FromArgb(60, 60, 60) }
}

function Set-BtnLook($Btn, $Accent) {
    if ($Btn.Enabled) { $Btn.BackColor = $Accent; $Btn.ForeColor = [Drawing.Color]::Black }
    else { $Btn.BackColor = [Drawing.Color]::FromArgb(236, 236, 234); $Btn.ForeColor = [Drawing.Color]::FromArgb(160, 160, 160) }
}

function Get-SelectedItems { return @($script:UI.List.SelectedItems | ForEach-Object { $_.Tag }) }

function Get-ProcMemMB($It) {
    if ($It.Extra -match '内存合计MB=([\d\.]+)') { return [double]$Matches[1] }
    return 0.0
}
function Get-ProcMemText($It) {
    $mb = Get-ProcMemMB $It
    if ($mb -ge 1024) { return ('{0:N2} GB' -f ($mb / 1024.0)) }
    return ('{0:N1} MB' -f $mb)
}
function Get-ProcCountText($It) {
    if ($It.Location -match '实例数=(\d+)') { return ($Matches[1] + ' 个') }
    return '1 个'
}

function Get-TabItems([string]$Tab = '') {
    if (-not $script:Data) { return @() }
    if (-not $Tab) { $Tab = $script:UI.ActiveTab }
    if ($Tab -eq 'proc') { return @($script:Data.Items | Where-Object { $_.Category -eq '进程(快照)' }) }
    return @($script:Data.Items | Where-Object { $_.Category -ne '进程(快照)' })
}

function Get-FilteredItems {
    $items = @(Get-TabItems)
    $lv = $script:UI.LevelFilter
    if ($lv -ne '全部') { $items = @($items | Where-Object { $_.Level -eq $lv }) }
    if ($script:UI.ActiveTab -eq 'startup') {
        $cg = $script:UI.CatCombo.SelectedItem
        $map = @{ '开机自启' = 'startup'; '定时 / 登录任务' = 'task'; '后台服务' = 'service'; '系统关键项' = 'sys' }
        if ($cg -and $map.ContainsKey([string]$cg)) { $g = $map[[string]$cg]; $items = @($items | Where-Object { (Get-CatGroup $_.Category) -eq $g }) }
        if ($script:UI.OnlyEnabled.Checked) { $items = @($items | Where-Object { $_.Enabled }) }
    }
    $q = $script:UI.Search.Text.Trim()
    if ($q) {
        $items = @($items | Where-Object { ("{0} {1} {2} {3} {4}" -f $_.Name, $_.Company, $_.ExePath, $_.Reason, $_.Extra) -like "*$q*" })
    }
    return $items
}

function Set-ActiveTab([string]$Tab) {
    $script:UI.ActiveTab = $Tab
    $isProc = ($Tab -eq 'proc')
    $script:UI.SuppressRefresh = $true
    try {
        $script:UI.TabStartup.Checked = (-not $isProc)
        $script:UI.TabProc.Checked = $isProc
        $script:UI.TabStartup.Font = $(if (-not $isProc) { $script:UI.FontTabActive } else { $script:UI.Font })
        $script:UI.TabProc.Font = $(if ($isProc) { $script:UI.FontTabActive } else { $script:UI.Font })
        $script:UI.TabStartup.ForeColor = $(if (-not $isProc) { [Drawing.Color]::FromArgb(24, 90, 188) } else { [Drawing.Color]::FromArgb(90, 90, 90) })
        $script:UI.TabProc.ForeColor = $(if ($isProc) { [Drawing.Color]::FromArgb(24, 90, 188) } else { [Drawing.Color]::FromArgb(90, 90, 90) })
        $script:UI.TabHint.Text = $(if ($isProc) { '按内存从高到低查看此刻在跑的程序，认人防误杀（只读，不结束进程）' } else { '管理开机自启、计划任务与后台服务，可直接禁用并随时恢复' })
        $script:UI.CatCombo.Visible = (-not $isProc)
        $script:UI.OnlyEnabled.Visible = (-not $isProc)
        $script:UI.BtnBatch.Enabled = (-not $isProc)
        Set-BtnLook $script:UI.BtnBatch ([Drawing.Color]::FromArgb(232, 245, 233))
        $script:UI.LevelFilter = '全部'
        $script:UI.ChipAll.Checked = $true
        $cols = $script:UI.List.Columns
        if ($isProc) {
            $cols[1].Text = '进程名'; $cols[2].Text = '内存占用'; $cols[3].Text = '实例数'
        } else {
            $cols[1].Text = '名称'; $cols[2].Text = '类型'; $cols[3].Text = '状态'
        }
    } finally {
        $script:UI.SuppressRefresh = $false
    }
    if ($script:Data) { Update-List }
}

function Update-List {
    $lvw = $script:UI.List
    $lvw.BeginUpdate()
    $lvw.Items.Clear()
    $groups = @{}
    foreach ($lv in @('绿', '黄', '红')) { $groups[$lv] = $lvw.Groups | Where-Object { $_.Name -eq $lv } }
    $filtered = @(Get-FilteredItems)
    $isProc = ($script:UI.ActiveTab -eq 'proc')
    if ($isProc) {
        $sorted = $filtered | Sort-Object @{ Expression = { Get-ProcMemMB $_ }; Descending = $true }, Name
    } else {
        $order = @{ 'startup' = 1; 'task' = 2; 'service' = 3; 'sys' = 4 }
        $sorted = $filtered | Sort-Object @{ Expression = { $order[(Get-CatGroup $_.Category)] } }, Name
    }
    foreach ($it in $sorted) {
        $row = New-Object Windows.Forms.ListViewItem(('● ' + $script:LevelName[$it.Level]))
        [void]$row.SubItems.Add((Get-DisplayName $it))
        if ($isProc) {
            [void]$row.SubItems.Add((Get-ProcMemText $it))
            [void]$row.SubItems.Add((Get-ProcCountText $it))
        } else {
            [void]$row.SubItems.Add((Get-CatLabel $it.Category))
            [void]$row.SubItems.Add((Get-StateLabel $it))
        }
        [void]$row.SubItems.Add([string]$it.Company)
        [void]$row.SubItems.Add([string]$it.Reason)
        $row.Tag = $it
        $row.BackColor = $script:LevelColor[$it.Level]
        $row.ForeColor = $script:LevelAccent[$it.Level]
        if (-not $isProc -and ($it.Category -ne '登录关键项') -and ($it.Level -ne '红') -and -not $it.Enabled -and -not ($it.Category -eq '服务' -and $it.Location -match '状态=Running')) { $row.ForeColor = [Drawing.Color]::Gray; $row.Font = $script:UI.FontStrike }
        $row.Group = $groups[$it.Level]
        [void]$lvw.Items.Add($row)
    }
    foreach ($lv in @('绿', '黄', '红')) {
        $n = @($filtered | Where-Object { $_.Level -eq $lv }).Count
        $groups[$lv].Header = ('【{0}】　{1}　（{2} 项）' -f $lv, $script:LevelName[$lv], $n)
    }
    $lvw.EndUpdate()
    Update-Chips
    Update-Detail
}

function Update-Chips {
    $stAll = @(Get-TabItems 'startup')
    $prAll = @(Get-TabItems 'proc')
    $script:UI.TabStartup.Text = ('开机自启与常驻 · {0} 项' -f $stAll.Count)
    $script:UI.TabProc.Text = ('当前运行进程 · {0} 项' -f $prAll.Count)
    $cur = @(Get-TabItems)
    $script:UI.ChipAll.Text = ('全部 {0}' -f $cur.Count)
    $script:UI.ChipG.Text = ('可先关闭 {0}' -f @($cur | Where-Object Level -eq '绿').Count)
    $script:UI.ChipY.Text = ('先弄清用途 {0}' -f @($cur | Where-Object Level -eq '黄').Count)
    $script:UI.ChipR.Text = ('系统核心 {0}' -f @($cur | Where-Object Level -eq '红').Count)
}

function Add-Rich($Rtb, [string]$Text, [bool]$Bold = $false, $Color = $null, [float]$Size = 9.5) {
    $Rtb.SelectionStart = $Rtb.TextLength
    $style = 'Regular'; if ($Bold) { $style = 'Bold' }
    $Rtb.SelectionFont = New-Object Drawing.Font('Microsoft YaHei UI', $Size, [Drawing.FontStyle]$style)
    if ($Color) { $Rtb.SelectionColor = $Color } else { $Rtb.SelectionColor = [Drawing.Color]::FromArgb(40, 40, 40) }
    $Rtb.AppendText($Text)
}

function Update-ButtonLooks {
    Set-BtnLook $script:UI.BtnDisable ([Drawing.Color]::FromArgb(255, 224, 178))
    Set-BtnLook $script:UI.BtnEnable ([Drawing.Color]::FromArgb(200, 230, 201))
    Set-BtnLook $script:UI.BtnOpen ([Drawing.Color]::White)
}

function Update-Detail {
    Update-DetailCore
    Update-ButtonLooks
}

function Update-DetailCore {
    $r = $script:UI.Rich
    $r.Clear()
    $sel = @(Get-SelectedItems)
    $btnD = $script:UI.BtnDisable; $btnE = $script:UI.BtnEnable; $btnO = $script:UI.BtnOpen
    $btnD.Enabled = $false; $btnE.Enabled = $false; $btnO.Enabled = $false
    $btnD.Text = '禁用选中项'
    if ($sel.Count -eq 0) {
        if ($script:UI.ActiveTab -eq 'proc') {
            Add-Rich $r '点一行看进程详情' $true $null 11
            Add-Rich $r "`n`n这里按内存占用从高到低展示此刻正在运行的程序，帮你辨认陌生进程（例如 MoUsoCoreWorker）。`n面板不提供结束进程按钮；想让软件不再开机常驻，请切回「开机自启与常驻」标签页关闭。"
        } else {
            Add-Rich $r '点一行看详情' $true $null 11
            Add-Rich $r "`n`n绿色 = 可以先关闭观察；黄色 = 先弄清用途再决定；红色 = 系统核心，面板不提供操作。`n所有改动都能在「操作记录」里一键恢复。"
        }
        return
    }
    if ($sel.Count -gt 1) {
        $canD = @($sel | Where-Object { Test-CanDisable $_ }).Count
        $canE = @($sel | Where-Object { Test-CanEnable $_ }).Count
        Add-Rich $r ('已选 {0} 项' -f $sel.Count) $true $null 11
        Add-Rich $r ("`n`n其中 {0} 项可以禁用，{1} 项可以恢复启用。红色 / 正在运行的程序 / 系统关键项不会被操作。" -f $canD, $canE)
        $btnD.Enabled = ($canD -gt 0); $btnE.Enabled = ($canE -gt 0)
        if ($canD -gt 0) { $btnD.Text = ('禁用选中项（{0}）' -f $canD) }
        return
    }
    $it = $sel[0]
    Add-Rich $r (Get-DisplayName $it) $true $script:LevelAccent[$it.Level] 12
    Add-Rich $r ('　[{0}]' -f $script:LevelName[$it.Level]) $true $script:LevelAccent[$it.Level]
    Add-Rich $r ("`n`n它是什么：" ) $true
    Add-Rich $r ([string]$it.Reason)
    if ($it.Category -eq '进程(快照)') {
        Add-Rich $r ("`n内存 / 实例：" ) $true
        Add-Rich $r ('{0} · {1}' -f (Get-ProcMemText $it), (Get-ProcCountText $it))
    } else {
        Add-Rich $r ("`n类型 / 状态：" ) $true
        Add-Rich $r ('{0} / {1}' -f (Get-CatLabel $it.Category), (Get-StateLabel $it))
        if ($it.Extra) { Add-Rich $r ("`n附加信息：" ) $true; Add-Rich $r ([string]$it.Extra) }
    }
    Add-Rich $r ("`n程序位置：" ) $true
    Add-Rich $r ($(if ($it.ExePath) { [string]$it.ExePath } else { '（读不到）' }))
    $cmdRaw = [string]$it.Command
    $exeClean = ([string]$it.ExePath).Trim().Trim('"')
    $cmdClean = $cmdRaw.Trim().Trim('"')
    if ($cmdClean -and ($cmdClean -ine $exeClean)) {
        Add-Rich $r ("`n启动命令：" ) $true
        Add-Rich $r $cmdRaw
    }
    Add-Rich $r ("`n厂商 / 签名：" ) $true
    Add-Rich $r ('{0} · {1}' -f $(if ($it.Company) { $it.Company } else { '未知厂商' }), (Get-SigText ([string]$it.SigStatus)))
    if ((Test-Operable $it) -and -not (Test-IsAdmin) -and ((Test-NeedAdmin $it.OpKind $it.OpKey) -or ($it.OpKind -eq 'task' -and $it.OpKey -eq '\'))) {
        Add-Rich $r ("`n权限提示：") $true ([Drawing.Color]::FromArgb(176, 112, 0))
        Add-Rich $r '此项可能需要管理员权限；若无法操作，点右上角「以管理员身份重新打开」即可。' $false ([Drawing.Color]::FromArgb(176, 112, 0))
    }
    Add-Rich $r ("`n`n" + (Get-ConsequenceText $it)) $false ([Drawing.Color]::FromArgb(90, 90, 90))
    $btnD.Enabled = (Test-CanDisable $it)
    if ($it.OpKind -eq 'service') { $btnD.Text = '改为手动启动' } else { $btnD.Text = '禁用此项' }
    $btnE.Enabled = (Test-CanEnable $it)
    $btnO.Enabled = ($it.ExePath -and (Test-Path -LiteralPath $it.ExePath))
    $r.SelectionStart = 0; $r.ScrollToCaret()
}

function Confirm-Disable($Targets) {
    $yellow = @($Targets | Where-Object { $_.Level -eq '黄' })
    if ($yellow.Count -eq 0) { return $true }
    $names = ($yellow | Select-Object -First 8 | ForEach-Object { '  · ' + (Get-DisplayName $_) }) -join "`n"
    $msg = "下面 {0} 项是「黄色」：我们还没完全弄清它的用途。`n`n{1}`n`n确定要禁用吗？（可以在「操作记录」里恢复）" -f $yellow.Count, $names
    $r = [Windows.Forms.MessageBox]::Show($msg, '确认禁用黄色项目', 'YesNo', 'Warning', 'Button2')
    return ($r -eq 'Yes')
}

function Invoke-Batch($Targets, [bool]$Enable) {
    $ok = 0; $needAdm = 0; $fails = @()
    foreach ($t in $Targets) {
        $res = Invoke-ItemChange $t $Enable
        if ($res.Ok) { $ok++ }
        elseif ($res.PSObject.Properties['NeedAdmin'] -and $res.NeedAdmin) { $needAdm++ }
        else { $fails += $res.Message }
    }
    Update-List
    $verb = '禁用'; if ($Enable) { $verb = '恢复' }
    if ($fails.Count -eq 0 -and $needAdm -eq 0) {
        Set-Status ('{0}完成：成功 {1} 项。可在「操作记录」里恢复。' -f $verb, $ok)
    } elseif ($fails.Count -eq 0 -and $needAdm -gt 0) {
        if ($ok -gt 0) { Set-Status ('{0}完成：成功 {1} 项；另有 {2} 项需要管理员权限已跳过，点右上角「以管理员身份重新打开」可处理。' -f $verb, $ok, $needAdm) }
        else { Set-Status ('所选 {0} 项需要管理员权限，请点右上角「以管理员身份重新打开」后再操作。' -f $needAdm) }
    } else {
        Set-Status ('{0}：成功 {1} 项，失败 {2} 项。{3}' -f $verb, $ok, ($fails.Count + $needAdm), ($fails | Select-Object -First 1)) $true
    }
}

function Show-LogDialog {
    $d = New-Object Windows.Forms.Form
    $d.Text = '操作记录（可恢复）'; $d.Size = New-Object Drawing.Size((S 820), (S 460)); $d.StartPosition = 'CenterParent'
    $d.Font = $script:UI.Font; $d.BackColor = [Drawing.Color]::White
    if ($script:UI.Form -and $script:UI.Form.Icon) { $d.Icon = $script:UI.Form.Icon }
    $lv = New-Object Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.MultiSelect = $true; $lv.Dock = 'Fill'; $lv.HideSelection = $false
    foreach ($c in @(@('时间', 150), @('项目', 300), @('类型', 120), @('做了什么', 90), @('状态', 90))) { [void]$lv.Columns.Add($c[0], (S $c[1])) }
    $pnl = New-Object Windows.Forms.FlowLayoutPanel
    $pnl.Dock = 'Bottom'; $pnl.Height = (S 54); $pnl.Padding = New-Object Windows.Forms.Padding((S 8), (S 8), (S 8), (S 8))
    $bSel = New-Btn '恢复选中' 120; $bAll = New-Btn '全部恢复' 120; $bClose = New-Btn '关闭' 90
    $pnl.Controls.AddRange(@($bSel, $bAll, $bClose))
    $d.Controls.Add($lv); $d.Controls.Add($pnl)
    $fill = {
        $lv.Items.Clear()
        $recs = @(Read-ChangeLog)
        [array]::Reverse($recs)
        foreach ($r in $recs) {
            $row = New-Object Windows.Forms.ListViewItem(([string]$r.Time).Replace('T', ' '))
            [void]$row.SubItems.Add([string]$r.Display)
            [void]$row.SubItems.Add((Get-CatLabel ([string]$r.Category)))
            [void]$row.SubItems.Add([string]$r.Action)
            if ($r.Undone) { [void]$row.SubItems.Add('已恢复'); $row.ForeColor = [Drawing.Color]::Gray } else { [void]$row.SubItems.Add('生效中') }
            $row.Tag = $r
            [void]$lv.Items.Add($row)
        }
        if ($lv.Items.Count -eq 0) { [void]$lv.Items.Add('（还没有任何改动记录）') }
    }
    $undoMany = {
        param($recs)
        $ok = 0; $msg = ''
        foreach ($r in $recs) {
            $res = Invoke-Undo $r
            if ($res.Ok) {
                $ok++
                $id = Get-ItemIdentity $r.Kind $r.Key $r.Name
                foreach ($it in $script:Data.Items) {
                    if ((Get-ItemIdentity $it.OpKind $it.OpKey $it.OpName) -eq $id) { $it.Enabled = (Get-EnabledFromState $r.Kind $res.State) }
                }
            } else { $msg = $res.Message }
        }
        & $fill
        Update-List
        if ($msg) { Set-Status ('恢复 {0} 项；有失败：{1}' -f $ok, $msg) $true } else { Set-Status ('已恢复 {0} 项。' -f $ok) }
    }
    $bSel.Add_Click({
            $recs = @($lv.SelectedItems | Where-Object { $_.Tag -and -not $_.Tag.Undone } | ForEach-Object { $_.Tag })
            if ($recs.Count -gt 0) { & $undoMany $recs }
        }.GetNewClosure())
    $bAll.Add_Click({
            $recs = @(Read-ChangeLog | Where-Object { -not $_.Undone })
            [array]::Reverse($recs)
            if ($recs.Count -gt 0) { & $undoMany $recs }
        }.GetNewClosure())
    $bClose.Add_Click({ $d.Close() }.GetNewClosure())
    & $fill
    [void]$d.ShowDialog($script:UI.Form)
}

function Start-Scan {
    $script:UI.Overlay.Visible = $true
    $script:UI.Overlay.BringToFront()
    $script:UI.BtnRescan.Enabled = $false
    $ps = [powershell]::Create()
    [void]$ps.AddScript("& '" + $script:Engine + "' -NoOutput -NoRedact")
    $script:UI.ScanPs = $ps
    $script:UI.ScanAsync = $ps.BeginInvoke()
    $script:UI.Timer.Start()
}

function Complete-Scan {
    $script:UI.Timer.Stop()
    try {
        $res = $script:UI.ScanPs.EndInvoke($script:UI.ScanAsync)
        $data = @($res | Where-Object { $_.Items })[-1]
        if (-not $data) { throw '体检没有返回结果。' }
        Set-PanelData $data
    } catch {
        [void][Windows.Forms.MessageBox]::Show(('体检失败：' + $_.Exception.Message), '启动项体检', 'OK', 'Error')
    } finally {
        $script:UI.ScanPs.Dispose()
        $script:UI.Overlay.Visible = $false
        $script:UI.BtnRescan.Enabled = $true
    }
}

function Set-PanelData($Data) {
    $script:Data = $Data
    $script:UI.Overlay.Visible = $false
    $isAdm = Test-IsAdmin
    if ($isAdm) {
        $script:UI.Admin.Text = '当前：管理员权限（可操作全部非红色项）'
        $script:UI.BtnAdmin.Visible = $false
    } else {
        $script:UI.Admin.Text = '当前：普通权限（后台服务和部分启动项无法操作）'
        $script:UI.BtnAdmin.Visible = $true
    }
    Update-List
    $stAll = @(Get-TabItems 'startup')
    $prAll = @(Get-TabItems 'proc')
    $g = @($stAll | Where-Object Level -eq '绿').Count
    Set-Status ('体检完成：开机自启与常驻 {0} 项（可先关闭 {1} 项），当前运行进程 {2} 项。体检全程只读。' -f $stAll.Count, $g, $prAll.Count)
}

function New-PanelForm {
    $font = New-Object Drawing.Font('Microsoft YaHei UI', 9.5)
    $script:UI.Font = $font
    $script:UI.FontTabActive = New-Object Drawing.Font('Microsoft YaHei UI', 10, [Drawing.FontStyle]::Bold)
    $script:UI.FontStrike = New-Object Drawing.Font('Microsoft YaHei UI', 9.5, [Drawing.FontStyle]::Strikeout)
    $script:UI.ActiveTab = 'startup'
    $script:UI.SuppressRefresh = $false
    $F = New-Object Windows.Forms.Form
    $F.Text = '启动项体检面板 · 小克'
    $F.Size = New-Object Drawing.Size((S 1220), (S 840)); $F.MinimumSize = New-Object Drawing.Size((S 1020), (S 640))
    $F.StartPosition = 'CenterScreen'; $F.Font = $font; $F.BackColor = [Drawing.Color]::FromArgb(247, 247, 245)
    $icoPath = Join-Path $script:Here 'app.ico'
    Set-FormCustomIcon $F $icoPath
    $script:UI.Form = $F

    # --- 列表 ---
    $lv = New-Object Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.MultiSelect = $true; $lv.HideSelection = $false
    $lv.ShowGroups = $true; $lv.Dock = 'Fill'; $lv.BorderStyle = 'None'; $lv.BackColor = [Drawing.Color]::White
    foreach ($c in @(@('级别', 125), @('名称', 250), @('类型', 145), @('状态', 100), @('厂商', 160), @('它是什么', 385))) { [void]$lv.Columns.Add($c[0], (S $c[1])) }
    foreach ($lvl in @('绿', '黄', '红')) { $g = New-Object Windows.Forms.ListViewGroup($lvl, $lvl); [void]$lv.Groups.Add($g) }
    $script:UI.List = $lv

    # --- 详情区 ---
    $pnlDetail = New-Object Windows.Forms.Panel
    $pnlDetail.Dock = 'Bottom'; $pnlDetail.Height = (S 255); $pnlDetail.BackColor = [Drawing.Color]::White; $pnlDetail.Padding = New-Object Windows.Forms.Padding((S 14), (S 10), (S 14), (S 10))
    $rich = New-Object Windows.Forms.RichTextBox
    $rich.ReadOnly = $true; $rich.BorderStyle = 'None'; $rich.Dock = 'Fill'; $rich.BackColor = [Drawing.Color]::White; $rich.TabStop = $false
    $pnlBtns = New-Object Windows.Forms.FlowLayoutPanel
    $pnlBtns.Dock = 'Right'; $pnlBtns.Width = (S 210); $pnlBtns.FlowDirection = 'TopDown'; $pnlBtns.WrapContents = $false; $pnlBtns.Padding = New-Object Windows.Forms.Padding((S 10), 0, 0, 0)
    $btnD = New-Btn '禁用此项' 190 40; $btnE = New-Btn '恢复启用' 190 40; $btnO = New-Btn '打开程序所在位置' 190 34
    $btnD.BackColor = [Drawing.Color]::FromArgb(255, 243, 224)
    $btnD.Margin = New-Object Windows.Forms.Padding(0, 0, 0, (S 8)); $btnE.Margin = $btnD.Margin
    $pnlBtns.Controls.AddRange(@($btnD, $btnE, $btnO))
    $pnlDetail.Controls.Add($rich); $pnlDetail.Controls.Add($pnlBtns)
    $script:UI.Rich = $rich; $script:UI.BtnDisable = $btnD; $script:UI.BtnEnable = $btnE; $script:UI.BtnOpen = $btnO

    # --- 底部工具条 ---
    $pnlBottom = New-Object Windows.Forms.Panel
    $pnlBottom.Dock = 'Bottom'; $pnlBottom.Height = (S 58); $pnlBottom.BackColor = [Drawing.Color]::FromArgb(238, 238, 234)
    $flow = New-Object Windows.Forms.FlowLayoutPanel
    $flow.Dock = 'Left'; $flow.Width = (S 755); $flow.WrapContents = $false; $flow.Padding = New-Object Windows.Forms.Padding((S 10), (S 10), 0, 0)
    $bBatch = New-Btn '一键禁用全部绿色项' 165; $bAi = New-Btn '复制给 AI 分析' 135; $bLog = New-Btn '操作记录 / 恢复' 135; $bRestore = New-Btn '系统还原点' 105; $script:UI.BtnRescan = New-Btn '重新体检' 95
    $bBatch.BackColor = [Drawing.Color]::FromArgb(232, 245, 233)
    $script:UI.BtnBatch = $bBatch
    $flow.Controls.AddRange(@($bBatch, $bAi, $bLog, $bRestore, $script:UI.BtnRescan))
    $status = New-Object Windows.Forms.Label
    $status.Dock = 'Fill'; $status.TextAlign = 'MiddleLeft'; $status.Padding = New-Object Windows.Forms.Padding((S 8), 0, (S 10), 0); $status.AutoEllipsis = $true
    $pnlBottom.Controls.Add($status); $pnlBottom.Controls.Add($flow)
    $script:UI.Status = $status

    # --- 筛选条 ---
    $pnlFilter = New-Object Windows.Forms.FlowLayoutPanel
    $pnlFilter.Dock = 'Top'; $pnlFilter.Height = (S 50); $pnlFilter.Padding = New-Object Windows.Forms.Padding((S 14), (S 9), 0, 0); $pnlFilter.BackColor = [Drawing.Color]::FromArgb(247, 247, 245)
    function New-Chip([string]$Text, [string]$Tag, $Accent) {
        $r = New-Object Windows.Forms.RadioButton
        $r.Appearance = 'Button'; $r.FlatStyle = 'Flat'; $r.Text = $Text; $r.Tag = $Tag; $r.AutoSize = $false; $r.Width = (S 130); $r.Height = (S 32); $r.TextAlign = 'MiddleCenter'
        $r.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(205, 205, 200); $r.FlatAppearance.CheckedBackColor = $Accent; $r.BackColor = [Drawing.Color]::White; $r.Cursor = 'Hand'
        return $r
    }
    $chipAll = New-Chip '全部' '全部' ([Drawing.Color]::FromArgb(224, 224, 220))
    $chipG = New-Chip '可先关闭' '绿' ([Drawing.Color]::FromArgb(200, 230, 201))
    $chipY = New-Chip '先弄清用途' '黄' ([Drawing.Color]::FromArgb(255, 236, 179))
    $chipR = New-Chip '系统核心' '红' ([Drawing.Color]::FromArgb(255, 205, 210))
    $chipAll.Checked = $true; $script:UI.LevelFilter = '全部'
    $script:UI.ChipAll = $chipAll; $script:UI.ChipG = $chipG; $script:UI.ChipY = $chipY; $script:UI.ChipR = $chipR
    $cat = New-Object Windows.Forms.ComboBox
    $cat.DropDownStyle = 'DropDownList'; $cat.Width = (S 150); $cat.Margin = New-Object Windows.Forms.Padding((S 16), (S 4), 0, 0)
    [void]$cat.Items.AddRange(@('全部类型', '开机自启', '定时 / 登录任务', '后台服务', '系统关键项')); $cat.SelectedIndex = 0
    $search = New-Object Windows.Forms.TextBox
    $search.Width = (S 200); $search.Margin = New-Object Windows.Forms.Padding((S 10), (S 5), 0, 0)
    $lblS = New-Object Windows.Forms.Label; $lblS.Text = '搜索：'; $lblS.AutoSize = $true; $lblS.Margin = New-Object Windows.Forms.Padding((S 12), (S 8), 0, 0)
    $onlyEn = New-Object Windows.Forms.CheckBox
    $onlyEn.Text = '只看已启用'; $onlyEn.AutoSize = $true; $onlyEn.Margin = New-Object Windows.Forms.Padding((S 14), (S 7), 0, 0)
    $pnlFilter.Controls.AddRange(@($chipAll, $chipG, $chipY, $chipR, $cat, $lblS, $search, $onlyEn))
    $script:UI.CatCombo = $cat; $script:UI.Search = $search; $script:UI.OnlyEnabled = $onlyEn

    # --- 双标签切换栏（开机自启 vs 当前运行进程） ---
    $pnlTabs = New-Object Windows.Forms.FlowLayoutPanel
    $pnlTabs.Dock = 'Top'; $pnlTabs.Height = (S 46); $pnlTabs.Padding = New-Object Windows.Forms.Padding((S 14), (S 6), (S 14), 0); $pnlTabs.BackColor = [Drawing.Color]::FromArgb(236, 236, 232)
    function New-TabBtn([string]$Text, [string]$Tag) {
        $r = New-Object Windows.Forms.RadioButton
        $r.Appearance = 'Button'; $r.FlatStyle = 'Flat'; $r.Text = $Text; $r.Tag = $Tag; $r.AutoSize = $false; $r.Width = (S 235); $r.Height = (S 36); $r.TextAlign = 'MiddleCenter'
        $r.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(205, 205, 200); $r.FlatAppearance.CheckedBackColor = [Drawing.Color]::White
        $r.BackColor = [Drawing.Color]::FromArgb(228, 228, 223); $r.Cursor = 'Hand'; $r.Margin = New-Object Windows.Forms.Padding(0, 0, (S 8), 0)
        return $r
    }
    $tabStartup = New-TabBtn '开机自启与常驻' 'startup'
    $tabProc = New-TabBtn '当前运行进程' 'proc'
    $tabStartup.Checked = $true; $tabStartup.Font = $script:UI.FontTabActive; $tabStartup.ForeColor = [Drawing.Color]::FromArgb(24, 90, 188)
    $tabHint = New-Object Windows.Forms.Label
    $tabHint.Text = '管理开机自启、计划任务与后台服务，可直接禁用并随时恢复'; $tabHint.AutoSize = $true; $tabHint.ForeColor = [Drawing.Color]::FromArgb(100, 100, 100); $tabHint.Margin = New-Object Windows.Forms.Padding((S 12), (S 9), 0, 0)
    $pnlTabs.Controls.AddRange(@($tabStartup, $tabProc, $tabHint))
    $script:UI.TabStartup = $tabStartup; $script:UI.TabProc = $tabProc; $script:UI.TabHint = $tabHint

    # --- 顶部标题 ---
    $pnlTop = New-Object Windows.Forms.Panel
    $pnlTop.Dock = 'Top'; $pnlTop.Height = (S 82); $pnlTop.BackColor = [Drawing.Color]::White
    $pnlTopRight = New-Object Windows.Forms.Panel
    $pnlTopRight.Dock = 'Right'; $pnlTopRight.Width = (S 380); $pnlTopRight.BackColor = [Drawing.Color]::White
    $title = New-Object Windows.Forms.Label
    $title.Text = '开机自启与后台体检'; $title.Font = New-Object Drawing.Font('Microsoft YaHei UI', 17, [Drawing.FontStyle]::Bold); $title.AutoSize = $true; $title.Location = New-Object Drawing.Point((S 16), (S 10))
    $sub = New-Object Windows.Forms.Label
    $sub.Text = '体检全程只读。只有你点按钮才会改动，而且只做可恢复的事：不删除、不卸载。'; $sub.ForeColor = [Drawing.Color]::FromArgb(110, 110, 110); $sub.AutoSize = $true; $sub.Location = New-Object Drawing.Point((S 18), (S 48))
    $adm = New-Object Windows.Forms.Label
    $adm.AutoSize = $false; $adm.Width = (S 364); $adm.Height = (S 24); $adm.Location = New-Object Drawing.Point(0, (S 10)); $adm.TextAlign = 'MiddleRight'; $adm.ForeColor = [Drawing.Color]::FromArgb(110, 110, 110)
    $btnAdm = New-Btn '以管理员身份重新打开' 195 32
    $btnAdm.Location = New-Object Drawing.Point((S 169), (S 38)); $btnAdm.BackColor = [Drawing.Color]::FromArgb(232, 240, 254); $btnAdm.Visible = $false
    $pnlTopRight.Controls.AddRange(@($adm, $btnAdm))
    $pnlTop.Controls.AddRange(@($title, $sub, $pnlTopRight))
    $script:UI.Admin = $adm; $script:UI.BtnAdmin = $btnAdm

    # --- 体检中遮罩 ---
    $ov = New-Object Windows.Forms.Panel
    $ov.BackColor = [Drawing.Color]::FromArgb(250, 250, 248); $ov.Dock = 'Fill'
    $ovT = New-Object Windows.Forms.Label
    $ovT.Text = '正在体检，通常只要十来秒……'; $ovT.Font = New-Object Drawing.Font('Microsoft YaHei UI', 13); $ovT.AutoSize = $true; $ovT.Location = New-Object Drawing.Point((S 60), (S 70))
    $ovS = New-Object Windows.Forms.Label
    $ovS.Text = '只读取，不会改动任何东西。'; $ovS.ForeColor = [Drawing.Color]::Gray; $ovS.AutoSize = $true; $ovS.Location = New-Object Drawing.Point((S 62), (S 108))
    $pb = New-Object Windows.Forms.ProgressBar
    $pb.Style = 'Marquee'; $pb.Width = (S 360); $pb.Height = (S 14); $pb.Location = New-Object Drawing.Point((S 64), (S 145))
    $ov.Controls.AddRange(@($ovT, $ovS, $pb))
    $script:UI.Overlay = $ov

    # 注意添加顺序：先 Fill，再 Bottom（里层先），再 Top（里层先）
    $F.Controls.Add($lv)
    $F.Controls.Add($pnlDetail)
    $F.Controls.Add($pnlBottom)
    $F.Controls.Add($pnlFilter)
    $F.Controls.Add($pnlTabs)
    $F.Controls.Add($pnlTop)
    $lv.Controls.Add($ov)

    $script:UI.Timer = New-Object Windows.Forms.Timer
    $script:UI.Timer.Interval = 400

    # --- 事件 ---
    $script:UI.Timer.Add_Tick({ if ($script:UI.ScanAsync.IsCompleted) { Complete-Scan } })
    $tabStartup.Add_CheckedChanged({ param($s, $e) if ($s.Checked -and -not $script:UI.SuppressRefresh) { Set-ActiveTab 'startup' } })
    $tabProc.Add_CheckedChanged({ param($s, $e) if ($s.Checked -and -not $script:UI.SuppressRefresh) { Set-ActiveTab 'proc' } })
    foreach ($c in @($chipAll, $chipG, $chipY, $chipR)) {
        $c.Add_CheckedChanged({ param($s, $e) if ($s.Checked -and -not $script:UI.SuppressRefresh -and $script:Data) { $script:UI.LevelFilter = [string]$s.Tag; Update-List } })
    }
    $cat.Add_SelectedIndexChanged({ if (-not $script:UI.SuppressRefresh -and $script:Data) { Update-List } })
    $search.Add_TextChanged({ if (-not $script:UI.SuppressRefresh -and $script:Data) { Update-List } })
    $onlyEn.Add_CheckedChanged({ if (-not $script:UI.SuppressRefresh -and $script:Data) { Update-List } })
    $lv.Add_SelectedIndexChanged({ Update-Detail })
    $lv.Add_Resize({ try { $l = $script:UI.List; $l.Columns[5].Width = [Math]::Max((S 260), $l.ClientSize.Width - (S 805)) } catch {} })

    $btnD.Add_Click({
            $sel = @(Get-SelectedItems | Where-Object { Test-CanDisable $_ })
            if ($sel.Count -eq 0) { return }
            if (-not (Confirm-Disable $sel)) { return }
            Invoke-Batch $sel $false
        })
    $btnE.Add_Click({
            $sel = @(Get-SelectedItems | Where-Object { Test-CanEnable $_ })
            if ($sel.Count -eq 0) { return }
            Invoke-Batch $sel $true
        })
    $btnO.Add_Click({
            $it = @(Get-SelectedItems)[0]
            if ($it -and $it.ExePath -and (Test-Path -LiteralPath $it.ExePath)) { Start-Process -FilePath explorer.exe -ArgumentList ('/select,"' + $it.ExePath + '"') }
        })
    $bBatch.Add_Click({
            $targets = @($script:Data.Items | Where-Object { $_.Level -eq '绿' -and (Test-CanDisable $_) })
            $adm2 = Test-IsAdmin
            $skip = @($targets | Where-Object { (Test-NeedAdmin $_.OpKind $_.OpKey) -and -not $adm2 })
            $targets = @($targets | Where-Object { $skip -notcontains $_ })
            if ($targets.Count -eq 0) { Set-Status '没有可以一键禁用的绿色项（可能都已处理，或需要管理员权限）。' $true; return }
            $names = ($targets | Select-Object -First 12 | ForEach-Object { '  · ' + (Get-DisplayName $_) }) -join "`n"
            if ($targets.Count -gt 12) { $names += "`n  ……还有 {0} 项" -f ($targets.Count - 12) }
            $extra = ''
            if ($skip.Count -gt 0) { $extra = "`n`n另有 {0} 项需要管理员权限，本次会跳过。" -f $skip.Count }
            $msg = "将禁用下面 {0} 项绿色项目（只是关闭开机自启，不删除，可在「操作记录」里恢复）：`n`n{1}{2}`n`n继续吗？" -f $targets.Count, $names, $extra
            if ([Windows.Forms.MessageBox]::Show($msg, '一键禁用绿色项', 'YesNo', 'Question') -eq 'Yes') { Invoke-Batch $targets $false }
        })
    $bAi.Add_Click({
            if (-not $script:Data) { return }
            [Windows.Forms.Clipboard]::SetText((Build-AiText))
            Set-Status '已复制（已脱敏，不含系统核心项）。直接粘贴给任意 AI 助手即可。'
        })
    $bLog.Add_Click({ Show-LogDialog })
    $bRestore.Add_Click({
            try {
                Start-Process -FilePath 'SystemPropertiesProtection.exe'
                Set-Status '已打开 Windows「系统保护」窗口，可点「创建」先留一个系统还原点。'
            } catch { Set-Status '无法打开系统还原点设置，请在开始菜单搜索「创建还原点」。' $true }
        })
    $script:UI.BtnRescan.Add_Click({ Start-Scan })
    $btnAdm.Add_Click({
            try {
                $self = Join-Path $script:Here 'Startup-Panel.ps1'
                Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList ('-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $self + '"')
                $script:UI.Form.Close()
            } catch { Set-Status '没有获得管理员权限（可能点了“否”），仍是普通权限。' $true }
        })
    $F.Add_FormClosed({ $script:UI.Timer.Stop() })
    return $F
}

function Start-Panel {
    $form = New-PanelForm
    $form.Add_Shown({ Start-Scan })
    [void]$form.ShowDialog()
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Start-Panel }
    catch { [void][Windows.Forms.MessageBox]::Show(('面板启动失败：' + $_.Exception.Message), '启动项体检面板', 'OK', 'Error') }
}
