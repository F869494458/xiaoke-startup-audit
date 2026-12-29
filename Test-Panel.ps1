<#
.SYNOPSIS
    Startup-Panel.ps1 的自动化测试（需要在 STA 模式下运行：powershell -STA -File Test-Panel.ps1）
.NOTES
    会临时创建 / 删除 带 HajimiPanelTest 前缀的测试项（HKCU 启动批准值、\HajimiPanelTest\ 计划任务），
    不触碰任何真实启动项；结束后对比真实系统状态快照，确认完全一致。
#>
[CmdletBinding()]
param()
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$panel = Join-Path $here 'Startup-Panel.ps1'
$engine = Join-Path $here 'Audit-Startup.ps1'
$results = New-Object System.Collections.Generic.List[object]
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $results.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    Write-Host ("[{0}] {1} {2}" -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Name, $Detail) -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}
function Skip([string]$Name, [string]$Why) { Write-Host "[SKIP] $Name $Why" -ForegroundColor DarkYellow }

Write-Host "`n=== A. 静态检查 ===" -ForegroundColor Cyan
$tok = $null; $perr = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($panel, [ref]$tok, [ref]$perr)
Check 'A1 语法无错误' ($perr.Count -eq 0)
$b = [IO.File]::ReadAllBytes($panel)
Check 'A2 UTF-8 BOM' ($b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
$mut = @('Set-ItemProperty', 'Remove-ItemProperty', 'New-Item', 'Enable-ScheduledTask', 'Disable-ScheduledTask', 'sc.exe')
$cmdAsts = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)
$outside = @()
foreach ($c in $cmdAsts) {
    $nm = $c.GetCommandName()
    if ($nm -in $mut) {
        $p = $c.Parent; while ($p -and $p -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $p = $p.Parent }
        if (-not $p -or $p.Name -ne 'Set-State') { $outside += "$nm@" + $c.Extent.StartLineNumber }
    }
}
Check 'A3 所有“改系统”的命令只出现在 Set-State 函数内' ($outside.Count -eq 0) ($outside -join ',')
$forbid = @('Remove-Item', 'Stop-Process', 'Stop-Service', 'Set-Service', 'Unregister-ScheduledTask', 'Uninstall-Package', 'Remove-Service', 'taskkill', 'reg.exe', 'reg', 'sc', 'Restart-Computer', 'Stop-Computer', 'Invoke-Expression', 'iex')
$hit = @($cmdAsts | Where-Object { $_.GetCommandName() -in $forbid } | ForEach-Object { $_.GetCommandName() })
Check 'A4 不含删除 / 停止 / 卸载 / 重启 类命令' ($hit.Count -eq 0) ($hit -join ',')
$setStateText = ($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-State' }, $true))[0].Extent.Text
Check 'A5 服务只会被改成 auto/delayed-auto/demand/disabled（不含 stop/delete）' ($setStateText -match 'demand' -and $setStateText -match 'sc\.exe config' -and $setStateText -notmatch 'sc\.exe\s+(delete|stop|start|create)')

# 真实系统状态快照（用来证明测试没有碰真实项）
function Get-StateSnapshot {
    $cv = 'Software\Microsoft\Windows\CurrentVersion'
    $keys = @("HKCU:\$cv\Run", "HKCU:\$cv\RunOnce", "HKLM:\$cv\Run", "HKLM:\SOFTWARE\WOW6432Node\$cv\Run",
        "HKCU:\$cv\Explorer\StartupApproved\Run", "HKLM:\$cv\Explorer\StartupApproved\Run", "HKLM:\$cv\Explorer\StartupApproved\Run32",
        "HKCU:\$cv\Explorer\StartupApproved\StartupFolder", "HKLM:\$cv\Explorer\StartupApproved\StartupFolder")
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in $keys) {
        [void]$sb.AppendLine("## $k")
        if (Test-Path -LiteralPath $k) {
            $it = Get-Item -LiteralPath $k
            foreach ($n in ($it.GetValueNames() | Sort-Object)) {
                $v = $it.GetValue($n); if ($v -is [byte[]]) { $v = ($v | ForEach-Object { $_.ToString('x2') }) -join '' }
                [void]$sb.AppendLine("$n=$v")
            }
        }
    }
    [void]$sb.AppendLine('## tasks')
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\HajimiPanelTest*' } | Sort-Object TaskPath, TaskName | ForEach-Object { [void]$sb.AppendLine($_.TaskPath + $_.TaskName + '|' + ($_.State -eq 'Disabled')) }
    [void]$sb.AppendLine('## services')
    Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object { [void]$sb.AppendLine($_.Name + '|' + $_.StartMode) }
    $sha = [Security.Cryptography.SHA256]::Create()
    return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-', '')
}
$snapBefore = Get-StateSnapshot

. $panel
$tmpLog = Join-Path $env:TEMP ('panel-test-log-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.json')
$script:LogFile = $tmpLog
$cv = 'Software\Microsoft\Windows\CurrentVersion'
$apprKey = "HKCU:\$cv\Explorer\StartupApproved\Run"
function New-FakeItem($Name, $Kind, $Key, $OpName, $Level = '绿', $Enabled = $true, $Cat = '注册表启动项') {
    [pscustomobject]@{ Category = $Cat; Name = $Name; Location = ''; Enabled = $Enabled; Level = $Level; Reason = '测试项'; ExePath = ''; Company = 'Test'; Signer = ''; SigStatus = 'Valid'; Extra = ''; Command = ''; OpKind = $Kind; OpKey = $Key; OpName = $OpName }
}
$tn = 'HajimiPanelTest_' + [guid]::NewGuid().ToString('N').Substring(0, 6)

Write-Host "`n=== B. 操作逻辑（只用测试项） ===" -ForegroundColor Cyan
# B1 禁用 -> 恢复（原先不存在值）
$it1 = New-FakeItem $tn 'approved' $apprKey $tn
$r = Invoke-ItemChange $it1 $false
$st = Get-CurrentState 'approved' $apprKey $tn
Check 'B1 禁用：写入 12 字节且首字节为 03（与任务管理器一致）' ($r.Ok -and $st.Length -eq 24 -and $st.StartsWith('03')) ("state=" + $st.Substring(0, [Math]::Min(8, $st.Length)))
Check 'B1 内存状态同步为已禁用' (-not $it1.Enabled)
Check 'B1 引擎的解码规则也认为它是禁用' ((Get-EnabledFromState 'approved' $st) -eq $false)
$r = Invoke-ItemChange $it1 $true
Check 'B1 恢复：值被移除，回到“原本没有”的状态' ($r.Ok -and (Get-CurrentState 'approved' $apprKey $tn) -eq '' -and $it1.Enabled)
Check 'B1 操作记录：1 条且已标记恢复' (@(Read-ChangeLog).Count -eq 1 -and @(Read-ChangeLog | Where-Object { $_.Undone }).Count -eq 1)

# B2 原值被精确恢复
$tn2 = $tn + '_b'
$orig = [byte[]](6, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)
Set-ItemProperty -LiteralPath $apprKey -Name $tn2 -Value $orig -Type Binary
$it2 = New-FakeItem $tn2 'approved' $apprKey $tn2
[void](Invoke-ItemChange $it2 $false)
$mid = Get-CurrentState 'approved' $apprKey $tn2
[void](Invoke-ItemChange $it2 $true)
$end = Get-CurrentState 'approved' $apprKey $tn2
Check 'B2 禁用后字节确实变化，恢复后与原始字节逐字节一致' ($mid -ne (ConvertTo-Hex $orig) -and $end -eq (ConvertTo-Hex $orig)) ("原=" + (ConvertTo-Hex $orig) + " 恢复=" + $end)

# B3 原本是禁用的项：直接“启用”（没有记录）
$tn3 = $tn + '_c'
Set-ItemProperty -LiteralPath $apprKey -Name $tn3 -Value ([byte[]](3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) -Type Binary
$it3 = New-FakeItem $tn3 'approved' $apprKey $tn3 '绿' $false
Check 'B3 原本禁用的项允许“恢复启用”' (Test-CanEnable $it3)
$r = Invoke-ItemChange $it3 $true
Check 'B3 启用后首字节为 02，内存状态为已启用' ($r.Ok -and (Get-CurrentState 'approved' $apprKey $tn3).StartsWith('02') -and $it3.Enabled)

# B4 连续两次禁用再“全部恢复”（逆序）
$it4a = New-FakeItem ($tn + '_d1') 'approved' $apprKey ($tn + '_d1')
$it4b = New-FakeItem ($tn + '_d2') 'approved' $apprKey ($tn + '_d2')
[void](Invoke-ItemChange $it4a $false); [void](Invoke-ItemChange $it4b $false)
$active = @(Read-ChangeLog | Where-Object { -not $_.Undone -and $_.Name -like ($tn + '_d*') })
Check 'B4 两次禁用后有 2 条“生效中”记录' ($active.Count -eq 2)
[array]::Reverse($active); foreach ($rec in $active) { [void](Invoke-Undo $rec) }
Check 'B4 全部恢复后两项均回到原状（值已不存在）' ((Get-CurrentState 'approved' $apprKey ($tn + '_d1')) -eq '' -and (Get-CurrentState 'approved' $apprKey ($tn + '_d2')) -eq '')

# B5 计划任务
$taskPath = '\HajimiPanelTest\'
$taskName = $tn + '_task'
$registered = $false
try {
    $act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
    $trg = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddYears(1))
    Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $act -Trigger $trg -ErrorAction Stop | Out-Null
    $registered = $true
} catch { }
if ($registered) {
    $it5 = New-FakeItem ($taskPath + $taskName) 'task' $taskPath $taskName '绿' $true '计划任务'
    $r = Invoke-ItemChange $it5 $false
    Check 'B5 计划任务：禁用成功且系统中确为 Disabled' ($r.Ok -and (Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName).State -eq 'Disabled' -and -not $it5.Enabled)
    $r = Invoke-ItemChange $it5 $true
    Check 'B5 计划任务：恢复后不再是 Disabled' ($r.Ok -and (Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName).State -ne 'Disabled' -and $it5.Enabled)
    Unregister-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
} else { Skip 'B5 计划任务' '无法创建测试任务（权限不足）' }

# B6 服务：普通权限必须拒绝并给出友好提示；只读取状态
$sp = Get-CurrentState 'service' '' 'Spooler'
Check 'B6 能读取服务当前启动类型（只读）' ($sp -in @('Auto', 'Auto-Delayed', 'Manual', 'Disabled')) ("Spooler=$sp")
if (-not (Test-IsAdmin)) {
    $fake = New-FakeItem 'Spooler' 'service' 'Auto' 'Spooler' '绿' $true '服务'
    $r = Invoke-ItemChange $fake $false
    Check 'B6 普通权限下改服务被拒绝，并提示管理员权限，且实际未改动' ((-not $r.Ok) -and $r.Message -match '管理员' -and (Get-CurrentState 'service' '' 'Spooler') -eq $sp)
} else { Skip 'B6 普通权限拒绝服务修改' '当前已是管理员' }
$fakeHk = New-FakeItem 'x' 'approved' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' 'x'
if (-not (Test-IsAdmin)) {
    $r = Invoke-ItemChange $fakeHk $false
    Check 'B6 普通权限下改 HKLM 启动项被拒绝' ((-not $r.Ok) -and $r.Message -match '管理员')
}
Check 'B6 错误文案转换（拒绝访问 → 管理员提示）' ((Get-FriendlyError '拒绝访问。') -match '管理员')

# B7 红色 / 进程 / 一次性项的保护
Check 'B7 红色项不可操作' (-not (Test-Operable (New-FakeItem 'r' 'approved' $apprKey 'r' '红')))
Check 'B7 进程快照不可操作' (-not (Test-Operable (New-FakeItem 'p' 'none' '' '' '黄' $true '进程(快照)')))
Check 'B7 一次性启动项(OpKind none)不可操作' (-not (Test-Operable (New-FakeItem 'o' 'none' '' 'o')))
Check 'B7 服务：从未被面板改动过的手动服务不提供“恢复启用”' (-not (Test-CanEnable (New-FakeItem 'svc' 'service' 'Manual' 'svc_not_exist' '绿' $false '服务')))
Check 'B7 黄色项可操作（但界面会二次确认）' (Test-Operable (New-FakeItem 'y' 'approved' $apprKey 'y' '黄'))

# B8 复制给 AI：脱敏 + 不含红色
Write-Host "`n=== B2. 真实体检数据：复制给 AI 的文本 ===" -ForegroundColor Cyan
$data = & $engine -NoOutput -NoRedact | Select-Object -Last 1
$script:Data = $data
$ai = Build-AiText
Check 'B8 AI 文本含提示词与表头' ($ai -match '谨慎的 Windows 运维顾问' -and $ai -match '\| 级别 \| 类型 \|')
Check 'B8 AI 文本不含原始用户目录' ($ai.IndexOf($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase) -lt 0)
$redNames = @($data.Items | Where-Object { $_.Level -eq '红' -and $_.Category -ne '进程(快照)' } | ForEach-Object { $_.Name })
$leak = @($redNames | Where-Object { $ai -match ('\| ' + [regex]::Escape($_) + ' \|') })
Check 'B8 AI 文本不含红色项' ($leak.Count -eq 0) ($leak -join ',')

Write-Host "`n=== C. 界面自动化（真实窗体） ===" -ForegroundColor Cyan
$extraItems = @(
    (New-FakeItem ($tn + '_ui') 'approved' $apprKey ($tn + '_ui') '绿' $true '注册表启动项'),
    (New-FakeItem ($tn + '_uiY') 'approved' $apprKey ($tn + '_uiY') '黄' $true '注册表启动项')
)
$dataGui = [pscustomobject]@{ Meta = $data.Meta; Items = @($data.Items) + $extraItems }
$form = New-PanelForm
$form.ShowInTaskbar = $false; $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(-3000, -3000)
$script:guiDone = $false
$form.Add_Shown({
        try {
            Set-PanelData $dataGui
            $ui = $script:UI; $lv = $ui.List
            $stExpected = @($dataGui.Items | Where-Object { $_.Category -ne '进程(快照)' }).Count
            $prExpected = @($dataGui.Items | Where-Object { $_.Category -eq '进程(快照)' }).Count
            Check 'C1 默认在“开机自启与常驻”标签页，行数等于非进程项数' ($ui.ActiveTab -eq 'startup' -and $lv.Items.Count -eq $stExpected) ("列表=" + $lv.Items.Count + " 期望=$stExpected")
            Check 'C1 分组为 绿/黄/红 三组' ($lv.Groups.Count -eq 3)
            Check 'C1 遮罩已隐藏' (-not $ui.Overlay.Visible)
            $stGreen = @($dataGui.Items | Where-Object { $_.Category -ne '进程(快照)' -and $_.Level -eq '绿' }).Count
            Check 'C1 顶部统计与标签页计数一致' ($ui.ChipG.Text -match ('可先关闭 ' + $stGreen) -and $ui.TabStartup.Text -match "$stExpected" -and $ui.TabProc.Text -match "$prExpected")

            # 级别筛选
            $ui.ChipG.Checked = $true
            Check 'C2 点“可先关闭”只剩绿色' (($lv.Items | Where-Object { $_.Tag.Level -ne '绿' }).Count -eq 0 -and $lv.Items.Count -eq $stGreen)
            $ui.ChipAll.Checked = $true
            # 类别筛选
            $ui.CatCombo.SelectedItem = '后台服务'
            Check 'C3 类别筛选：只剩后台服务' ($lv.Items.Count -gt 0 -and ($lv.Items | Where-Object { $_.Tag.Category -ne '服务' }).Count -eq 0)
            $ui.CatCombo.SelectedIndex = 0
            # 搜索
            $ui.Search.Text = 'google'
            Check 'C4 搜索 google 有结果且数量变少' ($lv.Items.Count -gt 0 -and $lv.Items.Count -lt $stExpected)
            $ui.Search.Text = ''
            $ui.OnlyEnabled.Checked = $true
            Check 'C5 只看已启用：没有已禁用的项(系统关键项除外)' (($lv.Items | Where-Object { $_.Tag.Category -ne '登录关键项' -and -not $_.Tag.Enabled }).Count -eq 0)
            $ui.OnlyEnabled.Checked = $false

            # 选中红色 → 按钮不可用
            $redRow = $lv.Items | Where-Object { $_.Tag.Level -eq '红' -and $_.Tag.OpKind -eq 'approved' } | Select-Object -First 1
            if ($redRow) { $lv.SelectedItems.Clear(); $redRow.Selected = $true; [Windows.Forms.Application]::DoEvents()
                Check 'C6 选中红色项：禁用 / 恢复按钮都不可用' (-not $ui.BtnDisable.Enabled -and -not $ui.BtnEnable.Enabled) }

            # 切换到 Tab 2「当前运行进程」
            Set-ActiveTab 'proc'
            [Windows.Forms.Application]::DoEvents()
            Check 'C6b 切到进程标签页：行数等于进程数且表头切换为内存占用/实例数' ($lv.Items.Count -eq $prExpected -and $lv.Columns[2].Text -eq '内存占用' -and $lv.Columns[3].Text -eq '实例数') ("列表=" + $lv.Items.Count + " 期望=$prExpected")
            Check 'C6b 进程标签页隐藏类别/只看已启用，并禁用批量禁用按钮' (-not $ui.CatCombo.Visible -and -not $ui.OnlyEnabled.Visible -and -not $ui.BtnBatch.Enabled)
            $procRow = $lv.Items | Select-Object -First 1
            $lv.SelectedItems.Clear(); $procRow.Selected = $true; [Windows.Forms.Application]::DoEvents()
            Check 'C6b 选中运行中的进程：不提供禁用' (-not $ui.BtnDisable.Enabled)
            # 切回 Tab 1「开机自启与常驻」
            Set-ActiveTab 'startup'
            [Windows.Forms.Application]::DoEvents()
            Check 'C6c 切回开机自启标签页：表头和筛选恢复' ($lv.Items.Count -eq $stExpected -and $lv.Columns[2].Text -eq '类型' -and $ui.CatCombo.Visible -and $ui.BtnBatch.Enabled)

            # 真实点击：绿色测试项 禁用 → 恢复
            $uiRow = $lv.Items | Where-Object { $_.Tag.OpName -eq ($tn + '_ui') } | Select-Object -First 1
            $lv.SelectedItems.Clear(); $uiRow.Selected = $true; [Windows.Forms.Application]::DoEvents()
            Check 'C7 选中绿色已启用项：禁用可用、恢复不可用' ($ui.BtnDisable.Enabled -and -not $ui.BtnEnable.Enabled)
            $ui.BtnDisable.PerformClick(); [Windows.Forms.Application]::DoEvents()
            $s1 = Get-CurrentState 'approved' $apprKey ($tn + '_ui')
            Check 'C7 点击“禁用此项”后注册表确实写入 03' ($s1.StartsWith('03'))
            $uiRow = $lv.Items | Where-Object { $_.Tag.OpName -eq ($tn + '_ui') } | Select-Object -First 1
            Check 'C7 列表里该行状态显示为“已禁用”' ($uiRow.SubItems[3].Text -eq '已禁用')
            $lv.SelectedItems.Clear(); $uiRow.Selected = $true; [Windows.Forms.Application]::DoEvents()
            Check 'C7 此时“恢复启用”可用、“禁用”不可用' ($ui.BtnEnable.Enabled -and -not $ui.BtnDisable.Enabled)
            $ui.BtnEnable.PerformClick(); [Windows.Forms.Application]::DoEvents()
            Check 'C7 点击“恢复启用”后注册表回到原状（值已不存在）' ((Get-CurrentState 'approved' $apprKey ($tn + '_ui')) -eq '')
            Check 'C7 状态栏有反馈文字' ($ui.Status.Text.Length -gt 0)

            # 多选批量（两项绿色测试项）
            $extra2 = @(
                (New-FakeItem ($tn + '_m1') 'approved' $apprKey ($tn + '_m1') '绿'),
                (New-FakeItem ($tn + '_m2') 'approved' $apprKey ($tn + '_m2') '绿')
            )
            Invoke-Batch $extra2 $false
            Check 'C8 批量禁用 2 项成功' ((Get-CurrentState 'approved' $apprKey ($tn + '_m1')).StartsWith('03') -and (Get-CurrentState 'approved' $apprKey ($tn + '_m2')).StartsWith('03'))
            $recs = @(Read-ChangeLog | Where-Object { -not $_.Undone -and $_.Name -like ($tn + '_m*') })
            foreach ($rec in $recs) { [void](Invoke-Undo $rec) }
            Check 'C8 批量恢复后回到原状' ((Get-CurrentState 'approved' $apprKey ($tn + '_m1')) -eq '' -and (Get-CurrentState 'approved' $apprKey ($tn + '_m2')) -eq '')

            # 操作记录对话框能打开并自动关闭
            $closer = New-Object Windows.Forms.Timer; $closer.Interval = 700
            $closer.Add_Tick({ $closer.Stop(); if ([Windows.Forms.Form]::ActiveForm -and [Windows.Forms.Form]::ActiveForm.Text -like '操作记录*') { [Windows.Forms.Form]::ActiveForm.Close() } else { foreach ($f in [Windows.Forms.Application]::OpenForms) { if ($f.Text -like '操作记录*') { $f.Close() } } } })
            $closer.Start()
            $logOk = $true
            try { Show-LogDialog } catch { $logOk = $false }
            Check 'C9 操作记录对话框可打开并正常关闭' $logOk
        } catch { Check 'C 界面测试异常' $false $_.Exception.Message }
        $script:guiDone = $true
        $form.Close()
    })
[void]$form.ShowDialog()
Check 'C 界面测试全部执行完毕' $script:guiDone

Write-Host "`n=== D. 真实扫描链路（运行时线程 + 定时器） ===" -ForegroundColor Cyan
$script:Data = $null
$form2 = New-PanelForm
$form2.ShowInTaskbar = $false; $form2.StartPosition = 'Manual'; $form2.Location = New-Object Drawing.Point(-3000, -3000)
$script:scanOk = $false
$form2.Add_Shown({
        Start-Scan
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($script:UI.Overlay.Visible -and $sw.Elapsed.TotalSeconds -lt 90) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }
        $script:scanOk = (-not $script:UI.Overlay.Visible) -and $script:Data -and @($script:Data.Items).Count -gt 0
        Check 'D1 打开后自动体检：遮罩消失且列表有数据' $script:scanOk ("耗时=" + [math]::Round($sw.Elapsed.TotalSeconds, 1) + "s 条数=" + $(if ($script:Data) { @($script:Data.Items).Count }))
        Check 'D1 体检期间“重新体检”按钮复位可用' $script:UI.BtnRescan.Enabled
        $form2.Close()
    })
[void]$form2.ShowDialog()

Write-Host "`n=== E. 收尾：测试残留与系统状态 ===" -ForegroundColor Cyan
$leftover = @((Get-Item -LiteralPath $apprKey).GetValueNames() | Where-Object { $_ -like 'HajimiPanelTest_*' })
foreach ($n in $leftover) { Remove-ItemProperty -LiteralPath $apprKey -Name $n -ErrorAction SilentlyContinue }
Check 'E1 测试结束时只剩预期的 2 个测试值（B2 的原值、B3 的启用值），且已被清理' (@($leftover | Where-Object { $_ -notmatch '_(b|c)$' }).Count -eq 0) ("清理前残留=" + ($leftover -join ','))
$snapAfter = Get-StateSnapshot
Check 'E2 全部测试结束后，真实启动项 / 任务启停 / 服务启动类型 与测试前完全一致' ($snapBefore -eq $snapAfter)
Remove-Item -LiteralPath $tmpLog -Force -ErrorAction SilentlyContinue

$fail = @($results | Where-Object { -not $_.Ok })
Write-Host ("`n=== 汇总：{0} 项，通过 {1}，失败 {2} ===" -f $results.Count, ($results.Count - $fail.Count), $fail.Count) -ForegroundColor $(if ($fail.Count) { 'Red' } else { 'Green' })
$fail | ForEach-Object { Write-Host (" FAIL: " + $_.Name + ' ' + $_.Detail) -ForegroundColor Red }
exit $fail.Count
