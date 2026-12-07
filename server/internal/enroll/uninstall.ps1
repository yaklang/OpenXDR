# 卸载 OpenXDR agent（Windows，管理员 PowerShell）。
# 平台连得上时，请在控制台的资产详情里点「卸载 agent」：平台先核对处置，卸载成功后自动下线这台主机，不会告警。
# 连不上平台时在主机上执行（先在控制台把这台主机下线，否则平台会按「agent 被卸载」告警）：
#   & "$env:ProgramData\OpenXDR\uninstall.ps1"
#   & ([scriptblock]::Create((irm <控制台>/api/enroll/uninstall.ps1)))
# 本机还在主机隔离、网络封锁、执行拦截或留有隔离文件时拒绝卸载：卸载等于悄悄撤掉这些处置。
# 加 -Force 放弃网络封锁与隔离文件；主机隔离与执行拦截的规则只有 agent 撤得掉，-Force 也不卸，须先在控制台解除。
# 只删 agent 自己的文件；同一主机上的探针（sensor.env 与它的证书）不动。
param([switch]$Force)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限，请用"以管理员身份运行"的 PowerShell 执行'
}

$dir = Join-Path $env:ProgramData 'OpenXDR'
$bin = Join-Path $dir 'openxdr-agent.exe'
$task = 'OpenXDR Agent'

# 处置状态只有 agent 说得准，检查交给它；-Force 只跳过它撤得掉的那几类
if (Test-Path $bin) {
    $left = @(& $bin uninstall-check 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $left | ForEach-Object { Write-Host $_ }
        $stuck = $left | Where-Object { $_ -match '主机隔离|执行拦截' }
        if (-not $Force -or $stuck) {
            throw '先在控制台解除上述处置再卸载（主机隔离与执行拦截只能由 agent 撤销）'
        }
    }
}

Write-Host '停止 agent'
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
}
Get-Process openxdr-agent, openxdr-tray -ErrorAction SilentlyContinue | Stop-Process -Force
if ($Force) {
    Get-NetFirewallRule -Group 'OpenXDR Block' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

Write-Host '删除 agent 文件'
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OpenXDR' -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'OpenXDR') -ErrorAction SilentlyContinue
if (Test-Path (Join-Path $dir 'sensor.env')) {
    # 探针还在用这个目录：只删 agent 的程序、配置、证书与状态
    Get-ChildItem $dir -Filter 'identity-*' -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'agent.crt') } |
        Remove-Item -Recurse -Force
    'openxdr-agent.exe', 'openxdr-agent.exe.prev', 'openxdr-agent.new.exe', 'agent.env', 'agent.env.new', 'agent.key.pending',
    'exec-block.xml', 'uninstall.ps1', 'openxdr-agent-uninstall.ps1', 'state', 'logs\agent.log' | ForEach-Object { Join-Path $dir $_ } |
        Where-Object { Test-Path $_ } | Remove-Item -Recurse -Force
} elseif (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir
}

# agent 发起的卸载由一次性计划任务执行这份脚本，用完把任务和脚本都删掉
$self = 'OpenXDR Agent Uninstall'
if (Get-ScheduledTask -TaskName $self -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $self -Confirm:$false
}
if ($PSCommandPath -and ($PSCommandPath -like "$dir\openxdr-agent-uninstall*" -or $PSCommandPath -like "$env:SystemRoot\Temp\openxdr-agent-uninstall*")) {
    Remove-Item -Force $PSCommandPath -ErrorAction SilentlyContinue
}
Write-Host '完成：OpenXDR agent 已卸载'
