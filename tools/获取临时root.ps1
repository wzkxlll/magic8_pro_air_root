#requires -Version 5.1
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path

# 优先用同目录的 adb.exe；没有就用 PATH 里的 adb
$adb = Join-Path $dir 'adb.exe'
if (-not (Test-Path $adb)) {
    $cmd = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($cmd) { $adb = $cmd.Source } else { $adb = 'adb' }
}

function W($s){ Write-Host $s }

W '=========================================='
W '  荣耀 Magic8 Pro Air 临时 root (MagicRoot)'
W '=========================================='
W ''

& $adb version *> $null
if ($LASTEXITCODE -ne 0) {
    W '[x] 找不到可用的 adb。把 adb.exe 放到本目录，或安装 platform-tools 并加进 PATH。'
    exit 1
}

# 1. 设备检查
$devs = & $adb devices 2>$null | Select-String -Pattern "`tdevice$"
if (-not $devs) {
    W '[x] 没有检测到已授权设备。请插好数据线，并在手机上允许 USB 调试。'
    exit 1
}
W '[1/4] 设备已连接'

# 2. 开机状态
$boot = (& $adb shell getprop sys.boot_completed 2>$null) -join '' -replace '\s',''
if ($boot -ne '1') { W '[x] 系统还没开机完成，请稍后再试。'; exit 1 }
W '[2/4] 系统已开机完成'

# 3. 资产检查
$chk = (& $adb shell "ls /data/local/tmp/magic/run.sh /data/local/tmp/magic/ko-kernelsu.ko /data/local/tmp/magic/ksud_kernelsu.manager 2>/dev/null" 2>$null) -join "`n"
if ($chk -notmatch 'run\.sh') {
    W '[x] 设备端资产缺失（/data/local/tmp/magic）。需要重新部署资产。'
    exit 1
}
W '[3/4] 设备端资产完好'

# 4. 执行提权链
W '[4/4] 正在执行提权链（约 30-90 秒，中途可能黑屏或重启，属正常）...'
W ''
$env_cmd = 'cd /data/local/tmp/magic && ' +
    'MAGICROOT_KSU_FLAVOR=kernelsu ' +
    'MAGICROOT_KSUD=/data/local/tmp/magic/ksud_kernelsu.manager ' +
    'MAGICROOT_MANAGER_KO=/data/local/tmp/magic/ko-kernelsu.ko ' +
    'MAGICROOT_KSU_MANAGER_VERSION=32680 ' +
    'MAGICROOT_CHAIN=98260 ' +
    'MAGICROOT_ENABLE_98260=1 ' +
    'MAGICROOT_98260_PREFLIGHT=0 ' +
    'MAGICROOT_98260_KSU=1 ' +
    'MAGICROOT_ALLOW_SHELL=1 ' +
    'MAGICROOT_KEEP_ROOTD=1 ' +
    'timeout 280 sh run.sh'
$out = (& $adb shell $env_cmd 2>&1) -join "`n"
$tail = ($out -split "`n" | Select-Object -Last 12) -join "`n"
W $tail
W ''

if ($out -match '98260_CHAIN_END=OK') {
    W '[√] 提权链执行成功'
} elseif ($out -match '98260_parked_reboot_required') {
    W '[!] 本 boot 内之前失败过，必须先重启手机再运行本脚本。'
    exit 1
} elseif ($out -match '98260_CHAIN_END=FAIL') {
    Write-Host '[x] 提权链失败，请把上面输出发给我。'
    exit 1
} else {
    W '[!] 输出里没看到明确的成功标记，继续验证 su...'
}

# 5. 验证
Start-Sleep -Seconds 2
$id = (& $adb shell "su -c id" 2>&1) -join ''
if ($id -match 'uid=0') {
    W ''
    W '=========================================='
    W '  成功：已获得临时 root'
    W '=========================================='
    W "  $($id.Trim())"
    W ''
    W '  打开 KernelSU 管理器可查看状态（应显示「工作中」）'
    W '  注意：重启手机后 root 消失，重新运行本脚本即可再次获得。'
    W ''
} else {
    W ''
    W '[x] su 不可用。输出：'
    W $id
    W ''
    W '  常见原因：本 boot 内已有失败记录 / 模块已加载但用户空间未接上。'
    W '  处理：重启手机后再运行一次本脚本。'
}

W ''
Read-Host '按回车退出'
