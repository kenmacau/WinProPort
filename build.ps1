<#
  构建 WinProPort：编译 → 单元测试 → 发布到 dist\。
  用法：powershell -ExecutionPolicy Bypass -File build.ps1 [-SkipTests] [-Output <目录>]
  -Output 改发布目录，相对路径从项目目录算起，不写就是 dist。
  发布目录里的 zh-Hans 文件夹是中文界面文字，复制程序时要一起带走；缺了程序照常运行，但只有英文。
  只使用项目内 .tools\dotnet 的 SDK；没有时从微软官方地址下载并核对 SHA512。不改系统 PATH，不装任何系统组件。
#>
param([switch]$SkipTests, [string]$Output = 'dist')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$sdkVersion = '10.0.405'
# 来源：微软官方发布元数据 https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json
$sdkSha512 = '0f6f74b00a3a610520f722ae54ef00fdd5039df797eae23f42ed705a0d7d156759ca4aedbf888f5039d60d75e9a547e330e03e3f73a567a06c519fb09237c282'
$dotnet = Join-Path $root '.tools\dotnet\dotnet.exe'

function Invoke-Step([string]$name, [string[]]$arguments) {
    Write-Host "== $name" -ForegroundColor Cyan
    & $dotnet @arguments
    if ($LASTEXITCODE -ne 0) { throw "$name 失败，退出码 $LASTEXITCODE" }
}

if (-not (Test-Path $dotnet)) {
    $dl = Join-Path $root '.tools\dl'
    New-Item -ItemType Directory -Force $dl | Out-Null
    $zip = Join-Path $dl 'sdk.zip'
    Write-Host "== 下载 .NET SDK $sdkVersion（约 290 MB）" -ForegroundColor Cyan
    & curl.exe -L --fail -sS "https://builds.dotnet.microsoft.com/dotnet/Sdk/$sdkVersion/dotnet-sdk-$sdkVersion-win-x64.zip" -o $zip
    if ($LASTEXITCODE -ne 0) { throw 'SDK 下载失败' }
    if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $sdkSha512) { throw 'SDK 的 SHA512 与官方公布值不一致，已停止' }
    New-Item -ItemType Directory -Force (Split-Path $dotnet) | Out-Null
    & "$env:SystemRoot\System32\tar.exe" -xf $zip -C (Split-Path $dotnet)
    if ($LASTEXITCODE -ne 0) { throw 'SDK 解压失败' }
}

# 只影响本脚本进程
$env:DOTNET_ROOT = Split-Path $dotnet
$env:DOTNET_CLI_HOME = Join-Path $root '.tools\home'
$env:NUGET_PACKAGES = Join-Path $root '.tools\nuget'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
# 不让 SDK 首次运行时往当前用户的证书库放 HTTPS 开发证书，本项目用不到
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
# 也不让它把 .tools\home\.dotnet\tools 加进当前用户的 PATH
$env:DOTNET_ADD_GLOBAL_TOOLS_TO_PATH = 'false'

if (-not $SkipTests) {
    Invoke-Step '编译单元测试' @('build', "$root\tests\WinProPort.Tests", '-c', 'Release', '-v', 'q')
    Invoke-Step '运行单元测试' @('exec', "$root\tests\WinProPort.Tests\bin\Release\net10.0-windows\WinProPort.Tests.dll")
}
$dist = if ([IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $root $Output }
Invoke-Step '发布' @('publish', "$root\src\WinProPort", '-c', 'Release', '-v', 'q', '-o', $dist)
if (-not (Test-Path (Join-Path $dist 'zh-Hans\WinProPort.Core.resources.dll'))) { throw '发布目录里没有中文资源（zh-Hans 文件夹）' }
if (-not (Test-Path (Join-Path $dist 'LICENSE.txt'))) { throw '发布目录里没有许可文件 LICENSE.txt' }
$exe = Get-Item (Join-Path $dist 'WinProPort.exe')
Write-Host ("== 完成：{0}（{1:N0} KB）" -f $exe.FullName, ($exe.Length / 1KB)) -ForegroundColor Green
