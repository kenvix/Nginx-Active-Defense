#requires -Version 7.3
param(
    [string]$Bash = 'C:\msys64\usr\bin\bash.exe',
    [string]$WixBin = (Split-Path (Get-Command candle.exe).Source)
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Idle'
$version = '1.30.9'
$root = Split-Path $PSScriptRoot
$build = Join-Path $root 'build'
$null = New-Item -ItemType Directory -Force -Path $build
function Get-SourceArchive([string]$Name, [string]$Url) {
    $archive = Join-Path $build "$Name.tar.gz"
    if (!(Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest -Uri $Url -OutFile $archive
    }
    tar.exe -xzf $archive -C $work
    if (!(Test-Path -LiteralPath (Join-Path $work $Name))) { throw "Missing $Name" }
}
$work = (New-Item -ItemType Directory -Path (Join-Path $build ([guid]::NewGuid().ToString('N')))).FullName
Get-SourceArchive "nginx-$version" "https://nginx.org/download/nginx-$version.tar.gz"
Get-SourceArchive 'pcre2-10.47' 'https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.47/pcre2-10.47.tar.gz'
Get-SourceArchive 'zlib-1.3.2' 'https://github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
Import-Module "$vs\Common7\Tools\Microsoft.VisualStudio.DevShell.dll"
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'
$env:VSLANG = '1033'
$compilerPath = $env:PATH
$src = Join-Path $work "nginx-$version"
foreach ($module in 'moenet', 'socks') {
    $null = New-Item -ItemType Directory -Path "$src\$module"
    Copy-Item -LiteralPath "$root\modules\$module\config" -Destination "$src\$module"
}
Copy-Item -LiteralPath "$root\modules\moenet\module.c" -Destination "$src\moenet"
Copy-Item -Path "$root\modules\socks\*.h" -Destination "$src\socks"
Copy-Item -LiteralPath "$root\modules\socks\module.c" -Destination "$src\socks\socks_impl.c"
Copy-Item -LiteralPath "$PSScriptRoot\socks.c" -Destination "$src\socks\module.c"
Push-Location -LiteralPath $src
try {
    $flags = @(
        '--with-cc=cl', '--builddir=objs', '--prefix=', '--sbin-path=nginx.exe',
        '--conf-path=conf/nginx.conf', '--pid-path=logs/nginx.pid',
        '--error-log-path=logs/error.log', '--http-log-path=logs/access.log',
        '--http-client-body-temp-path=temp/client_body', '--http-proxy-temp-path=temp/proxy',
        '--http-fastcgi-temp-path=temp/fastcgi', '--http-uwsgi-temp-path=temp/uwsgi',
        '--http-scgi-temp-path=temp/scgi', '--with-http_realip_module', '--with-http_v2_module',
        '--with-http_stub_status_module', '--with-pcre=../pcre2-10.47', '--with-zlib=../zlib-1.3.2',
        '--add-module=moenet', '--add-module=socks'
    )
    # Use the same MSYS2 runtime for Bash and its text processing utilities.
    try {
        $env:PATH = "$(Split-Path $Bash);$compilerPath"
        & $Bash ./configure @flags
    } finally {
        $env:PATH = $compilerPath
    }
    try {
        nmake.exe /nologo /f objs/Makefile objs/nginx.exe > "$work\compile.log"
    } catch {
        Get-Content -LiteralPath objs/Makefile -TotalCount 12
        Get-Content -LiteralPath "$work\compile.log" -Tail 30
        throw
    }
    & .\objs\nginx.exe -V
} finally {
    Pop-Location
}
& "$PSScriptRoot\package.ps1" $work $version $WixBin
