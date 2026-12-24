param($Work, $Version, $WixBin)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$source = Join-Path $Work "nginx-$Version"
$build = Split-Path $Work
Push-Location -LiteralPath $Work
try {
    cl.exe /nologo /W4 /WX /O2 /MT /EHsc "$PSScriptRoot\service.cpp" /Fenginx-service.exe advapi32.lib
    $licenses = Get-Content -LiteralPath "$source\LICENSE", 'pcre2-10.47\LICENCE.md', 'zlib-1.3.2\LICENSE'
    $rtf = $licenses | ForEach-Object { $_.Replace('\','\\').Replace('{','\{').Replace('}','\}') }
    '{\rtf1\ansi\ansicpg1252 ' + ($rtf -join '\par ') + '}' |
        Set-Content -LiteralPath licenses.rtf -Encoding 1252
    & "$WixBin\candle.exe" -nologo -arch x64 "-dVersion=$Version" "-dWork=$Work" "-dSource=$source" "-dPackaging=$PSScriptRoot" "$PSScriptRoot\setup.wxs"
    & "$WixBin\light.exe" -nologo -ext WixUIExtension setup.wixobj -out "$build\NginxActiveDefense-$Version-x64.msi"
} finally {
    Pop-Location
}
