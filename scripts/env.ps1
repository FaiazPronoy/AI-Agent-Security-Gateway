# Dot-source this before installing or building: . .\scripts\env.ps1
# Applies to the current shell only. It never changes global system settings.
$cache = 'D:\DevCache'
foreach ($dir in 'tmp', 'pip', 'npm', 'uv', 'playwright') {
    New-Item -ItemType Directory -Force (Join-Path $cache $dir) | Out-Null
}
$env:TEMP = "$cache\tmp"
$env:TMP = "$cache\tmp"
$env:PIP_CACHE_DIR = "$cache\pip"
$env:npm_config_cache = "$cache\npm"
$env:UV_CACHE_DIR = "$cache\uv"
$env:PLAYWRIGHT_BROWSERS_PATH = "$cache\playwright"

$freeGb = [math]::Round((Get-PSDrive C).Free / 1GB, 2)
if ($freeGb -lt 1) { throw "C: has only $freeGb GB free. Stopping before it fills." }
