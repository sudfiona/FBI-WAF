# Run from any directory. No services or third-party endpoints are contacted.
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$go = Join-Path $root 'work\toolchain\go\bin\go.exe'
if (-not (Test-Path $go)) { $go = (Get-Command go -ErrorAction Stop).Source }
if (-not $env:FBIWAF_E2E_PHP) { $env:FBIWAF_E2E_PHP = (Get-Command php -ErrorAction Stop).Source }
if (-not $env:FBIWAF_E2E_JAVA) { $env:FBIWAF_E2E_JAVA = (Get-Command java -ErrorAction Stop).Source }
if (-not $env:FBIWAF_E2E_JAVAC) { $env:FBIWAF_E2E_JAVAC = Join-Path (Split-Path $env:FBIWAF_E2E_JAVA -Parent) 'javac.exe' }
foreach ($binary in @($go, $env:FBIWAF_E2E_PHP, $env:FBIWAF_E2E_JAVA, $env:FBIWAF_E2E_JAVAC)) {
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Required binary missing: $binary" }
}
$previousProxy = $env:GOPROXY
Push-Location (Join-Path $root 'src\fbiwaf')
try {
    $env:GOPROXY = 'off'
    & $go test ./internal/nativee2e -v -count=1
    if ($LASTEXITCODE -ne 0) { throw "Native E2E failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
    $env:GOPROXY = $previousProxy
}
