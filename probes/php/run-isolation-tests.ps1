$ErrorActionPreference = 'Stop'
$php = $env:FBIWAF_E2E_PHP
if (-not $php) { $php = (Get-Command php -ErrorAction Stop).Source }
$test = Join-Path $PSScriptRoot 'tests\isolation.php'
& $php -l (Join-Path $PSScriptRoot 'fbiwaf_probe.php')
if ($LASTEXITCODE -ne 0) { throw 'PHP probe lint failed' }
& $php -l $test
if ($LASTEXITCODE -ne 0) { throw 'PHP regression lint failed' }
& $php $test
if ($LASTEXITCODE -ne 0) { throw 'PHP isolation regressions failed' }
& $php $test --hook-seam
if ($LASTEXITCODE -ne 0) { throw 'PHP callback mechanism regressions failed' }
& $php -n (Join-Path $PSScriptRoot 'tests\no_curl.php')
if ($LASTEXITCODE -ne 0) { throw 'PHP missing-cURL regression failed' }
