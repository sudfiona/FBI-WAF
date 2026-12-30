param([string]$JdkHome = 'D:\DevTools\jdk\jdk-17.0.12+7')
$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$build = Join-Path $base 'build-isolation'
$evidence = Join-Path $base 'evidence'
New-Item -ItemType Directory -Force $build, $evidence | Out-Null
$log = Join-Path $evidence 'isolation-jdk17.txt'
Start-Transcript -Path $log -Force | Out-Null
try {
  & (Join-Path $JdkHome 'bin\javac.exe') -version
  if ($LASTEXITCODE -ne 0) { throw 'javac version failed' }
  & (Join-Path $JdkHome 'bin\javac.exe') -encoding UTF-8 --add-modules jdk.httpserver -d $build (Join-Path $base 'FbiwafProbe.java') (Join-Path $base 'NativeE2E.java') (Join-Path $base 'IsolationTest.java')
  if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
  $jar = Join-Path $build 'fbiwaf-probe.jar'
  & (Join-Path $JdkHome 'bin\jar.exe') --create --file $jar --manifest (Join-Path $base 'MANIFEST.MF') -C $build fbiwaf
  if ($LASTEXITCODE -ne 0) { throw 'jar failed' }
  $control = Join-Path $evidence 'control-event.json'
  $fixtureOutput = & (Join-Path $JdkHome 'bin\java.exe') --add-modules jdk.httpserver "-javaagent:$jar" -cp $build IsolationTest $control
  $fixtureExit = $LASTEXITCODE
  $fixtureOutput | Set-Content -LiteralPath (Join-Path $evidence 'fixture-output.txt') -Encoding UTF8
  $fixtureOutput | Write-Output
  if ($fixtureExit -ne 0) { throw 'isolation fixture failed' }
  $parsed = Get-Content -LiteralPath $control -Raw -Encoding utf8 | ConvertFrom-Json
  for ($i = 0; $i -lt 32; $i++) { if (-not $parsed.path.Contains([string][char]$i)) { throw "JSON control did not roundtrip: $i" } }
  $unicodeSuffix = [string][char]0x4e2d + [char]0x6587 + [char]0xd83d + [char]0xde00
  if ($parsed.hook_type -ne "file`nwrite" -or -not $parsed.path.EndsWith($unicodeSuffix)) { throw 'JSON string roundtrip mismatch' }
  Write-Output 'PASS independent PowerShell JSON parser: U+0000..U+001F and supplementary Unicode roundtrip'
  Get-FileHash -Algorithm SHA256 (Join-Path $base 'FbiwafProbe.java'), (Join-Path $base 'IsolationTest.java'), $jar | Format-List
  Write-Output 'RESULT Java fixture and independent JSON validation passed'
} finally { Stop-Transcript | Out-Null }
