<?php
/** Standalone real-PHP regression suite. --hook-seam registers callbacks through
 * a deliberately named uopz substitute; it does NOT test the uopz extension. */
declare(strict_types=1);
require dirname(__DIR__).'/fbiwaf_probe.php';

$hookSeam=in_array('--hook-seam', $argv, true);
if ($hookSeam) {
    if (extension_loaded('uopz') || function_exists('uopz_set_hook')) {
        throw new RuntimeException('hook seam requires a runtime without uopz');
    }
    function uopz_set_hook(string $function, Closure $callback):bool {
        $GLOBALS['test_hooks'][$function]=$callback;
        return true;
    }
}

function check(bool $condition, string $label):void {
    if (!$condition) { throw new RuntimeException('FAIL: '.$label); }
    echo 'PASS: '.$label.PHP_EOL;
}
function queued(string $spool):array { return glob($spool.'/*.json')?:[]; }
function clean(string $directory):void {
    foreach (new FilesystemIterator($directory) as $file) {
        if ($file->isDir()) { clean($file->getPathname()); rmdir($file->getPathname()); }
        else { unlink($file->getPathname()); }
    }
}
function milliseconds(int $start):float { return (hrtime(true)-$start)/1000000; }

$root=sys_get_temp_dir().'/fbiwaf-php-isolation-'.bin2hex(random_bytes(8));
mkdir($root, 0700);
$socket=false;
try {
    $body='business-secret-'.bin2hex(random_bytes(8));
    $probe=new FBIWAFProbe('site', 'probe', $root.'/full', 67108864, 1);
    check($probe->writeFile($root.'/first', $body)===strlen($body), 'first business write returns native byte count');
    $probe->writeFile($root.'/full-output', $body);
    check(file_get_contents($root.'/full-output')===$body && count(queued($root.'/full'))===1 && $probe->stats()['dropped']===1,
        'full spool drops observation and preserves business write');

    file_put_contents($root.'/not-directory', 'spool parent is a file');
    $bad=new FBIWAFProbe('site', 'probe', $root.'/not-directory/spool');
    $bad->writeFile($root.'/bad-output', $body);
    check(file_get_contents($root.'/bad-output')===$body && $bad->stats()['dropped']===1,
        'uncreatable spool preserves business write');

    $strict=new FBIWAFProbe('site', 'probe', $root.'/not-directory/strict');
    $warnings=0;
    set_error_handler(static function(int $severity, string $message) use (&$warnings):never {
        $warnings++;
        throw new ErrorException('test application converts warning to exception', 0, $severity);
    });
    try { $strict->writeFile($root.'/strict-output', $body); }
    finally { restore_error_handler(); }
    check($warnings>0 && file_get_contents($root.'/strict-output')===$body && $strict->stats()['dropped']===1,
        'application warning-to-exception handler cannot break telemetry isolation');

    mkdir($root.'/open-failure/.lock', 0700, true);
    $openFailure=new FBIWAFProbe('site', 'probe', $root.'/open-failure');
    $openFailure->writeFile($root.'/open-failure-output', $body);
    check(file_get_contents($root.'/open-failure-output')===$body && $openFailure->stats()['dropped']===1,
        'actual spool file-open failure preserves business write');

    $byteCap=new FBIWAFProbe('site', 'bytes', $root.'/byte-cap', 1024);
    $byteCap->event('file_write', 2, '', str_repeat('p', 2000));
    $byteCap->writeFile($root.'/byte-cap-output', $body);
    check($byteCap->stats()['dropped']===1 && file_get_contents($root.'/byte-cap-output')===$body,
        'spool byte cap is enforced without blocking later business operations');

    // Actual lock contention, independent of administrator ACL/root permissions.
    mkdir($root.'/locked', 0700);
    $lock=fopen($root.'/locked/.lock', 'c');
    flock($lock, LOCK_EX|LOCK_NB);
    try {
        $busy=new FBIWAFProbe('site', 'probe', $root.'/locked');
        $started=hrtime(true);
        $busy->writeFile($root.'/busy-output', $body);
        $busyMs=milliseconds($started);
        check(file_get_contents($root.'/busy-output')===$body && $busy->stats()['dropped']===1 && $busyMs<500,
            'busy spool lock is nonblocking and business write survives');
    } finally { flock($lock, LOCK_UN); fclose($lock); }

    $probe->event('sql_exec', 2, str_repeat('x', 65537));
    $probe->event('file_write', 2, '', "invalid-utf8-\xff");
    check($probe->stats()['dropped']===3, 'oversized and unencodable telemetry is contained');
    check($bad->decode(serialize(['ok'=>true]))===['ok'=>true], 'decode preserves native result when spool fails');
    $nativeException=false;
    try { $bad->writeFile("invalid\0path", $body); }
    catch (ValueError $expected) { $nativeException=true; }
    check($nativeException, 'native business exception still propagates');
    check(@$bad->writeFile($root.'/missing-parent/output', $body)===false, 'native business false result is preserved');
    $bad->writeFile($root.'/bad-output', '-append', FILE_APPEND);
    check(file_get_contents($root.'/bad-output')===$body.'-append', 'native FILE_APPEND behavior is preserved');

    // Loopback listener accepts TCP at the OS level but deliberately provides no
    // HTTP response. No child server or unmanaged background process is needed.
    $socket=stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    check(is_resource($socket) && extension_loaded('curl'), 'real loopback and curl fixtures are available');
    $address=stream_socket_get_name($socket, false);
    $network=new FBIWAFProbe('site', 'probe', $root.'/network');
    for ($i=0; $i<32; $i++) { $network->fileWrite($root.'/business', $body); }
    $token=bin2hex(random_bytes(32));
    $started=hrtime(true);
    $network->relay('http://'.$address, $token);
    $relayMs=milliseconds($started);
    check($relayMs<750 && $network->stats()['relay_attempts']===1 && count(queued($root.'/network'))===32,
        'unresponsive relay is bounded and retains complete backlog');
    $started=hrtime(true);
    $network->writeFile($root.'/offline-output', $body);
    $businessMs=milliseconds($started);
    check($businessMs<500 && $network->stats()['relay_attempts']===1 && file_get_contents($root.'/offline-output')===$body,
        'business event never drains backlog after relay configuration');
    echo 'TIMING: relay_ms='.round($relayMs, 1).' business_ms='.round($businessMs, 1).' lock_ms='.round($busyMs, 1).PHP_EOL;
    fclose($socket); $socket=false;

    $privacy=new FBIWAFProbe('site', 'privacy', $root.'/privacy');
    $privacy->sql('SELECT '.$body);
    $privacy->command('business-command', [$body]);
    $privacy->fileWrite($root.'/business', $body);
    $privacy->unserialize($body);
    $serialized='';
    foreach (queued($root.'/privacy') as $file) { $serialized.=file_get_contents($file); }
    check(!str_contains($serialized, $body) && !str_contains($serialized, $token)
        && str_contains($serialized, 'sha256-prefix64k:'), 'spooled observations omit SQL, arguments, payload and token secrets');

    if ($hookSeam) {
        $hookProbe=new FBIWAFProbe('site', 'hooks', $root.'/hooks');
        check($hookProbe->installUopzHooks(), 'SEAM ONLY: callbacks register without extension');
        $hook=$GLOBALS['test_hooks']['file_put_contents'];
        $hook($root.'/direct-operation', $body);
        check(count(queued($root.'/hooks'))===1, 'SEAM ONLY: direct business hook emits one event');
        $internal=new ReflectionMethod(FBIWAFProbe::class, 'internal');
        $internal->invoke($privacy, function() use ($hook, $root, $body):void {
            $hook($root.'/probe-internal-output', $body);
            file_put_contents($root.'/probe-internal-output', $body);
        });
        check(count(queued($root.'/hooks'))===1 && $hookProbe->stats()['suppressed']===1
            && file_get_contents($root.'/probe-internal-output')===$body,
            'SEAM ONLY: shared internal IO guard suppresses cross-instance hook feedback');
        $hook(42, $body); // Cast and observe unexpected hook arguments safely.
        $hook(new stdClass(), $body); // A cast failure cannot escape the hook.
        check($hookProbe->stats()['dropped']===1, 'SEAM ONLY: hook callback failures are isolated');
        $hookFailure=new FBIWAFProbe('site', 'hooks-fail', $root.'/not-directory/hooks');
        $hookFailure->installUopzHooks();
        $failureHook=$GLOBALS['test_hooks']['file_put_contents'];
        $failureHook($root.'/hook-failure', $body);
        check($hookFailure->stats()['dropped']===1, 'SEAM ONLY: spool failure does not escape prehook');
        // Reenter the same hook from a real I/O warning handler while persist is
        // running; verifies guard restoration as well as recursive suppression.
        set_error_handler(static function() use ($failureHook, $root, $body):bool {
            $failureHook($root.'/recursive-warning', $body);
            return true;
        });
        try { $failureHook($root.'/outer-warning', $body); }
        finally { restore_error_handler(); }
        check($hookFailure->stats()['dropped']===2 && $hookFailure->stats()['suppressed']>0,
            'SEAM ONLY: real spool warning cannot recursively re-report probe IO');
        echo 'LIMIT: uopz extension unavailable; callback seam is mechanism evidence only'.PHP_EOL;
    } else {
        check(!$privacy->installUopzHooks(), 'missing uopz reports unsupported installation');
    }
    echo 'OK: PHP failure-isolation regressions completed'.PHP_EOL;
} finally {
    if (is_resource($socket)) { fclose($socket); }
    clean($root); rmdir($root);
}
