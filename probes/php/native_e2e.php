<?php
// Invoked only by the loopback native integration test; no business endpoint.
declare(strict_types=1);
require __DIR__.'/fbiwaf_probe.php';
$probe = new FBIWAFProbe('untrusted-site', 'untrusted-probe', getenv('FBIWAF_TEST_SPOOL'));
if (getenv('FBIWAF_TEST_EMIT') === '1') {
    $probe->writeFile(getenv('FBIWAF_TEST_OUTPUT'), 'native-fixture');
}
$probe->relay(getenv('FBIWAF_TEST_RELAY'), getenv('FBIWAF_TEST_TOKEN'));
