<?php
declare(strict_types=1);
require dirname(__DIR__).'/fbiwaf_probe.php';
if (function_exists('curl_init')) {
    fwrite(STDERR, "Run this regression with php -n (cURL disabled).\n");
    exit(2);
}
$dir=sys_get_temp_dir().'/fbiwaf-no-curl-'.bin2hex(random_bytes(8));
try {
    $probe=new FBIWAFProbe('test-site', 'no-curl', $dir);
    $probe->relay('http://127.0.0.1:12345', str_repeat('x', 32));
    $stats=$probe->stats();
    if ($stats['relay_failures']!==1 || $stats['relay_attempts']!==0) {
        throw new RuntimeException('missing cURL was not reported without a network attempt');
    }
    echo "PASS missing cURL increments failure counter without network IO\n";
} finally {
    if (is_dir($dir)) { rmdir($dir); }
}
