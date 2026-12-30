<?php
/** PHP 8.1+ observation bootstrap. Explicit wrappers preserve native operations;
 * optional uopz hooks observe calls, never block or replace them. */
declare(strict_types=1);

final class FBIWAFProbe {
    private const FLUSH_MAX_ENTRIES = 16;
    private const FLUSH_MAX_EVENTS = 8;
    private const FLUSH_BUDGET_MS = 250;
    private const MAX_EVENT_BYTES = 131072;
    private const MAX_ACK_BYTES = 8192;

    // Shared across instances: a probe must not observe another probe's I/O.
    private static int $internalDepth = 0;
    private static int $hookDepth = 0;
    private string $site;
    private string $probe;
    private string $spool;
    private int $maxBytes;
    private int $maxCount;
    private string $relay = '';
    private string $token = '';
    private array $stats = ['recorded'=>0, 'dropped'=>0, 'suppressed'=>0, 'relay_attempts'=>0, 'delivered'=>0, 'relay_failures'=>0];

    public function __construct(string $site, string $probe, string $spool, int $maxBytes=67108864, int $maxCount=10000) {
        if (!preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $site) || !preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $probe)) {
            throw new InvalidArgumentException('invalid probe identity');
        }
        if ($maxBytes<1024 || $maxBytes>1073741824 || $maxCount<1 || $maxCount>100000) {
            throw new InvalidArgumentException('invalid spool cap');
        }
        $this->site=$site; $this->probe=$probe; $this->spool=$spool;
        $this->maxBytes=$maxBytes; $this->maxCount=$maxCount;
        // Operational spool failures are handled during observation, not startup.
    }

    /** Counters only: never log input, exception messages, relay URLs or tokens. */
    public function stats():array { return $this->stats; }

    public function event(string $hook, int $risk, string $statement='', string $path=''):void {
        if (self::$internalDepth>0) { $this->stats['suppressed']++; return; }
        try {
            $this->internal(function() use ($hook, $risk, $statement, $path):void {
                if ($risk<1 || $risk>5 || strlen($statement)>65536 || strlen($path)>4096) {
                    throw new InvalidArgumentException('invalid event');
                }
                $id='evt_'.bin2hex(random_bytes(16));
                $event=['event_id'=>$id, 'occurred_at'=>time(), 'trace_id'=>'php-'.bin2hex(random_bytes(16)),
                    'probe_id'=>$this->probe, 'site_id'=>$this->site, 'runtime'=>'php',
                    'app_pid'=>(string)getmypid(), 'hook_type'=>$hook, 'risk_level'=>$risk];
                if ($statement!=='') { $event['statement']='sha256-prefix64k:'.hash('sha256', substr($statement, 0, 65536)); }
                if ($path!=='') { $event['path']=$path; }
                $this->persist($id, json_encode($event, JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES));
                $this->stats['recorded']++;
            });
        } catch (Throwable $ignored) {
            $this->stats['dropped']++;
        }
        // No network or backlog drain in the business observation path.
    }

    public function sql(string $query):void { $this->event('sql_exec', preg_match('/union\s+select|\bor\s+1=1\b|sleep\s*\(/i', $query)?4:2, $query); }
    public function command(string $name, array $args=[]):void {
        $base=strtolower(basename(str_replace('\\', '/', $name)));
        $high=in_array($base, ['sh','bash','dash','zsh','cmd','cmd.exe','powershell','powershell.exe','pwsh','pwsh.exe'], true);
        $this->event('command_exec', $high?4:2, implode("\0", array_merge([$name], $args)));
    }
    public function fileWrite(string $path, string $data):void { $this->event('file_write', 2, '', $path); }
    public function writeFile(string $path, string $data, int $flags=0):int|false {
        $this->fileWrite($path, $data);
        // A native hook must not duplicate the explicit wrapper's observation.
        // Native return values, warnings and exceptions remain application-owned.
        return $this->internal(fn()=>file_put_contents($path, $data, $flags));
    }
    public function unserialize(string $data):void { $this->event('unserialize', 4, '', 'payload'); }
    public function decode(string $data, mixed $options=[]):mixed {
        $this->unserialize($data);
        return $this->internal(fn()=>unserialize($data, $options));
    }

    private function internal(callable $operation):mixed {
        self::$internalDepth++;
        try { return $operation(); }
        finally { self::$internalDepth--; }
    }

    private function persist(string $id, string $body):void {
        if (!is_dir($this->spool) && !@mkdir($this->spool, 0700, true) && !is_dir($this->spool)) {
            throw new RuntimeException('cannot create spool');
        }
        // Windows privacy is enforced by deployment ACLs, not POSIX mode bits.
        if (PHP_OS_FAMILY!=='Windows' && (@fileperms($this->spool)&077)!==0) {
            throw new RuntimeException('spool must be mode 0700');
        }
        $lock=@fopen($this->spool.'/.lock', 'c');
        if ($lock===false) { throw new RuntimeException('spool lock open failed'); }
        $tmp=$this->spool.'/'.$id.'.tmp';
        $fh=false;
        try {
            if (!flock($lock, LOCK_EX|LOCK_NB)) { throw new RuntimeException('spool busy'); }
            $bytes=0; $count=0;
            foreach (new DirectoryIterator($this->spool) as $file) {
                if (!$file->isFile() || $file->getExtension()!=='json') { continue; }
                $count++; $bytes+=$file->getSize();
                if ($count>=$this->maxCount || $bytes+strlen($body)>$this->maxBytes) {
                    throw new RuntimeException('probe spool full');
                }
            }
            if (strlen($body)>$this->maxBytes) { throw new RuntimeException('probe spool full'); }
            $fh=@fopen($tmp, 'x');
            if ($fh===false) { throw new RuntimeException('spool open failed'); }
            if (@fwrite($fh, $body)!==strlen($body) || !@fflush($fh) || (function_exists('fsync') && !@fsync($fh))) {
                throw new RuntimeException('spool write failed');
            }
            fclose($fh); $fh=false;
            if (!@rename($tmp, $this->spool.'/'.$id.'.json')) { throw new RuntimeException('spool commit failed'); }
        } finally {
            if (is_resource($fh)) { fclose($fh); }
            if (is_file($tmp)) { @unlink($tmp); }
            flock($lock, LOCK_UN); fclose($lock);
        }
    }

    /** Explicit management drain: at most 16 directory entries, 8 submissions,
     * and a 250ms network budget per invocation. Call again to drain a backlog. */
    public function relay(string $url, string $token):void {
        $u=parse_url($url);
        if (!is_array($u) || ($u['scheme']??'')!=='http' || !in_array($u['host']??'', ['127.0.0.1','[::1]'], true)
            || !isset($u['port']) || $u['port']<1 || isset($u['user']) || isset($u['pass']) || isset($u['query'])
            || isset($u['fragment']) || !in_array($u['path']??'', ['', '/'], true)) {
            throw new InvalidArgumentException('relay must use loopback HTTP origin');
        }
        if (strlen($token)<32 || str_contains($token, "\r") || str_contains($token, "\n")) {
            throw new InvalidArgumentException('invalid relay token');
        }
        $this->relay=rtrim($url, '/').'/event'; $this->token=$token;
        if (self::$internalDepth>0) { return; }
        try { $this->internal(fn()=>$this->flush()); }
        catch (Throwable $ignored) { $this->stats['relay_failures']++; }
    }

    private function flush():void {
        if ($this->relay==='') { return; }
        if (!function_exists('curl_init')) {
            $this->stats['relay_failures']++;
            return;
        }
        $deadline=hrtime(true)+self::FLUSH_BUDGET_MS*1000000;
        $entries=0; $attempts=0;
        foreach (new DirectoryIterator($this->spool) as $file) {
            if ($file->isDot()) { continue; }
            if (++$entries>self::FLUSH_MAX_ENTRIES || $attempts>=self::FLUSH_MAX_EVENTS || hrtime(true)>=$deadline) { break; }
            if (!$file->isFile() || $file->getExtension()!=='json' || $file->getSize()>self::MAX_EVENT_BYTES) { continue; }
            $body=@file_get_contents($file->getPathname(), false, null, 0, self::MAX_EVENT_BYTES+1);
            if (!is_string($body) || strlen($body)>self::MAX_EVENT_BYTES) { continue; }
            $event=json_decode($body, true);
            if (!is_array($event) || !is_string($event['event_id']??null)) { continue; }
            $remaining=(int)(($deadline-hrtime(true))/1000000);
            if ($remaining<1) { break; }
            $attempts++; $this->stats['relay_attempts']++;
            $ch=curl_init($this->relay);
            if ($ch===false) { $this->stats['relay_failures']++; break; }
            $response='';
            try {
                curl_setopt_array($ch, [CURLOPT_POST=>true, CURLOPT_POSTFIELDS=>$body,
                    CURLOPT_HTTPHEADER=>['Content-Type: application/json', 'Authorization: Bearer '.$this->token],
                    CURLOPT_CONNECTTIMEOUT_MS=>$remaining, CURLOPT_TIMEOUT_MS=>$remaining,
                    CURLOPT_FOLLOWLOCATION=>false, CURLOPT_PROXY=>'', CURLOPT_NOSIGNAL=>true,
                    CURLOPT_WRITEFUNCTION=>static function($handle, string $chunk) use (&$response):int {
                        if (strlen($response)+strlen($chunk)>self::MAX_ACK_BYTES) { return 0; }
                        $response.=$chunk; return strlen($chunk);
                    }]);
                $ok=curl_exec($ch);
                $status=(int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            } finally { curl_close($ch); }
            $ack=json_decode($response, true);
            if ($ok!==false && $status===200 && is_array($ack) && ($ack['accepted']??false)===true
                && ($ack['event_id']??'')===$event['event_id']) {
                if (@unlink($file->getPathname())) { $this->stats['delivered']++; }
            } else { $this->stats['relay_failures']++; break; }
        }
    }

    private function observeHook(callable $observation):void {
        if (self::$internalDepth>0 || self::$hookDepth>0) { $this->stats['suppressed']++; return; }
        self::$hookDepth++;
        try { $observation(); }
        catch (Throwable $ignored) { $this->stats['dropped']++; }
        finally { self::$hookDepth--; }
    }

    public function installUopzHooks():bool {
        if (!function_exists('uopz_set_hook')) { return false; }
        $hooks=['mysqli_query'=>fn($db, $query)=>$this->sql((string)$query),
            'file_put_contents'=>fn($path, $data)=>$this->fileWrite((string)$path, is_string($data)?$data:''),
            'unserialize'=>fn($data)=>$this->unserialize((string)$data)];
        foreach (['exec','system','shell_exec','passthru'] as $fn) { $hooks[$fn]=fn($command)=>$this->command((string)$command); }
        try {
            foreach ($hooks as $fn=>$observe) {
                if (!function_exists($fn)) { continue; }
                if (!uopz_set_hook($fn, function(...$args) use ($observe):void { $this->observeHook(fn()=>$observe(...$args)); })) { return false; }
            }
        } catch (Throwable $ignored) { return false; }
        return true;
    }
}
