<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use PHPUnit\Framework\TestCase;

/**
 * specs_fetch 缓存优先与落盘行为：判定三分支（hash 一致 / 不一致 / 文件缺失）+ 获取循环
 * （命中不发请求、冷缓存取回后原子落盘、mismatch/拉取失败 fail-closed、不可读文件按未命中且不告警）。
 * 全部用注入的 fetch 假实现，断言本身不联网（真实夹具获取仍由 bootstrap 负责，冷缓存需一次网络）。
 */
final class SpecsFetchCacheTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/wop-specs-' . bin2hex(random_bytes(6));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $path) {
            @chmod($path, 0666);
            @unlink($path);
        }
        rmdir($this->dir);
    }

    public function testMatchingHashReturnsTrue(): void
    {
        $path = $this->write('vector-bytes');
        $this->assertTrue(\wop_specs_cache_valid($path, hash_file('sha256', $path)));
    }

    public function testWrongExpectedHashReturnsFalse(): void
    {
        $path = $this->write('vector-bytes');
        $this->assertFalse(\wop_specs_cache_valid($path, str_repeat('0', 64)));
    }

    public function testMissingFileReturnsFalse(): void
    {
        $this->assertFalse(\wop_specs_cache_valid($this->dir . '/absent.json', str_repeat('a', 64)));
    }

    public function testUnreadableFileIsMissWithoutWarning(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('root 无视文件权限，无法构造不可读文件');
        }
        $path = $this->write('golden');
        chmod($path, 0000);

        $warnings = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$warnings): bool {
            $warnings[] = $errstr;

            return true;
        });
        try {
            $valid = \wop_specs_cache_valid($path, hash('sha256', 'golden'));
        } finally {
            restore_error_handler();
            chmod($path, 0644);
        }

        $this->assertFalse($valid);
        $this->assertSame([], $warnings);
    }

    public function testWarmCacheSkipsFetch(): void
    {
        $this->write('golden', 'vectors.json');
        $calls = 0;
        $fetch = static function (string $url) use (&$calls): string {
            ++$calls;

            return 'unexpected';
        };

        $messages = [];
        $report = static function (string $message) use (&$messages): void {
            $messages[] = $message;
        };

        $this->assertTrue(\wop_specs_ensure_fixtures($this->dir, ['v/vectors.json' => hash('sha256', 'golden')], $fetch, $report));
        $this->assertSame(0, $calls);
        $this->assertSame([], $messages);
        $this->assertSame('golden', file_get_contents($this->dir . '/vectors.json'));
    }

    public function testColdCacheFetchesOnceAndWritesAtomically(): void
    {
        $urls = [];
        $fetch = static function (string $url) use (&$urls): string {
            $urls[] = $url;

            return 'golden';
        };

        $this->assertTrue(\wop_specs_ensure_fixtures($this->dir, ['v/vectors.json' => hash('sha256', 'golden')], $fetch, static fn (string $message) => null));
        $this->assertCount(1, $urls);
        $this->assertStringContainsString('/v/vectors.json', $urls[0]);
        $this->assertSame('golden', file_get_contents($this->dir . '/vectors.json'));
        $this->assertSame([], glob($this->dir . '/*.tmp') ?: []);
    }

    public function testHashMismatchFailsClosedAndKeepsExistingFile(): void
    {
        $this->write('stale', 'vectors.json');

        $messages = [];

        $this->assertFalse(\wop_specs_ensure_fixtures($this->dir, ['v/vectors.json' => hash('sha256', 'golden')], static fn (string $url): string => 'tampered', static function (string $message) use (&$messages): void {
            $messages[] = $message;
        }));
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('sha256 mismatch', $messages[0]);
        $this->assertSame('stale', file_get_contents($this->dir . '/vectors.json'));
        $this->assertSame([], glob($this->dir . '/*.tmp') ?: []);
    }

    public function testFetchFailureReturnsFalse(): void
    {
        $messages = [];

        $this->assertFalse(\wop_specs_ensure_fixtures($this->dir, ['v/vectors.json' => hash('sha256', 'golden')], static fn (string $url): false => false, static function (string $message) use (&$messages): void {
            $messages[] = $message;
        }));
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('拉取失败', $messages[0]);
        $this->assertFileDoesNotExist($this->dir . '/vectors.json');
    }

    private function write(string $content, string $name = 'cache.bin'): string
    {
        $path = $this->dir . '/' . $name;
        file_put_contents($path, $content);

        return $path;
    }
}
