<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use PHPUnit\Framework\TestCase;

/** specs_fetch 缓存命中判定三分支：hash 一致 / 不一致 / 文件缺失。断言本身不联网（夹具获取沿用 bootstrap 既有机制，冷缓存仍需一次网络）。 */
final class SpecsFetchCacheTest extends TestCase
{
    /** @var list<string> */
    private array $tempFiles = [];

    protected function tearDown(): void
    {
        foreach ($this->tempFiles as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    public function testMatchingHashReturnsTrue(): void
    {
        $path = $this->tempFile('vector-bytes');
        $expected = hash_file('sha256', $path);
        $this->assertIsString($expected);
        $this->assertTrue(\wop_specs_cache_valid($path, $expected));
    }

    public function testWrongExpectedHashReturnsFalse(): void
    {
        $path = $this->tempFile('vector-bytes');
        $this->assertFalse(\wop_specs_cache_valid($path, str_repeat('0', 64)));
    }

    public function testMissingFileReturnsFalse(): void
    {
        $missing = sys_get_temp_dir() . '/wop-cache-missing-' . bin2hex(random_bytes(6));
        $this->assertFileDoesNotExist($missing);
        $this->assertFalse(\wop_specs_cache_valid($missing, str_repeat('a', 64)));
    }

    private function tempFile(string $content): string
    {
        $path = tempnam(sys_get_temp_dir(), 'wop-cache-');
        $this->assertIsString($path);
        file_put_contents($path, $content);
        $this->tempFiles[] = $path;

        return $path;
    }
}
