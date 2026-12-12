<?php

declare(strict_types=1);

/**
 * 黄金向量钉版拉取（对齐 java-sdk 构建期模式）：真源 wop-platform/wop-specs，
 * 副本不落库，缓存命中则复用，否则按 ref+sha256 拉取校验，mismatch 即失败（fail-closed）。
 * 升级流程见 CONTRIBUTING：先合 wop-specs PR，再同步 WOP_SPECS_REF 与下方 sha256。
 * 消费方：phpunit（tests/bootstrap.php）与 behat（FeatureContext）。
 */

const WOP_SPECS_REF = 'a1f7feb5b4af5c9052149e2adfd2063caa102677';

$wopSpecsSha256 = [
    'crypto/crypto-vectors.json' => 'c7dd65740a1da9a5cfb804bca0c8b1bd7d4ab967adeb075297677a4bef148736',
    'interop/v1/interop-cases.json' => 'c920ca1a93ccb3899a659f59fed6ec4652cf9e1b3b58bbdac23c45ac3ed2353e',
];

/**
 * 本地副本与钉版 sha256 一致即可复用，免外网往返。
 * 不可读的文件按未命中处理，且不发出 E_WARNING（phpunit 设了 failOnWarning，告警会直接中止测试）。
 */
function wop_specs_cache_valid(string $path, string $expected): bool
{
    if (!is_file($path) || !is_readable($path)) {
        return false;
    }
    $actual = @hash_file('sha256', $path);

    return is_string($actual) && $actual === $expected;
}

/**
 * 确保夹具目录内每个向量都就绪：命中直接复用，否则 $fetch 取字节、校验后原子落盘。
 * 写入走同目录临时文件 + rename，并发测试运行器不会读到半截文件。
 *
 * @param array<string, string> $specs src => sha256
 * @param callable(string): (string|false) $fetch
 * @param (callable(string): void)|null $report 诊断输出，默认写 STDERR
 */
function wop_specs_ensure_fixtures(string $dir, array $specs, callable $fetch, ?callable $report = null): bool
{
    $report ??= static fn (string $message) => fwrite(STDERR, $message . "\n");
    foreach ($specs as $src => $expected) {
        $dest = $dir . '/' . basename($src);
        if (wop_specs_cache_valid($dest, $expected)) {
            continue;
        }
        $url = 'https://raw.githubusercontent.com/wop-platform/wop-specs/' . WOP_SPECS_REF . "/{$src}";
        $data = $fetch($url);
        if ($data === false) {
            $report("wop-specs {$src} 拉取失败");

            return false;
        }
        $digest = hash('sha256', $data);
        if ($digest !== $expected) {
            $report("wop-specs {$src} sha256 mismatch：期望 {$expected}，实得 {$digest}；向量升级须先合 wop-specs PR 再同步钉版");

            return false;
        }
        $tmp = $dest . '.' . getmypid() . '.tmp';
        if (file_put_contents($tmp, $data) === false || !rename($tmp, $dest)) {
            @unlink($tmp);
            $report("wop-specs {$src} 落盘失败");

            return false;
        }
    }

    return true;
}

$wopSpecsReady = wop_specs_ensure_fixtures(
    __DIR__ . '/fixtures',
    $wopSpecsSha256,
    static fn (string $url): string|false => @file_get_contents($url),
);
if (!$wopSpecsReady) {
    exit(1);
}
