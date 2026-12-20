<?php

declare(strict_types=1);

namespace Wop\Sdk\Config;

use phpseclib3\Crypt\RSA;
use Wop\Sdk\SignHeader;
use Wop\Sdk\Suite;
use Wop\Sdk\WopException;

/** §3.4 语义校验与字段归一化。 */
final class ConfigValidator
{
        /** 私有构造：纯静态门。 */
    private function __construct()
    {
    }

        /** §3.4 语义校验与字段归一化（trim、缺省值填充、serverRoot/backup 逐项校验）。 */
    public static function validateAndNormalize(WopSdkConfig $raw): WopSdkConfig
    {
        if (trim($raw->appKey) === '') {
            throw WopException::configuration('配置文件缺少必填项: appKey');
        }
        if (trim($raw->suite) === '') {
            throw WopException::configuration('配置文件缺少必填项: suite');
        }
        if (trim($raw->merchantPrivateKey) === '') {
            throw WopException::configuration('配置文件缺少必填项: merchantPrivateKey');
        }
        if (trim($raw->platformPublicKey) === '') {
            throw WopException::configuration('配置文件缺少必填项: platformPublicKey');
        }
        if (trim($raw->serverRoot) === '') {
            throw WopException::configuration('配置文件缺少必填项: serverRoot');
        }
        if ($raw->expiredSeconds <= 0) {
            throw WopException::configuration('expiredSeconds 须为正整数');
        }
        if ($raw->expiredSeconds > SignHeader::EXPIRED_SECONDS_MAX) {
            throw WopException::configuration('expiredSeconds 超出允许范围 (0, ' . SignHeader::EXPIRED_SECONDS_MAX . ']');
        }

        try {
            $suite = Suite::parse($raw->suite);
        } catch (WopException $e) {
            throw WopException::configuration('不支持的算法套件: ' . $raw->suite, $e);
        }

        self::validateKeys($raw->merchantPrivateKey, $raw->platformPublicKey, $suite);

        $serverRoot = self::validateGatewayUrl($raw->serverRoot, 'serverRoot');
        $backups = [];
        foreach ($raw->backupServerRoots as $index => $value) {
            $backups[] = self::validateGatewayUrl($value, 'backupServerRoots[' . $index . ']');
        }

        $http = $raw->httpClient;
        if ($http->connectTimeout <= 0 || $http->readTimeout <= 0 || $http->maxRetryCount < 0) {
            throw WopException::configuration('配置字段 httpClient 类型非法: 超时须为正整数，maxRetryCount 须非负');
        }

        return new WopSdkConfig(
            trim($raw->appKey),
            trim($raw->suite),
            trim($raw->merchantPrivateKey),
            trim($raw->platformPublicKey),
            $serverRoot,
            $backups,
            $raw->expiredSeconds,
            $http,
            $raw->transport,
        );
    }

    /** 网关地址校验（K20：HTTPS 绝对 URL，拒 query/fragment 与 user-info），返回 trim 值。 */
    public static function validateGatewayUrl(string $value, string $fieldName): string
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            throw WopException::configuration($fieldName . ' 不是合法 URL: ' . $value);
        }

        $parts = parse_url($trimmed);
        if ($parts === false || !isset($parts['host'])) {
            if (self::rawUserInfo($trimmed) !== '') {
                throw WopException::configuration($fieldName . ' 不得含 user-info');
            }
            // 解析不出 host 的原串含 @ 时可能带凭据，不回显
            throw WopException::configuration($fieldName . ' 不是合法 URL' . (str_contains($trimmed, '@') ? '' : ': ' . $trimmed));
        }
        $display = self::stripUserInfo($parts);
        if (!isset($parts['scheme'])) {
            throw WopException::configuration($fieldName . ' 不是合法 URL: ' . $display);
        }
        if (strcasecmp($parts['scheme'], 'https') !== 0) {
            throw WopException::configuration($fieldName . ' 须为 HTTPS 绝对 URL: ' . $display);
        }
        if (isset($parts['query']) || isset($parts['fragment'])) {
            throw WopException::configuration($fieldName . ' 不得含 query 或 fragment: ' . $display);
        }
        if (isset($parts['user']) && ($parts['user'] !== '' || isset($parts['pass']))) {
            // 畸形端口时 parse_url 把 `host:port` 整段留在 host 里
            $host = preg_replace('/(?::\d+)+$/', '', $parts['host']);
            throw WopException::configuration($fieldName . ' 不得含 user-info: ' . $host);
        }
        if (str_contains($parts['host'], '\\')) {
            throw WopException::configuration($fieldName . ' 不是合法 URL' . (str_contains($trimmed, '@') ? '' : ': ' . $trimmed));
        }

        $path = $parts['path'] ?? '';
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $normalized = 'https://' . strtolower($parts['host']) . $port . $path;
        if (str_ends_with($normalized, '/')) {
            $normalized = substr($normalized, 0, -1);
        }
        return $normalized;
    }

    /**
     * 按 parse_url 结果重建地址并剥离 user-info：错误文案不回显凭据。
     *
     * @param array<string, int|string> $parts
     */
    private static function stripUserInfo(array $parts): string
    {
        return (isset($parts['scheme']) ? $parts['scheme'] . '://' : '//')
            . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '')
            . ($parts['path'] ?? '')
            . (isset($parts['query']) ? '?' . $parts['query'] : '')
            . (isset($parts['fragment']) ? '#' . $parts['fragment'] : '');
    }

    /**
     * 解析不出 host 时取原串 authority 段（`//` 之后到首个 / ? #）最后一个 `@` 前的 user-info：parse_url 认不出的写法由它兜底。
     */
    private static function rawUserInfo(string $url): string
    {
        $start = strpos($url, '//');
        if ($start === false) {
            return '';
        }
        $rest = substr($url, $start + 2);
        $authority = substr($rest, 0, strcspn($rest, '/?#'));
        $at = strrpos($authority, '@');

        return $at === false ? '' : substr($authority, 0, $at);
    }

    /** §7.7 API path 语法校验。 */
        /** §7.7 path 语法校验（/ 开头、拒 //、query/fragment、绝对 URL）。 */
    public static function validateApiPath(string $path): void
    {
        if ($path === '') {
            throw WopException::configuration('请求路径为空');
        }
        // 绝对 URL 检查须先于 / 前缀检查，否则对 "https://..." 永远只报前缀错
        if (stripos($path, 'http:') === 0 || stripos($path, 'https:') === 0) {
            throw WopException::configuration('path 不得为绝对 URL: ' . $path);
        }
        if (!str_starts_with($path, '/')) {
            throw WopException::configuration('path 须以 / 开头: ' . $path);
        }
        if (str_starts_with($path, '//')) {
            throw WopException::configuration('path 不得 // 开头: ' . $path);
        }
        if (str_contains($path, '?') || str_contains($path, '#')) {
            throw WopException::configuration('path 不得含 query 或 fragment: ' . $path);
        }
    }

    /** §7.7 字符串拼接 serverRoot + path。 */
        /** K23 字符串拼接（保留 context-path，不做 RFC 3986 相对解析）。 */
    public static function joinUrl(string $serverRoot, string $path): string
    {
        self::validateApiPath($path);
        $root = str_ends_with($serverRoot, '/') ? substr($serverRoot, 0, -1) : $serverRoot;
        $trimmedPath = ltrim($path, '/');
        return $root . '/' . $trimmedPath;
    }

        /** 密钥格式/套件族交叉校验（§3.4：解析失败或跨族即 configuration）。 */
    private static function validateKeys(string $merchantPrivateKey, string $platformPublicKey, Suite $suite): void
    {
        try {
            $private = RSA::load($merchantPrivateKey)->withPadding(RSA::SIGNATURE_PKCS1);
            $public = RSA::load($platformPublicKey)->withPadding(RSA::SIGNATURE_PKCS1);
        } catch (\Throwable $e) {
            throw WopException::configuration('密钥解析失败: ' . $e->getMessage(), $e);
        }
        // 位宽与套件一致（§3.4；2048/3072/4096），不符为配置类错误
        if ($private->getLength() !== $suite->keyLength) {
            throw WopException::configuration(sprintf(
                'merchantPrivateKey 位宽 %d 与套件 %s 期望 %d 不符',
                $private->getLength(),
                $suite->securityReq,
                $suite->keyLength
            ));
        }
        if ($public->getLength() !== $suite->keyLength) {
            throw WopException::configuration(sprintf(
                'platformPublicKey 位宽 %d 与套件 %s 期望 %d 不符',
                $public->getLength(),
                $suite->securityReq,
                $suite->keyLength
            ));
        }
    }
}
