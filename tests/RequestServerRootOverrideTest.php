<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use Wop\Sdk\Config\WopSdkConfig;
use Wop\Sdk\Transport\GuzzleTransport;
use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\WopClient;
use Wop\Sdk\WopException;
use Wop\Sdk\WopTransportException;

/**
 * 请求级 serverRoot 覆盖（config-spec §6/§7.3/K3/K24）：候选集整组替换、本笔关闭 Failover、
 * 异常原样上抛；不传覆盖与既有行为完全一致。
 */
final class RequestServerRootOverrideTest extends VectorCase
{
    private const PATH = '/v1/order';
    private const PRIMARY = 'https://primary.example.com/gateway';
    private const BACKUP1 = 'https://backup1.example.com/gateway';
    private const OVERRIDE = 'https://override.example.com/gateway';

    /**
     * @param list<string> $backups
     */
    private static function client(TransportInterface $transport, array $backups = [self::BACKUP1], int $maxRetryCount = 3): WopClient
    {
        $keys = self::keys()['rsa3072'];

        return WopClient::fromConfig(WopSdkConfig::builder()
            ->appKey('app_10012481831')
            ->suite('WOP-RSA3072-SHA256')
            ->merchantPrivateKey($keys['privatePkcs8B64'])
            ->platformPublicKey($keys['publicSpkiB64'])
            ->serverRoot(self::PRIMARY)
            ->backupServerRoots($backups)
            ->httpClient(new \Wop\Sdk\Config\HttpClientSettings(10_000, 30_000, $maxRetryCount))
            ->transport($transport)
            ->build());
    }

    public function testOverrideReachesCustomTransportAsFullUrlOnce(): void
    {
        // 自定义 transport 只收到一次完整覆盖 URL（归一化后 + path），不依赖构造期 serverRoot
        $transport = new ScriptedTransport(['ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => self::OVERRIDE]);

        self::assertSame([self::OVERRIDE . self::PATH], $transport->urls);
    }

    public function testOverrideNormalizesLikeConstructionTime(): void
    {
        // §6.3：覆盖地址与构造期 validateGatewayUrl 同口径（host 小写、去尾斜杠）
        $transport = new ScriptedTransport(['ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => 'HTTPS://Alt.Example.com/gateway/']);

        self::assertSame(['https://alt.example.com/gateway' . self::PATH], $transport->urls);
    }

    public function testOverrideFailureDoesNotSwitchToBackupAndKeepsRawError(): void
    {
        // K3：覆盖笔候选集仅 1 个，连接失败不切备用；异常原样上抛，不产生 K22 消息
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect, 'ok']);

        try {
            self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => self::OVERRIDE]);
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame($connect, $e, '覆盖笔失败须原样上抛');
            self::assertStringNotContainsString('网关地址不可用', $e->getMessage());
        }

        self::assertCount(1, $transport->urls, '覆盖笔不得切换备用网关');
    }

    public function testSubsequentCallWithoutOverrideUsesGlobalCandidates(): void
    {
        // 不传覆盖 = 与既有行为完全一致：候选集回到全局，连接失败仍切备用
        $transport = new ScriptedTransport([
            new WopTransportException('refused', WopTransportException::PHASE_CONNECT),
            new WopTransportException('refused', WopTransportException::PHASE_CONNECT),
            'ok',
        ]);
        $client = self::client($transport);

        try {
            $client->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => self::OVERRIDE]);
            self::fail('覆盖笔应失败');
        } catch (WopTransportException) {
            // 单候选原样上抛
        }

        $client->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([self::OVERRIDE . self::PATH, self::PRIMARY . self::PATH, self::BACKUP1 . self::PATH], $transport->urls);
    }

    public function testBlankOrNullOverrideFallsBackToGlobal(): void
    {
        // §6.2 合并：已设置且非空才生效；空白/null 覆盖 → 全局候选 + Failover 照常开启
        foreach (['', '   ', null] as $blank) {
            $transport = new ScriptedTransport([
                new WopTransportException('refused', WopTransportException::PHASE_CONNECT),
                'ok',
            ]);

            self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => $blank]);

            self::assertSame([self::PRIMARY . self::PATH, self::BACKUP1 . self::PATH], $transport->urls, '空白覆盖不得关闭 Failover');
        }
    }

    #[DataProvider('invalidOverrideProvider')]
    public function testInvalidOverrideRejectedAtCallTime(string|int|array $value, string $expected): void
    {
        $transport = new ScriptedTransport(['ok']);

        try {
            self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => $value]);
            self::fail('非法覆盖应拒绝');
        } catch (WopException $e) {
            self::assertStringContainsString('serverRoot', $e->getMessage());
            self::assertStringContainsString($expected, $e->getMessage());
            self::assertStringNotContainsString('@', $e->getMessage());
            self::assertStringNotContainsString('user:', $e->getMessage());
        }

        self::assertCount(0, $transport->urls, '拒绝须发生在投递前');
    }

    public static function invalidOverrideProvider(): array
    {
        return [
            'http 明文' => ['http://override.example.com/gateway', '须为 HTTPS 绝对 URL'],
            'query' => ['https://override.example.com/gateway?a=1', '不得含 query 或 fragment'],
            'fragment' => ['https://override.example.com/gateway#frag', '不得含 query 或 fragment'],
            'user-info' => ['https://user:pass@override.example.com/gateway', 'serverRoot 不得含 user-info: override.example.com'],
            'user-info 仅冒号' => ['https://:@override.example.com/gateway', 'serverRoot 不得含 user-info: override.example.com'],
            'user-info 无 host' => ['https://u:p@', 'serverRoot 不得含 user-info'],
            '少斜杠带凭据' => ['https:/user:pw@host', 'serverRoot 不是合法 URL'],
            '三斜杠带凭据' => ['https:///user:pw@host', 'serverRoot 不是合法 URL'],
            '无 scheme 带凭据' => ['/user:pw@host', 'serverRoot 不是合法 URL'],
            '非字符串' => [['nested'], '须为字符串'],
        ];
    }

    public function testOverrideEmptyUserInfoAllowed(): void
    {
        $transport = new ScriptedTransport(['ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => 'https://@override.example.com/gateway']);

        self::assertSame([self::OVERRIDE . self::PATH], $transport->urls);
    }

    public function testUnknownOverrideKeyRejected(): void
    {
        $transport = new ScriptedTransport(['ok']);

        try {
            self::client($transport)->execute('POST', self::PATH, '{"a":1}', overrides: ['backupServerRoots' => ['https://x.example.com']]);
            self::fail('多余覆盖键应拒绝');
        } catch (WopException $e) {
            self::assertStringContainsString('不支持的请求级覆盖项', $e->getMessage());
        }

        self::assertCount(0, $transport->urls);
    }

    public function testOverrideRequestBytesIdenticalToBaseline(): void
    {
        // 签名只覆盖 path 不含 host：覆盖笔的出向字节与不覆盖时逐字节等价
        $transport = new ScriptedTransport(['ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}', requestId: 'req-override-fixed', overrides: ['serverRoot' => self::OVERRIDE]);

        $sent = $transport->headerLines[0];
        $headerMap = [];
        foreach ($sent as $line) {
            [$name, $value] = explode(': ', $line, 2);
            $headerMap[strtolower($name)] = $value;
        }

        $baseline = self::client($transport)->buildRequest(
            'POST',
            self::PATH,
            '{"a":1}',
            'L0',
            (int) $headerMap['x-wop-timestamp'],
            $headerMap['x-wop-nonce'],
            null,
            'req-override-fixed',
        );

        $baselineLines = [];
        foreach ($baseline->headers as $name => $value) {
            $baselineLines[] = $name . ': ' . $value;
        }

        self::assertSame($sent, $baselineLines, '覆盖笔签名请求须与基线逐字节等价');
        self::assertSame($transport->bodies[0], $baseline->wireBody);
    }

    public function testGuzzleTransportReceivesFullOverrideUrlWithoutRetry(): void
    {
        // 真实 Guzzle 适配器全链路：ConnectException（无 errno → connect）原样上抛，
        // 仅一次投递且 URI 为完整覆盖地址，不切备用、无 K22
        $mock = new \GuzzleHttp\Handler\MockHandler([
            new \GuzzleHttp\Exception\ConnectException('connection refused', new \GuzzleHttp\Psr7\Request('POST', 'https://irrelevant')),
        ]);
        $client = self::client(new GuzzleTransport(new \GuzzleHttp\Client(['handler' => $mock])));

        try {
            $client->execute('POST', self::PATH, '{"a":1}', overrides: ['serverRoot' => self::OVERRIDE]);
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame(WopTransportException::PHASE_CONNECT, $e->phase);
            self::assertStringNotContainsString('网关地址不可用', $e->getMessage());
        }

        self::assertSame(0, $mock->count(), '覆盖笔失败不得重试');
        self::assertSame(self::OVERRIDE . self::PATH, (string) $mock->getLastRequest()->getUri());
    }
}
