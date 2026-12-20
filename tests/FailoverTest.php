<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use Wop\Sdk\Config\HttpClientSettings;
use Wop\Sdk\Config\WopSdkConfig;
use Wop\Sdk\Transport\CurlTransport;
use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\Transport\TransportResponse;
use Wop\Sdk\WopClient;
use Wop\Sdk\WopException;
use Wop\Sdk\WopGatewayResponseException;
use Wop\Sdk\WopTransportException;

/**
 * Failover：候选集、仅 pre-send 重试、K22 耗尽消息（config-spec §7.3）。
 */
final class FailoverTest extends VectorCase
{
    private const PATH = '/v1/order';
    private const PRIMARY = 'https://primary.example.com/gateway';
    private const BACKUP1 = 'https://backup1.example.com/gateway';
    private const BACKUP2 = 'https://backup2.example.com/gateway';

    /**
     * @param list<string> $backups
     */
    private static function client(
        TransportInterface $transport,
        array $backups = [self::BACKUP1, self::BACKUP2],
        int $maxRetryCount = 3,
    ): WopClient {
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

    public function testSwitchesToBackupOnConnectFailure(): void
    {
        $transport = new ScriptedTransport([
            new WopTransportException('connect refused', WopTransportException::PHASE_CONNECT),
            'ok',
        ]);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([
            self::PRIMARY . self::PATH,
            self::BACKUP1 . self::PATH,
        ], $transport->urls);
    }

    public function testSwitchesThroughToThirdCandidate(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect, $connect, 'ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([
            self::PRIMARY . self::PATH,
            self::BACKUP1 . self::PATH,
            self::BACKUP2 . self::PATH,
        ], $transport->urls);
    }

    public function testSignedHeadersIdenticalAcrossCandidates(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect, $connect, 'ok']);

        self::client($transport)->execute('POST', self::PATH, '{"a":1}');

        // 签名覆盖 path 而非 host：三台收到同一份签名头
        self::assertCount(3, $transport->headerLines);
        self::assertSame($transport->headerLines[0], $transport->headerLines[1]);
        self::assertSame($transport->headerLines[1], $transport->headerLines[2]);
    }

    public function testSentPhaseFailureNotRetried(): void
    {
        $transport = new ScriptedTransport([
            new WopTransportException('read timeout', WopTransportException::PHASE_SENT),
            'ok',
        ]);

        try {
            self::client($transport)->execute('POST', self::PATH, '{"a":1}');
            self::fail('sent 阶段失败不应切换');
        } catch (WopTransportException $e) {
            self::assertSame(WopTransportException::PHASE_SENT, $e->phase);
        }

        self::assertSame([self::PRIMARY . self::PATH], $transport->urls);
    }

    public function testMaxRetryOneReportsLimitMessage(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect]);

        try {
            self::client($transport, [self::BACKUP1, self::BACKUP2], 1)->execute('POST', self::PATH, '{"a":1}');
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame('网关地址不可用（已尝试 2 个，已达重试上限 1）', $e->getMessage());
        }

        self::assertCount(2, $transport->urls);
    }

    public function testMaxRetryZeroDoesNotSwitch(): void
    {
        // maxRetryCount=0 → 只试主网关；仍有未尝试候选，故报上限档而非「全部已尝试」
        $transport = new ScriptedTransport([
            new WopTransportException('refused', WopTransportException::PHASE_CONNECT),
        ]);

        try {
            self::client($transport, [self::BACKUP1, self::BACKUP2], 0)
                ->execute('POST', self::PATH, '{"a":1}');
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame('网关地址不可用（已尝试 1 个，已达重试上限 0）', $e->getMessage());
        }

        self::assertCount(1, $transport->urls);
    }

    public function testAllCandidatesExhaustedMessage(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect]);

        try {
            self::client($transport, [self::BACKUP1, self::BACKUP2], 99)->execute('POST', self::PATH, '{"a":1}');
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame('全部网关地址不可用（已尝试 3 个）', $e->getMessage());
        }

        self::assertCount(3, $transport->urls);
    }

    public function testExhaustedErrorKeepsPreviousCause(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect]);

        try {
            self::client($transport, [self::BACKUP1], 99)->execute('POST', self::PATH, '{"a":1}');
            self::fail('应失败');
        } catch (WopTransportException $e) {
            self::assertSame($connect, $e->getPrevious());
        }
    }

    public function testDuplicateBackupsDeduplicated(): void
    {
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect, 'ok']);

        self::client($transport, [self::PRIMARY, self::BACKUP1, self::BACKUP1])
            ->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([
            self::PRIMARY . self::PATH,
            self::BACKUP1 . self::PATH,
        ], $transport->urls);
    }

    public function testTrailingSlashDeduped(): void
    {
        // 主网关带尾斜杠、备用同地址不带 → 归一后只剩一个候选，不发生 Failover
        $transport = new ScriptedTransport([
            new WopTransportException('refused', WopTransportException::PHASE_CONNECT),
        ]);
        $keys = self::keys()['rsa3072'];
        $client = WopClient::fromConfig(WopSdkConfig::builder()
            ->appKey('app_10012481831')
            ->suite('WOP-RSA3072-SHA256')
            ->merchantPrivateKey($keys['privatePkcs8B64'])
            ->platformPublicKey($keys['publicSpkiB64'])
            ->serverRoot(self::PRIMARY . '/')
            ->backupServerRoots([self::PRIMARY])
            ->transport($transport)
            ->build());

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('应失败');
        } catch (WopTransportException $e) {
            // 单候选：底层异常原样上抛，不包装成 K22 消息
            self::assertStringNotContainsString('网关地址不可用', $e->getMessage());
        }

        self::assertCount(1, $transport->urls, '同一台网关不应被重复投递');
    }

    public function testEquivalentGatewayFormsDeduped(): void
    {
        // 显式 host 大写 + 显式默认端口 → 与主网关同址，归一后不得再占一个候选；
        // 真正的备用仍须被尝试
        $connect = new WopTransportException('refused', WopTransportException::PHASE_CONNECT);
        $transport = new ScriptedTransport([$connect, 'ok']);

        self::client($transport, ['https://PRIMARY.example.com:443/gateway', self::BACKUP1])
            ->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([
            self::PRIMARY . self::PATH,
            self::BACKUP1 . self::PATH,
        ], $transport->urls);
    }

    public function testNegativeMaxRetryCountRejected(): void
    {
        // 直接构造绕过 builder 校验时，负值会让一次请求都不发：构造期即拒
        $keys = self::keys()['rsa3072'];

        $this->expectException(\Wop\Sdk\WopException::class);
        $this->expectExceptionMessage('maxRetryCount 须非负');
        new WopClient(
            new \Wop\Sdk\WopConfig(
                'app_10012481831',
                'WOP-RSA3072-SHA256',
                $keys['privatePkcs8B64'],
                $keys['publicSpkiB64'],
            ),
            new ScriptedTransport(['ok']),
            self::PRIMARY,
            [self::BACKUP1],
            -1,
        );
    }

    /**
     * @param list<string> $backups
     */
    private static function directClient(TransportInterface $transport, string $serverRoot, array $backups = [], int $maxRetryCount = 0): WopClient
    {
        $keys = self::keys()['rsa3072'];

        return new WopClient(
            new \Wop\Sdk\WopConfig(
                'app_10012481831',
                'WOP-RSA3072-SHA256',
                $keys['privatePkcs8B64'],
                $keys['publicSpkiB64'],
            ),
            $transport,
            $serverRoot,
            $backups,
            $maxRetryCount,
        );
    }

    public function testDirectConstructUserInfoServerRootRejectedBeforeDelivery(): void
    {
        // 直接构造绕过 builder 校验：normalizeGatewayRoot 的回退不得把含 user-info 的原串投递出去
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, 'https://:@gw.example.com/gateway');

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('含 user-info 的 serverRoot 应拒绝');
        } catch (WopException $e) {
            self::assertSame('serverRoot 不得含 user-info: gw.example.com', $e->getMessage());
            self::assertStringNotContainsString('://', $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    /** 空主机与反斜杠畸形地址：直接构造同一套配置校验拒绝，零投递并回显原串。 */
    public static function malformedGatewayRootProvider(): array
    {
        return [
            '三斜杠空主机' => ['https:///gateway'],
            '多斜杠空主机' => ['https://////gateway'],
            '裸 scheme' => ['https://'],
            '空 host 冒号' => ['https://:'],
            '反斜杠 host' => ['https://gw.example.com\\evil.example.com/gateway'],
            '双反斜杠无 host' => ['https:\\\\gw.example.com\\gateway'],
            '反斜杠路径段' => ['https://gw.example.com\\gateway\\..\\..\\evil'],
            '无 // 单斜杠' => ['https:/host/gateway'],
            '无 // 无斜杠' => ['https:host'],
            '无 // 单反斜杠' => ['https:\\host\\gateway'],
            '无 // 斜杠反斜杠' => ['https:/\\evil.example.com/gateway'],
            '无 // 双反斜杠' => ['https:\\\\host\\gateway'],
            '无 // 带 query' => ['https:/host/gateway?x=1'],
        ];
    }

    /** 非回环与带 query/fragment 的 http 地址：直接构造按配置校验拒绝、零投递。 */
    public function testDirectConstructNonLoopbackHttpRejectedBeforeDelivery(): void
    {
        $cases = [
            'HTTP://GW.EXAMPLE.COM:8443/gateway?x=1#f' => 'serverRoot 须为 HTTPS 绝对 URL: HTTP://GW.EXAMPLE.COM:8443/gateway?x=1#f',
            'http://192.168.1.10:8080/gateway' => 'serverRoot 须为 HTTPS 绝对 URL: http://192.168.1.10:8080/gateway',
            'http://127.0.0.1:8080/gateway?x=1' => 'serverRoot 须为 HTTPS 绝对 URL: http://127.0.0.1:8080/gateway?x=1',
            'http://localhost/gateway#f' => 'serverRoot 须为 HTTPS 绝对 URL: http://localhost/gateway#f',
        ];
        foreach ($cases as $root => $expected) {
            $transport = new ScriptedTransport(['ok']);
            $client = self::directClient($transport, $root);

            try {
                $client->execute('POST', self::PATH, '{"a":1}');
                self::fail('非回环 http 地址应拒绝: ' . $root);
            } catch (WopException $e) {
                self::assertSame($expected, $e->getMessage(), $root);
            }

            self::assertSame([], $transport->urls, '拒绝须发生在投递前');
        }
    }

    /** 回环 http 测试地址（127.0.0.1 / localhost / [::1]）：唯一保留的回退，直连投递。 */
    public static function loopbackHttpRootProvider(): array
    {
        return [
            '127.0.0.1' => ['http://127.0.0.1:8080/gateway'],
            'localhost' => ['http://localhost:8080/gateway'],
            '::1' => ['http://[::1]:8080/gateway'],
            '大写 HTTP' => ['HTTP://127.0.0.1:8080/gateway'],
        ];
    }

    #[DataProvider('loopbackHttpRootProvider')]
    public function testDirectConstructLoopbackHttpRootStillFallsBack(string $root): void
    {
        $transport = new ScriptedTransport(['ok']);

        self::directClient($transport, $root)->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([$root . self::PATH], $transport->urls);
    }

    public function testDirectConstructLoopbackHttpBackupRootStillFallsBack(): void
    {
        $transport = new ScriptedTransport([
            new WopTransportException('connect refused', WopTransportException::PHASE_CONNECT),
            'ok',
        ]);

        self::directClient($transport, self::PRIMARY, ['http://127.0.0.1:8080/gateway'], 1)
            ->execute('POST', self::PATH, '{"a":1}');

        self::assertSame(
            [self::PRIMARY . self::PATH, 'http://127.0.0.1:8080/gateway' . self::PATH],
            $transport->urls,
        );
    }

    #[DataProvider('malformedGatewayRootProvider')]
    public function testDirectConstructMalformedServerRootRejectedBeforeDelivery(string $root): void
    {
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, $root);

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('畸形 serverRoot 应拒绝: ' . $root);
        } catch (WopException $e) {
            self::assertSame('serverRoot 不是合法 URL: ' . $root, $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    #[DataProvider('malformedGatewayRootProvider')]
    public function testDirectConstructMalformedBackupRootRejectedBeforeDelivery(string $root): void
    {
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, self::PRIMARY, [self::BACKUP1, $root]);

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('畸形 backupServerRoots 应拒绝: ' . $root);
        } catch (WopException $e) {
            self::assertSame('backupServerRoots[1] 不是合法 URL: ' . $root, $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    public function testDirectConstructBackslashAuthorityWithAtDoesNotEchoAddress(): void
    {
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, 'https://@gw.example.com\\evil/gateway');

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('含 @ 的反斜杠畸形地址应拒绝');
        } catch (WopException $e) {
            self::assertSame('serverRoot 不是合法 URL', $e->getMessage());
            self::assertStringNotContainsString('@', $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    public function testDirectConstructUserInfoBackupRootRejectedBeforeDelivery(): void
    {
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, self::PRIMARY, ['https://user:pass@backup.example.com/gateway']);

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('含 user-info 的 backupServerRoots 应拒绝');
        } catch (WopException $e) {
            self::assertSame('backupServerRoots[0] 不得含 user-info: backup.example.com', $e->getMessage());
            self::assertStringNotContainsString('@', $e->getMessage());
            self::assertStringNotContainsString('user:', $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    #[DataProviderExternal(ConfigLoadingGapTest::class, 'credentialedMalformedUrlProvider')]
    public function testDirectConstructCredentialedMalformedServerRootRejectedBeforeDelivery(string $root, string $category): void
    {
        // 少/多斜杠等畸形写法 PHP 解析不出 host，libcurl 却照样按 user-info 投出凭据
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, $root);

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('带凭据的畸形 serverRoot 应拒绝: ' . $root);
        } catch (WopException $e) {
            self::assertSame('serverRoot ' . $category, $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    #[DataProviderExternal(ConfigLoadingGapTest::class, 'credentialedMalformedUrlProvider')]
    public function testDirectConstructCredentialedMalformedBackupRootRejectedBeforeDelivery(string $root, string $category): void
    {
        $transport = new ScriptedTransport(['ok']);
        $client = self::directClient($transport, self::PRIMARY, [self::BACKUP1, $root]);

        try {
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('带凭据的畸形 backupServerRoots 应拒绝: ' . $root);
        } catch (WopException $e) {
            self::assertSame('backupServerRoots[1] ' . $category, $e->getMessage());
        }

        self::assertSame([], $transport->urls, '拒绝须发生在投递前');
    }

    public function testDirectConstructEmptyUserInfoServerRootAllowed(): void
    {
        $transport = new ScriptedTransport(['ok']);

        self::directClient($transport, 'https://@gw.example.com/gateway')->execute('POST', self::PATH, '{"a":1}');

        self::assertSame(['https://gw.example.com/gateway' . self::PATH], $transport->urls);
    }

    public function testDirectConstructPlainHttpRootStillFallsBack(): void
    {
        // 回退保留给非 HTTPS 测试地址（http://127.0.0.1:port），不得一刀切重抛
        $transport = new ScriptedTransport(['ok']);

        self::directClient($transport, 'http://127.0.0.1:18080/gateway')->execute('POST', self::PATH, '{"a":1}');

        self::assertSame(['http://127.0.0.1:18080/gateway' . self::PATH], $transport->urls);
    }

    public function testNoBackupKeepsSingleDelivery(): void
    {
        $transport = new ScriptedTransport(['ok']);

        self::client($transport, [])->execute('POST', self::PATH, '{"a":1}');

        self::assertSame([self::PRIMARY . self::PATH], $transport->urls);
    }

    public function testHttpErrorWithBackupDoesNotSwitch(): void
    {
        // HTTP 状态码不可重试（§7.3）：即使配了备用网关，500 也不切换、原样上抛
        $transport = new ScriptedTransport([new TransportResponse(500, [], 'boom')]);

        try {
            self::client($transport)->execute('POST', self::PATH, '{"a":1}');
            self::fail('HTTP 500 应上抛');
        } catch (WopGatewayResponseException $e) {
            self::assertSame(500, $e->statusCode);
        }

        self::assertSame([self::PRIMARY . self::PATH], $transport->urls);
    }

    public function testCurlErrno28ReadTimeoutDoesNotSwitch(): void
    {
        // 黑洞监听器：内核完成 TCP 握手但永不应答 → curl 读超时 errno 28（两阶段同码）。
        // K4 fail-safe：主备均为黑洞时若错误地切换，第二次投递也超时并被包装成 K22 消息；
        // 正确行为是原始 errno 28 异常直接上抛（不发生第二次投递）
        $holes = [];
        $roots = [];
        for ($i = 0; $i < 2; $i++) {
            $srv = \stream_socket_server('tcp://127.0.0.1:0', $errNo, $errStr);
            self::assertNotFalse($srv, (string) $errStr);
            $holes[] = $srv;
            $roots[] = 'http://' . \stream_socket_get_name($srv, false);
        }

        try {
            $keys = self::keys()['rsa3072'];
            $client = new WopClient(
                new \Wop\Sdk\WopConfig('app_10012481831', 'WOP-RSA3072-SHA256', $keys['privatePkcs8B64'], $keys['publicSpkiB64']),
                new CurlTransport(new HttpClientSettings(1_000, 300, 3)),
                $roots[0],
                [$roots[1]],
                3,
            );
            $client->execute('POST', self::PATH, '{"a":1}');
            self::fail('errno 28 应上抛');
        } catch (WopTransportException $e) {
            self::assertSame(28, $e->errno, '读超时 errno 28 原样上抛');
            self::assertSame(WopTransportException::PHASE_SENT, $e->phase);
            self::assertStringNotContainsString('网关地址不可用', $e->getMessage(), '读超时不得触发 Failover（K4）');
        } finally {
            foreach ($holes as $hole) {
                \fclose($hole);
            }
        }
    }
}

