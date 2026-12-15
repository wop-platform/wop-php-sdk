<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use Wop\Sdk\Aes256Gcm;
use Wop\Sdk\Base64Url;
use Wop\Sdk\DekPayload;
use Wop\Sdk\EncryptHeader;
use Wop\Sdk\EncryptedEnvelope;
use Wop\Sdk\RsaOaep;
use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\Transport\TransportResponse;
use Wop\Sdk\WopClient;
use Wop\Sdk\WopConfig;
use Wop\Sdk\WopException;

/**
 * 统一契约：body 三类输入（none / raw / value）。
 * null 与 '' → 无 body；string → 原文 wire 字节；array/object/JsonSerializable → UTF-8 JSON wire 字节。
 * L2 必须携带非空 body（附录 O5）：归一为 none 时构造即拒。
 */
final class WopClientDtoBodyTest extends VectorCase
{
    private const PATH = '/gateway/logistics.order.query';
    private const NONCE = '0123456789abcdef0123456789abcdef';
    private const TIMESTAMP = 1774340000000;

    /** @var array<string, mixed> */
    private const DTO = ['memo' => '中文/路径', 'amount' => 100, 'nested' => ['a' => null]];

    private WopClient $client;

    protected function setUp(): void
    {
        $keys = self::keys();
        $this->client = new WopClient(new WopConfig(
            appKey: 'app_10012481831',
            securityReq: 'WOP-RSA3072-SHA256',
            privateKey: $keys['rsa3072']['privatePkcs8B64'],
            peerPublicKey: $keys['rsa3072']['publicSpkiB64'],
        ));
    }

    /** 关联数组：wireBody = json_encode 输出，digest 独立计算。 */
    public function testAssocArrayBecomesJsonWireBody(): void
    {
        $draft = $this->build(self::DTO);

        $expected = \json_encode(self::DTO, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $this->assertSame($expected, $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $expected), $draft->header('x-wop-content-digest'));
        $this->assertSame(self::DTO, \json_decode($draft->wireBody, true));
    }

    /** 列表数组（JSON 数组，非对象）。 */
    public function testListArrayBecomesJsonArray(): void
    {
        $draft = $this->build([1, 'b', ['c' => true]]);

        $expected = '[1,"b",{"c":true}]';
        $this->assertSame($expected, $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $expected), $draft->header('x-wop-content-digest'));
        $this->assertSame([1, 'b', ['c' => true]], \json_decode($draft->wireBody, true));
    }

    /** 普通对象：public 属性编码为 JSON 对象。 */
    public function testPlainObjectBecomesJsonObject(): void
    {
        $draft = $this->build((object) ['memo' => '中文/路径', 'amount' => 100]);

        $expected = '{"memo":"中文/路径","amount":100}';
        $this->assertSame($expected, $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $expected), $draft->header('x-wop-content-digest'));
        $this->assertSame(['memo' => '中文/路径', 'amount' => 100], \json_decode($draft->wireBody, true));
    }

    /** JsonSerializable：由 json_encode 原生支持。 */
    public function testJsonSerializableBecomesJsonObject(): void
    {
        $dto = new class implements \JsonSerializable {
            /** @return array<string, mixed> */
            public function jsonSerialize(): array
            {
                return ['memo' => '中文/路径', 'amount' => 100];
            }
        };
        $draft = $this->build($dto);

        $expected = '{"memo":"中文/路径","amount":100}';
        $this->assertSame($expected, $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $expected), $draft->header('x-wop-content-digest'));
        $this->assertSame(['memo' => '中文/路径', 'amount' => 100], \json_decode($draft->wireBody, true));
    }

    /** raw：字符串原样上行，绝不 JSON 引号包裹（既有调用方字节零变化）。 */
    public function testStringSentVerbatimWithoutQuoting(): void
    {
        $draft = $this->build('{"ok":true}');

        $this->assertSame('{"ok":true}', $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', '{"ok":true}'), $draft->header('x-wop-content-digest'));
    }

    /** none：null 与 '' 均不产生 digest 头，且不入 signedHeaders。 */
    public function testNullAndEmptyStringOmitDigest(): void
    {
        foreach ([null, ''] as $body) {
            $draft = $this->build($body);
            $this->assertSame('', $draft->wireBody);
            $this->assertNull($draft->header('x-wop-content-digest'));
            $this->assertNotContains(
                'x-wop-content-digest',
                \Wop\Sdk\SignHeader::parse($draft->header('x-wop-sign'))->signedHeaders
            );
        }
    }

    /** 编码失败：既有本地错误类型，签名与网络 IO 之前抛出。 */
    public function testEncodingFailureThrowsLocalErrorBeforeNetwork(): void
    {
        $transport = new RecordingTransport();
        $client = $this->clientWith($transport);

        try {
            $client->execute('POST', self::PATH, ['bad' => \NAN]);
            $this->fail('编码失败应抛 WopException');
        } catch (WopException $e) {
            $this->assertStringContainsString('JSON 编码失败', $e->getMessage());
        }
        $this->assertSame([], $transport->calls, '编码失败不得触网');
    }

    /** 编码失败：不可序列化资源句柄（config 类错误，先于签名与网络 IO）。 */
    public function testResourceEncodingFailureThrowsBeforeNetwork(): void
    {
        $handle = \fopen('php://memory', 'r');
        $transport = new RecordingTransport();
        $client = $this->clientWith($transport);
        try {
            $client->execute('POST', self::PATH, ['h' => $handle]);
            $this->fail('资源句柄应抛 WopException');
        } catch (WopException $e) {
            $this->assertStringContainsString('JSON 编码失败', $e->getMessage());
            $this->assertStringContainsString('not supported', $e->getMessage());
        } finally {
            \fclose($handle);
        }
        $this->assertSame([], $transport->calls, '编码失败不得触网');
    }

    /** 编码失败：非法 UTF-8 字节串（config 类错误，先于签名与网络 IO）。 */
    public function testInvalidUtf8EncodingFailureThrowsBeforeNetwork(): void
    {
        $transport = new RecordingTransport();
        $client = $this->clientWith($transport);
        try {
            $client->execute('POST', self::PATH, ['bad' => "\xB1\x31"]);
            $this->fail('非法 UTF-8 应抛 WopException');
        } catch (WopException $e) {
            $this->assertStringContainsString('JSON 编码失败', $e->getMessage());
            $this->assertStringContainsString('Malformed UTF-8', $e->getMessage());
        }
        $this->assertSame([], $transport->calls, '编码失败不得触网');
    }

    /** falsy 陷阱：[] 是合法 value body → wireBody 恰为 "[]"，digest 头存在并入签。 */
    public function testEmptyArrayBodyEncodedAsJsonArrayLiteral(): void
    {
        $draft = $this->build([]);

        $this->assertSame('[]', $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', '[]'), $draft->header('x-wop-content-digest'));
        $this->assertContains(
            'x-wop-content-digest',
            \Wop\Sdk\SignHeader::parse($draft->header('x-wop-sign'))->signedHeaders
        );
        $this->assertSame([], \json_decode($draft->wireBody, true));
    }

    /** L2 + none（null / ''）：构造即拒（附录 O5）。 */
    public function testL2WithoutBodyRejects(): void
    {
        foreach ([null, ''] as $body) {
            try {
                $this->build($body, 'L2');
                $this->fail('L2 无 body 应抛 WopException');
            } catch (WopException $e) {
                $this->assertSame('L2 加密需要非空 body', $e->getMessage());
            }
        }
    }

    /** L2 + []：空数组编码为 "[]" 非空，正常发信封。 */
    public function testL2EmptyArrayBodyEncryptsJsonBytes(): void
    {
        $draft = $this->build([], 'L2');

        $this->assertMatchesRegularExpression('/^\{"encrypted":"[A-Za-z0-9_-]+"\}$/', $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $draft->wireBody), $draft->header('x-wop-content-digest'));
        $this->assertSame('[]', $this->decryptL2($draft));
    }

    /** L2 + DTO：加密的是编码后字节，解出明文等于 JSON 字节。 */
    public function testL2EncryptsEncodedDtoBytes(): void
    {
        $draft = $this->build(self::DTO, 'L2');
        $expected = \json_encode(self::DTO, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $this->assertNotSame($expected, $draft->wireBody, 'L2 wire body 必为密文载体');
        $this->assertSame('sha-256 ' . \hash('sha256', $draft->wireBody), $draft->header('x-wop-content-digest'));
        $this->assertSame($expected, $this->decryptL2($draft));
    }

    /** 平台视角解 L2 信封（测试内同钥，等价平台私钥解包）。 */
    private function decryptL2(\Wop\Sdk\RequestDraft $draft): string
    {
        $encrypt = EncryptHeader::parse($draft->header('x-wop-encrypt') ?? '');
        $dek = DekPayload::decode(RsaOaep::unwrap((string) $encrypt->dek, self::keys()['rsa3072']['privatePkcs8B64']));
        return Aes256Gcm::decrypt(
            Base64Url::decode(EncryptedEnvelope::extract($draft->wireBody)),
            $dek->iv,
            $dek->key
        );
    }

    /** execute 透传 DTO：传输层收到的 body 即编码后字节。 */
    public function testExecuteSendsEncodedDtoBytes(): void
    {
        $transport = new RecordingTransport();
        $client = $this->clientWith($transport);
        try {
            $client->execute('POST', self::PATH, (object) ['memo' => '中文/路径']);
            $this->fail('桩传输返回 500 应抛网关响应异常');
        } catch (\Wop\Sdk\WopGatewayResponseException) {
            // 只关心发送了什么
        }

        $this->assertCount(1, $transport->calls);
        $this->assertSame('{"memo":"中文/路径"}', $transport->calls[0]['body']);
        $digest = null;
        foreach ($transport->calls[0]['headers'] as $line) {
            if (\str_starts_with($line, 'x-wop-content-digest: ')) {
                $digest = \substr($line, \strlen('x-wop-content-digest: '));
            }
        }
        $this->assertSame('sha-256 ' . \hash('sha256', '{"memo":"中文/路径"}'), $digest);
    }

    /** @param string|array<array-key, mixed>|object|null $body */
    private function build(string|array|object|null $body, string $level = 'L0'): \Wop\Sdk\RequestDraft
    {
        return $this->client->buildRequest('POST', self::PATH, $body, $level, self::TIMESTAMP, self::NONCE);
    }

    private function clientWith(TransportInterface $transport): WopClient
    {
        $keys = self::keys()['rsa3072'];
        return new WopClient(
            new WopConfig(
                appKey: 'app_10012481831',
                securityReq: 'WOP-RSA3072-SHA256',
                privateKey: $keys['privatePkcs8B64'],
                peerPublicKey: $keys['publicSpkiB64'],
            ),
            $transport,
            'https://gw.example.com/gateway',
        );
    }
}

/** 记录发送参数的传输桩：断言线上字节，不产生网络 IO。 */
final class RecordingTransport implements TransportInterface
{
    /** @var list<array{method: string, url: string, headers: list<string>, body: string}> */
    public array $calls = [];

    /** @param list<string> $headers */
    public function send(string $method, string $url, array $headers, string $body): TransportResponse
    {
        $this->calls[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];
        return new TransportResponse(500, [], 'stub');
    }
}
