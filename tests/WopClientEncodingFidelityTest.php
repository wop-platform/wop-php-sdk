<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use Wop\Sdk\RequestDraft;
use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\Transport\TransportResponse;
use Wop\Sdk\WopClient;
use Wop\Sdk\WopConfig;
use Wop\Sdk\WopException;

/**
 * 附录 O6：DTO 请求体的编码保真。用例逐条断言线上字节（wireBody），
 * 期望值写死，不经被测代码计算。
 */
final class WopClientEncodingFidelityTest extends VectorCase
{
    private const PATH = '/gateway/logistics.order.query';
    private const NONCE = '0123456789abcdef0123456789abcdef';
    private const TIMESTAMP = 1774340000000;
    private const UNUSABLE_PRIVATE_KEY = 'not-a-key';

    private string|false $xdebugNestingLevel = false;
    private WopClient $client;

    protected function setUp(): void
    {
        // Xdebug develop 模式在 512 帧中止脚本，深度上限用例需要越过它
        if (\extension_loaded('xdebug')) {
            $this->xdebugNestingLevel = \ini_set('xdebug.max_nesting_level', '4096');
        }
        $keys = self::keys()['rsa3072'];
        $this->client = new WopClient(new WopConfig(
            appKey: 'app_10012481831',
            securityReq: 'WOP-RSA3072-SHA256',
            privateKey: $keys['privatePkcs8B64'],
            peerPublicKey: $keys['publicSpkiB64'],
        ));
    }

    protected function tearDown(): void
    {
        if (\extension_loaded('xdebug')) {
            \ini_set('xdebug.max_nesting_level', (string) $this->xdebugNestingLevel);
        }
    }

    /**
     * 跨语言向量 V1–V14 中适用于 PHP 的行，外加 PHP 专有边界。
     *
     * @return iterable<string, array{mixed, string}>
     */
    public static function wireVectors(): iterable
    {
        $wall = new \DateTimeZone('+08:00');
        yield 'V1 毫秒为零：不带小数' => [
            ['when' => new \DateTime('2026-12-15 17:00:00.000', $wall)],
            '{"when":"2026-12-15 17:00:00"}',
        ];
        yield 'V2 毫秒非零：三位小数' => [
            ['when' => new \DateTime('2026-12-15 17:00:00.123', $wall)],
            '{"when":"2026-12-15 17:00:00.123"}',
        ];
        yield 'V3 亚毫秒截断' => [
            ['when' => new \DateTimeImmutable('2026-12-15 17:00:00.123456', $wall)],
            '{"when":"2026-12-15 17:00:00.123"}',
        ];
        yield 'V4 UTC 换算到 +08:00' => [
            ['when' => new \DateTime('2026-12-15 09:00:00Z')],
            '{"when":"2026-12-15 17:00:00"}',
        ];
        yield 'V5 负偏移换算到 +08:00' => [
            ['when' => new \DateTime('2026-12-15 04:00:00-05:00')],
            '{"when":"2026-12-15 17:00:00"}',
        ];
        yield 'V6 换算跨日' => [
            ['when' => new \DateTime('2026-12-15 20:00:00Z')],
            '{"when":"2026-12-16 04:00:00"}',
        ];
        yield 'V7 PHP 无纯日期类型：午夜仍是日期时间' => [
            ['day' => new \DateTime('2026-12-15 00:00:00', $wall)],
            '{"day":"2026-12-15 00:00:00"}',
        ];
        yield 'V8–V10 PHP 无十进制类型：十进制以字符串上线，数字原样' => [
            ['amount' => '1.10', 'rate' => '0.0000001', 'big' => '1E+21'],
            '{"amount":"1.10","rate":"0.0000001","big":"1E+21"}',
        ];
        yield 'V11 int64 原样' => [['id' => 1234567890123456789], '{"id":1234567890123456789}'];
        yield '亚秒非零但毫秒截断为零：仍追加 .000' => [
            ['when' => new \DateTime('2026-12-15 17:00:00.000500', $wall)],
            '{"when":"2026-12-15 17:00:00.000"}',
        ];
        yield 'DateTime 子类同样换算' => [
            ['when' => new WallClockDate('2026-12-15 09:00:00Z')],
            '{"when":"2026-12-15 17:00:00"}',
        ];
        yield '顶层就是日期时间：编码为 JSON 字符串' => [
            new \DateTimeImmutable('2026-12-15 09:00:00Z'),
            '"2026-12-15 17:00:00"',
        ];
        yield '同一数组多个日期时间，分布在嵌套数组与对象属性' => [
            [
                'start' => new \DateTime('2026-12-15 09:00:00Z'),
                'span' => ['end' => new \DateTimeImmutable('2026-12-15 10:00:00Z')],
                'dto' => (object) ['at' => new \DateTime('2026-12-15 11:00:00Z')],
                'memo' => '中文/路径',
            ],
            '{"start":"2026-12-15 17:00:00","span":{"end":"2026-12-15 18:00:00"},'
            . '"dto":{"at":"2026-12-15 19:00:00"},"memo":"中文/路径"}',
        ];
        yield '整数键属性里的日期时间' => [
            (object) [new \DateTime('2026-12-15 09:00:00Z'), 'x'],
            '{"0":"2026-12-15 17:00:00","1":"x"}',
        ];
        // O6.4 年份范围：换算到 +08:00 后的年份须在 0001–9999 内
        yield '年份上边界：UTC 9999-12-31 15:59:59 换算后仍是 9999 年' => [
            ['when' => new \DateTime('9999-12-31 15:59:59', new \DateTimeZone('UTC'))],
            '{"when":"9999-12-31 23:59:59"}',
        ];
        yield '年份下边界：0001-01-01 00:00:00 +08:00' => [
            ['when' => new \DateTimeImmutable('0001-01-01 00:00:00', $wall)],
            '{"when":"0001-01-01 00:00:00"}',
        ];
        yield '空 stdClass 输出 {}' => [['dto' => new \stdClass()], '{"dto":{}}'];
        // O6.5：一个属性都没有的对象是合法的空对象，编码成 {} 不丢数据
        yield '空匿名类输出 {}' => [['m' => new class {}], '{"m":{}}'];
        yield '属性全是未初始化 typed 属性的对象输出 {}' => [['m' => new UninitializedDto()], '{"m":{}}'];
        yield '空 ArrayObject 输出 {}' => [['m' => new \ArrayObject([])], '{"m":{}}'];
        yield '空 ArrayIterator 输出 {}' => [['m' => new \ArrayIterator([])], '{"m":{}}'];
        yield 'BackedEnum 输出 backing 值' => [
            ['status' => Status::Paid, 'level' => Level::Three],
            '{"status":"PAID","level":3}',
        ];
        yield 'JsonSerializable 对象输出不变' => [['dto' => new MemoDto()], '{"dto":{"memo":"x"}}'];
        yield 'JsonSerializable 带公开日期属性：仍走 jsonSerialize 返回值' => [
            ['dto' => new MemoWithDateDto()],
            '{"dto":{"memo":"x"}}',
        ];
        yield '混合可见性：只出公开属性' => [['dto' => new HalfHiddenDto()], '{"dto":{"count":3}}'];
        yield 'ArrayObject 嵌套：storage 原样编码' => [
            ['s' => new \ArrayObject(['a' => 1])],
            '{"s":{"a":1}}',
        ];
        $leaf = (object) ['v' => 1];
        yield '同一对象出现在兄弟位置不是环' => [['l' => $leaf, 'r' => $leaf], '{"l":{"v":1},"r":{"v":1}}'];
    }

    /**
     * 无法忠实编码的值：配置类错误，文案逐条写死断言。
     *
     * @return iterable<string, array{mixed, string}>
     */
    public static function rejectedBodies(): iterable
    {
        $self = new \stdClass();
        $self->me = $self;
        $outer = new \stdClass();
        $inner = new \stdClass();
        $outer->inner = $inner;
        $inner->outer = $outer;
        $reference = ['a' => 1];
        $reference['self'] = &$reference;
        yield '属性全部 private/protected 的对象' => [
            new HiddenDto(),
            'body 含无法编码为 JSON 的对象（无公开属性）: ' . HiddenDto::class,
        ];
        yield 'private 属性加未初始化的公开属性：仍无公开属性' => [
            new SealedDto(),
            'body 含无法编码为 JSON 的对象（无公开属性）: ' . SealedDto::class,
        ];
        yield '闭包' => [['f' => static fn () => 1], 'body 含无法编码为 JSON 的闭包'];
        yield '纯枚举' => [
            ['status' => PureStatus::On],
            'body JSON 编码失败: Non-backed enums have no default serialization',
        ];
        yield '对象自环' => [$self, 'body 存在循环引用: stdClass'];
        yield '对象互环' => [$outer, 'body 存在循环引用: stdClass'];
        yield '数组引用环' => [$reference, 'body 嵌套深度超过 512 层'];
        yield 'V12 NaN' => [['x' => \NAN], 'body JSON 编码失败: Inf and NaN cannot be JSON encoded'];
        yield 'V12 +Inf' => [['x' => \INF], 'body JSON 编码失败: Inf and NaN cannot be JSON encoded'];
        yield 'V12 -Inf' => [['x' => -\INF], 'body JSON 编码失败: Inf and NaN cannot be JSON encoded'];
        yield 'V14 资源句柄' => [['h' => \fopen('php://memory', 'r')], 'body JSON 编码失败: Type is not supported'];
        $wall = new \DateTimeZone('+08:00');
        $utc = new \DateTimeZone('UTC');
        yield '年份 0：DateTime' => [
            ['when' => new \DateTime('0000-12-15 17:00:00', $wall)],
            'body 日期时间换算到 +08:00 后年份 0 超出 0001–9999',
        ];
        yield '年份 0：DateTimeImmutable' => [
            ['when' => new \DateTimeImmutable('0000-12-15 17:00:00', $wall)],
            'body 日期时间换算到 +08:00 后年份 0 超出 0001–9999',
        ];
        yield '换算到 +08:00 后进入 10000 年：UTC 9999-12-31 20:00:00（DateTime）' => [
            ['when' => new \DateTime('9999-12-31 20:00:00', $utc)],
            'body 日期时间换算到 +08:00 后年份 10000 超出 0001–9999',
        ];
        yield '换算到 +08:00 后进入 10000 年：UTC 9999-12-31 20:00:00（DateTimeImmutable）' => [
            ['when' => new \DateTimeImmutable('9999-12-31 20:00:00', $utc)],
            'body 日期时间换算到 +08:00 后年份 10000 超出 0001–9999',
        ];
        yield '负年份：DateTime' => [
            ['when' => (new \DateTime('17:00:00', $wall))->setDate(-1, 12, 15)],
            'body 日期时间换算到 +08:00 后年份 -1 超出 0001–9999',
        ];
        yield '负年份：DateTimeImmutable' => [
            ['when' => (new \DateTimeImmutable('17:00:00', $wall))->setDate(-1, 12, 15)],
            'body 日期时间换算到 +08:00 后年份 -1 超出 0001–9999',
        ];
        yield '换算到 +08:00 后进入 0 年：0001-01-01 00:00:00+09:00（DateTime）' => [
            ['when' => new \DateTime('0001-01-01 00:00:00+09:00')],
            'body 日期时间换算到 +08:00 后年份 0 超出 0001–9999',
        ];
        yield '换算到 +08:00 后进入 0 年：0001-01-01 00:00:00+09:00（DateTimeImmutable）' => [
            ['when' => new \DateTimeImmutable('0001-01-01 00:00:00+09:00')],
            'body 日期时间换算到 +08:00 后年份 0 超出 0001–9999',
        ];
    }

    #[DataProvider('wireVectors')]
    public function testWireBytesMatchContract(mixed $body, string $expected): void
    {
        $draft = $this->build($body);

        $this->assertSame($expected, $draft->wireBody);
        $this->assertSame('sha-256 ' . \hash('sha256', $expected), $draft->header('x-wop-content-digest'));
    }

    #[DataProvider('rejectedBodies')]
    public function testUnencodableBodyIsRejectedBeforeSigningAndNetwork(mixed $body, string $message): void
    {
        $this->assertRejectedBeforeSigning($body, $message);
    }

    /** 对照：同一私钥不可用的客户端遇到合法 body 会走到签名，抛的是 RSA 私钥解析失败。 */
    public function testUnusablePrivateKeyReachesSigningForValidBody(): void
    {
        $transport = new NetworkSpyTransport();

        try {
            $this->clientWithUnusablePrivateKey($transport)->execute('POST', self::PATH, ['memo' => 'x']);
            $this->fail('签名应失败');
        } catch (WopException $e) {
            $this->assertStringStartsWith('RSA 私钥解析失败', $e->getMessage());
        }
        $this->assertSame([], $transport->calls);
    }

    /** V13 二进制浮点保持标准库表示：只断言往返相等，不断言字节。 */
    public function testBinaryFloatRoundTrips(): void
    {
        $wire = $this->build(['ratio' => 0.1, 'tiny' => 0.0000001, 'huge' => 1.0E+21])->wireBody;

        $this->assertSame([0.1, 0.0000001, 1.0E+21], \array_values(\json_decode($wire, true)));
    }

    /** 深度上限与 json_encode 自身的 512 层一致：512 层照常编码，第 513 层拒绝。 */
    public function testBodyDepthLimitMatchesEncoder(): void
    {
        // 深层结构不进数据提供器：Xdebug develop 模式下 PHPUnit 构建套件时逐层遍历数据集
        $arrays = 1;
        $objects = 1;
        for ($i = 0; $i < 513; $i++) {
            $arrays = [$arrays];
            $objects = (object) ['a' => $objects];
        }

        $this->assertRejectedBeforeSigning($arrays, 'body 嵌套深度超过 512 层');
        $this->assertRejectedBeforeSigning($objects, 'body 嵌套深度超过 512 层');
        $this->assertSame(\str_repeat('[', 512) . '1' . \str_repeat(']', 512), $this->build($arrays[0])->wireBody);
        $this->assertSame(\str_repeat('{"a":', 512) . '1' . \str_repeat('}', 512), $this->build($objects->a)->wireBody);
    }

    /** 归一不回头改写调用方数据：引用槽位指向的变量、对象属性与原数组保持原值。 */
    public function testNormalizationDoesNotWriteThroughReferences(): void
    {
        $at = new \DateTime('2026-12-15 17:00:00', new \DateTimeZone('+08:00'));
        $body = ['memo' => 'x'];
        $body['at'] = &$at;
        $dto = new OpenDto();
        $dto->at = &$at;

        $draft = $this->build(['array' => $body, 'object' => $dto]);

        $this->assertSame(
            '{"array":{"memo":"x","at":"2026-12-15 17:00:00"},"object":{"at":"2026-12-15 17:00:00"}}',
            $draft->wireBody
        );
        $this->assertInstanceOf(\DateTime::class, $at);
        $this->assertSame($at, $dto->at);
        $this->assertSame($at, $body['at']);
        $this->assertSame('2026-12-15 17:00:00', $at->format('Y-m-d H:i:s'));
    }

    private function build(mixed $body): RequestDraft
    {
        return $this->client->buildRequest('POST', self::PATH, $body, 'L0', self::TIMESTAMP, self::NONCE);
    }

    /**
     * 断言 body 在签名与网络 IO 之前被拒：私钥不可用的客户端一旦走到签名，
     * 抛出的就是 RSA 私钥解析失败而不是这里的配置类错误。
     */
    private function assertRejectedBeforeSigning(mixed $body, string $message): void
    {
        $transport = new NetworkSpyTransport();

        try {
            $this->clientWithUnusablePrivateKey($transport)->execute('POST', self::PATH, $body);
            $this->fail('无法编码的 body 应抛 WopException');
        } catch (WopException $e) {
            $this->assertSame($message, $e->getMessage());
        }
        $this->assertSame([], $transport->calls, '编码失败不得触网');
    }

    private function clientWithUnusablePrivateKey(TransportInterface $transport): WopClient
    {
        return new WopClient(
            new WopConfig(
                appKey: 'app_10012481831',
                securityReq: 'WOP-RSA3072-SHA256',
                privateKey: self::UNUSABLE_PRIVATE_KEY,
                peerPublicKey: self::keys()['rsa3072']['publicSpkiB64'],
            ),
            $transport,
            'https://gw.example.com/gateway',
        );
    }
}

/** 属性全部不公开：json_encode 会把它静默编成 {}。 */
final class HiddenDto
{
    private int $amount = 100;

    protected string $memo = 'x';
}

/** 一个属性都没有：json_encode 编成 {}，不丢数据。 */
final class UninitializedDto
{
    public ?int $x;
}

/** private 属性被过滤、公开属性未初始化：json_encode 只出 {}。 */
final class SealedDto
{
    private int $amount = 100;

    public ?int $x;
}

/** 私有属性按 json_encode 既有语义不上线。 */
final class HalfHiddenDto
{
    private int $amount = 100;

    public int $count = 3;
}

final class OpenDto
{
    public mixed $at = null;
}

final class MemoDto implements \JsonSerializable
{
    /** @return array<string, string> */
    public function jsonSerialize(): array
    {
        return ['memo' => 'x'];
    }
}

/** 带公开日期属性的 JsonSerializable：json_encode 走 jsonSerialize()，不编公开属性。 */
final class MemoWithDateDto implements \JsonSerializable
{
    public \DateTime $at;

    public function __construct()
    {
        $this->at = new \DateTime('2026-12-15 09:00:00Z');
    }

    /** @return array<string, string> */
    public function jsonSerialize(): array
    {
        return ['memo' => 'x'];
    }
}

final class WallClockDate extends \DateTime
{
}

enum PureStatus
{
    case On;
}

enum Status: string
{
    case Paid = 'PAID';
}

enum Level: int
{
    case Three = 3;
}

/** 记录发送参数的传输桩：断言是否发起网络 IO，不产生真实 IO。 */
final class NetworkSpyTransport implements TransportInterface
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
