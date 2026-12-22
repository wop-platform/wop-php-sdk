<?php

declare(strict_types=1);

namespace Wop\Sdk;

use Wop\Sdk\Config\ConfigValidator;
use Wop\Sdk\Config\WopSdkConfig;
use Wop\Sdk\Config\WopConfigLoader;
use Wop\Sdk\Transport\TransportFactory;
use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\Transport\TransportResponse;

/**
 * WOP 商户客户端：协议核心入口。
 *
 * 出向：buildRequest（L0 明文 / L2 数字信封）→ RequestDraft
 * 入向：verifyResponse / verifyCallback — F6 顺序固定：
 *   结构前置校验 → 验签 → digest 复核 → DEK 解包 → alg 族比对 → bulk 解密；
 *   验签/解密失败对外模糊（I7），解析/格式/一致性类失败语义明确（10.2）。
 */
final class WopClient
{
    public const DEFAULT_EXPIRED_SECONDS = 1800;
    private const HEADER_APPKEY = 'x-wop-appkey';
    private const HEADER_TIMESTAMP = 'x-wop-timestamp';
    private const HEADER_NONCE = 'x-wop-nonce';
    private const HEADER_SIGN = 'x-wop-sign';
    private const HEADER_ENCRYPT = 'x-wop-encrypt';
    private const HEADER_CONTENT_DIGEST = 'x-wop-content-digest';
    private const HEADER_REQUEST_ID = 'x-wop-request-id';

    /** 子商户身份头（ISV D-13）：值 = 子商户 plf_co_id，存在即必须纳入 signedHeaders；缺席 = 应用自身身份（AC-20）。 */
    private const HEADER_SUB_MCH_ID = 'x-wop-sub-mch-id';

    /** 稳定对外文案（interop canonical class 映射锚点，I7 模糊类）。 */
    public const REASON_SIGN_FAIL = '签名验证失败';
    public const REASON_DIGEST_MISMATCH = '摘要不匹配';
    public const REASON_DECRYPT_FAIL = '解密失败';
    public const REASON_DEK_ALG_MISMATCH = 'DEK 报文算法与套件不符';

    private const OAEP_SEED_BYTES = 32;

    /** 与 json_encode 自身的栈深上限一致；预走查据此截断引用环，不陷入无限递归。 */
    private const MAX_BODY_DEPTH = 512;

    private static ?self $defaultClient = null;

    /**
     * 出向日志钩子（附录 I/I3 日志义务）：签名后以 info 级打印最终 x-wop-request-id 值
     * （非敏感，豁免脱敏）。null → 缺省 error_log；测试/编排可整体替换。
     */
    public static ?\Closure $outboundLogger = null;

    /**
     * 以不可变配置装配客户端（securityReq 已在 WopConfig 构造期固化为 Suite）。
     *
     * @param list<string> $backupServerRoots Failover 备用网关（有序，§7.3）
     * @param int          $maxRetryCount     跨网关重试上限；0 = 不切换
     */
    public function __construct(
        private readonly WopConfig $config,
        private readonly ?TransportInterface $transport = null,
        private readonly ?string $serverRoot = null,
        private readonly array $backupServerRoots = [],
        private readonly int $maxRetryCount = 0,
    ) {
        if ($this->maxRetryCount < 0) {
            // 负值让 $maxAttempts ≤ 0：一次请求都不发，构造期即拒
            throw WopException::configuration('maxRetryCount 须非负');
        }
    }

    /** 惰性加载默认客户端：loadDefault → 传输发现 → 构造（§5 K15）。 */
    public static function defaultClient(): self
    {
        if (self::$defaultClient !== null) {
            return self::$defaultClient;
        }
        self::$defaultClient = self::fromConfig(WopConfigLoader::loadDefault());
        return self::$defaultClient;
    }

    /** 显式配置构造（不进默认实例缓存，§5）。 */
    public static function fromConfig(WopSdkConfig $sdkConfig): self
    {
        // 传输设置（httpClient 超时）随配置装配；非默认 expiredSeconds 透传出向签名（Sourcery CR）
        $transport = $sdkConfig->transport ?? TransportFactory::discover($sdkConfig->httpClient);
        $protocolConfig = new WopConfig(
            $sdkConfig->appKey,
            $sdkConfig->suite,
            $sdkConfig->merchantPrivateKey,
            $sdkConfig->platformPublicKey,
            expiredSeconds: $sdkConfig->expiredSeconds,
        );
        return new self(
            $protocolConfig,
            $transport,
            $sdkConfig->serverRoot,
            $sdkConfig->backupServerRoots,
            $sdkConfig->httpClient->maxRetryCount,
        );
    }

    /** 丢弃默认实例；轮换须先 {@see WopConfigLoader::clearCache()}（§5 K26）。 */
    public static function resetDefault(): void
    {
        self::$defaultClient = null;
    }

    /**
     * 一站式调用：buildRequest → send → 非 2xx 拦截 → verifyResponse（§2）。
     *
     * @param string|array<array-key, mixed>|object|null $body 见 {@see self::buildRequest()}
     * @param array<string, mixed> $overrides 请求级覆盖（§6/K24）：仅支持 `serverRoot` 键，
     *        多余键即拒；设置后本笔候选集 = [归一化后的覆盖地址]，Failover 关闭
     */
    public function execute(
        string $method,
        string $path,
        string|array|object|null $body = null,
        string $level = EncryptHeader::LEVEL_L0,
        ?string $requestId = null,
        ?string $subMchId = null,
        array $overrides = [],
        ApiEnvironment|ApiVersion|null $apiRoute = null,
    ): VerifyResult {
        if ($this->transport === null || $this->serverRoot === null) {
            throw WopException::configuration('未配置传输，无法 execute');
        }
        ConfigValidator::validateApiPath($path);
        $overrideServerRoot = self::resolveOverrideServerRoot($overrides);
        $draft = $this->buildRequest($method, $path, $body, $level, requestId: $requestId, subMchId: $subMchId, apiRoute: $apiRoute);
        $headerLines = [];
        foreach ($draft->headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }
        $response = $this->sendWithFailover($draft, $headerLines, $overrideServerRoot);
        if (!$response->isSuccess()) {
            throw new WopGatewayResponseException($response->statusCode, $response->body);
        }
        return $this->verifyResponse($response->headers, $response->body, $draft->path, $draft->method);
    }

    /**
     * 请求级 serverRoot 覆盖解析（§6.2/§6.3/K24）：多余键拒绝；未设置或空白 → 沿用全局；
     * 非法值调用期即抛 configuration，校验归一与构造期 validateGatewayUrl 同口径。
     *
     * @param array<string, mixed> $overrides
     */
    private static function resolveOverrideServerRoot(array $overrides): ?string
    {
        if ($overrides === []) {
            return null;
        }
        foreach ($overrides as $key => $value) {
            if ($key !== 'serverRoot') {
                throw WopException::configuration('不支持的请求级覆盖项: ' . $key);
            }
        }
        $root = $overrides['serverRoot'];
        if ($root === null) {
            return null;
        }
        if (!\is_string($root)) {
            throw WopException::configuration('请求级覆盖 serverRoot 须为字符串');
        }
        if (\trim($root) === '') {
            return null;
        }
        return ConfigValidator::validateGatewayUrl($root, 'serverRoot');
    }

    /**
     * 按候选集投递，仅在 pre-send 失败时切下一台（§7.3/K4）。
     *
     * 签名覆盖的是 path 而非 host，故同一份 draft 可投递到任意候选网关，
     * 重试不改变签名语义。读超时（请求体已发出）、HTTP 状态码、协议类错误
     * 一律不重试——非幂等 POST 重复提交风险。
     *
     * @param list<string> $headerLines 已格式化的头行（签名头在各候选间完全一致）
     * @param string|null  $overrideServerRoot 请求级覆盖地址（已归一）；非 null 时候选集整组替换、本笔关闭 Failover（K3）
     */
    private function sendWithFailover(RequestDraft $draft, array $headerLines, ?string $overrideServerRoot = null): TransportResponse
    {
        \assert($this->transport !== null && $this->serverRoot !== null);
        $candidates = $overrideServerRoot !== null
            ? [$overrideServerRoot]
            : self::failoverCandidates($this->serverRoot, $this->backupServerRoots);
        // 单候选（未配备用网关或请求级覆盖）：单次投递并显式下发该地址（不依赖构造期 baseUrl）；
        // 底层异常原样上抛（不发生 Failover，不产生 K22 消息）
        if (\count($candidates) <= 1) {
            $url = ConfigValidator::joinUrl($candidates[0] ?? $this->serverRoot, $draft->path);
            return $this->transport->send($draft->method, $url, $headerLines, $draft->wireBody);
        }
        $maxAttempts = 1 + \min($this->maxRetryCount, \max(0, \count($candidates) - 1));
        $last = null;
        $attempted = 0;
        foreach ($candidates as $root) {
            if ($attempted >= $maxAttempts) {
                break;
            }
            $attempted++;
            try {
                $url = ConfigValidator::joinUrl($root, $draft->path);
                return $this->transport->send($draft->method, $url, $headerLines, $draft->wireBody);
            } catch (WopTransportException $e) {
                if ($e->phase !== WopTransportException::PHASE_CONNECT) {
                    throw $e;
                }
                $last = $e;
            }
        }
        throw new WopTransportException(
            self::exhaustedMessage($attempted, \count($candidates), $this->maxRetryCount),
            WopTransportException::PHASE_CONNECT,
            null,
            $last,
        );
    }

    /**
     * 网关根地址归一：redirect 到配置层同口径（host 小写、去默认端口、去尾斜杠）。
     * 解析失败（直接构造绕过校验）时仅回环 http 测试地址退回仅去尾斜杠，其余按配置校验异常上抛。
     */
    private static function normalizeGatewayRoot(string $root, string $fieldName): string
    {
        $trimmed = \trim($root);
        if ($trimmed === '') {
            return '';
        }
        try {
            $normalized = ConfigValidator::validateGatewayUrl($trimmed, $fieldName);
        } catch (WopException $e) {
            // 回退只留给回环 http 测试地址；含 @、空主机、反斜杠、非回环等其余地址按配置校验抛出
            if (str_contains($trimmed, '@') || !self::isLoopbackHttpRoot($trimmed)) {
                throw $e;
            }
            return \rtrim($trimmed, '/');
        }
        $normalized = \rtrim($normalized, '/');
        // 显式默认端口与省略等价（https://gw:443/x ≡ https://gw/x）
        return \preg_replace('#^https://([^/]+):443(/|$)#', 'https://$1$2', $normalized) ?? $normalized;
    }

    /** 回环 http 测试地址：scheme=http、host 为 127.0.0.1/localhost/::1、端口合法、无 query/fragment/控制字符。 */
    private static function isLoopbackHttpRoot(string $root): bool
    {
        if (\preg_match('/[\x00-\x1F\x7F]/', $root) === 1) {
            return false;
        }
        $parts = \parse_url($root);
        if (!\is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return false;
        }
        if (\strcasecmp($parts['scheme'], 'http') !== 0 || isset($parts['query']) || isset($parts['fragment'])) {
            return false;
        }
        if (isset($parts['port']) && (!\is_int($parts['port']) || $parts['port'] < 1 || $parts['port'] > 65535)) {
            return false;
        }
        $host = \strtolower($parts['host']);

        return \in_array($host, ['127.0.0.1', 'localhost', '::1', '[::1]'], true)
            && !\str_contains($parts['host'], '\\');
    }

    /**
     * 候选集：主网关固定优先 + 备用有序，去重保序（§7.3）。
     *
     * @param list<string> $backups
     * @return list<string>
     */
    private static function failoverCandidates(string $primary, array $backups): array
    {
        $out = [];
        $seen = [];
        // 与配置层 validateGatewayUrl 同口径归一（host 小写、去默认端口、去尾斜杠）：
        // 直接构造 WopClient 不经该层，同一台网关的两种写法会各占一次重试预算
        foreach ([$primary, ...$backups] as $index => $raw) {
            $root = self::normalizeGatewayRoot((string) $raw, $index === 0 ? 'serverRoot' : 'backupServerRoots[' . ($index - 1) . ']');
            if ($root === '' || isset($seen[$root])) {
                continue;
            }
            $seen[$root] = true;
            $out[] = $root;
        }
        return $out;
    }

    /** K22：耗尽消息区分「全部候选已尝试」与「达重试上限」。 */
    private static function exhaustedMessage(int $attempted, int $candidateCount, int $maxRetry): string
    {
        if ($attempted < $candidateCount) {
            return '网关地址不可用（已尝试 ' . $attempted . ' 个，已达重试上限 ' . $maxRetry . '）';
        }
        return '全部网关地址不可用（已尝试 ' . $attempted . ' 个）';
    }

    /**
     * 构造已签名请求（可重放生成：同输入同输出，F9 随机量可注入）。
     *
     * @param string|array<array-key, mixed>|object|null $body 业务明文：null/'' = 无 body（digest 头缺席，D2）；
     *        string 原样作为 wire body（绝不 JSON 引号包裹）；array/object（含 JsonSerializable）
     *        编码为 UTF-8 JSON 后作为 wire body：DateTimeInterface 换算为 +08:00 墙钟（附录 O6.4），
     *        无忠实 JSON 表示的值即抛 configuration 类
     * @param string      $level       L0 | L2（L2 需要非空 body，none 构造即拒，附录 O5）
     * @param int|null    $timestampMs 13 位毫秒时间戳（缺省当前时间，F9）
     * @param string|null $nonce       32 位随机串（缺省 CSPRNG 生成，F9）
     * @param \Closure(int): string|null $random 确定性随机源（联调用；生产禁用——IV 复用即 I4 违规）。
     *        消费顺序合同（wop-specs/interop/v1）：[16B nonce 池（nonce 已注入时跳过）]
     *        [32B CEK][12B IV][32B OAEP seed]——跨仓 build 字节级复现依赖此序
     * @param string|null $requestId   商户请求标识（附录 I：x-wop-request-id 透传头，恒不入签；
     *        须为不含个人数据的不透明关联标识）。null/空白 → 缺省生成 UUID 去连字符（头恒存在），
     *        显式传值 trim 后原值上行；控制字符（trim 前扫描）与超长（trim 后 UTF-8 字节 > 128）即拒
     * @param string|null $subMchId    ISV 子商户身份（D-13：x-wop-sub-mch-id，值 = 子商户 plf_co_id）。
     *        签名前写入并自动纳入 signedHeaders；null/空白 = 应用自身身份（头缺席，AC-20 零回归）；
     *        可打印 ASCII、无内部空白、trim 后 ≤128，违规构造即拒
     */
    public function buildRequest(
        string $method,
        string $path,
        string|array|object|null $body = null,
        string $level = EncryptHeader::LEVEL_L0,
        ?int $timestampMs = null,
        ?string $nonce = null,
        ?\Closure $random = null,
        ?string $requestId = null,
        ?string $subMchId = null,
        ApiEnvironment|ApiVersion|null $apiRoute = null,
    ): RequestDraft {
        EncryptHeader::validateLevel($level);
        $payload = self::normalizeBody($body);
        // 附录 I/I2：requestId 构造即校验（fail-fast，不延迟到发送前）
        $resolvedRequestId = RequestId::resolve($requestId);
        // ISV D-13：子商户身份头构造即校验（fail-fast，与 requestId 同链）
        $resolvedSubMchId = SubMchId::resolve($subMchId);
        $isL2 = \strcasecmp($level, EncryptHeader::LEVEL_L2) === 0;
        if ($isL2 && $payload === null) {
            throw WopException::configuration('L2 加密需要非空 body');
        }
        $random ??= static fn (int $length): string => \random_bytes($length);

        $headers = [
            self::HEADER_APPKEY => $this->config->appKey,
            self::HEADER_TIMESTAMP => (string) ($timestampMs ?? $this->currentMillis()),
            self::HEADER_NONCE => $nonce ?? \bin2hex($random(16)),
        ];
        // 子商户身份头在签名前写入：signedHeaders 取当前头集合，自动入签（ISV D-13）
        if ($resolvedSubMchId !== null) {
            $headers[self::HEADER_SUB_MCH_ID] = $resolvedSubMchId;
        }

        // L2：信封加密（CSPRNG DEK + IV），wire body = {"encrypted":"<base64url(ciphertext||tag)>"}
        // （线上信封契约与网关 CryptoFilter 一致，L2 线上体恒为 JSON）
        if ($isL2) {
            $dek = new DekPayload(
                $this->config->suite->dekAlg,
                $random(Aes256Gcm::KEY_BYTES),
                $random(Aes256Gcm::IV_BYTES),
            );
            $result = Aes256Gcm::encrypt($payload, $dek->key, $dek->iv);
            $wireBody = EncryptedEnvelope::wrap(Base64Url::encode($result->cipherTag));
            $headers[self::HEADER_ENCRYPT] = EncryptHeader::build(
                EncryptHeader::LEVEL_L2,
                RsaOaep::wrap($dek->encode(), $this->config->peerPublicKey, $random(self::OAEP_SEED_BYTES))
            );
        } else {
            $wireBody = $payload ?? '';
        }

        // D2：有 wire body 必产 digest 且必入 signedHeaders（I1）；无 body 缺席
        if ($wireBody !== '') {
            $headers[self::HEADER_CONTENT_DIGEST] = ContentDigest::build($wireBody, $this->config->suite);
        }

        $expiredSeconds = $this->config->expiredSeconds ?? self::DEFAULT_EXPIRED_SECONDS;
        $canonical = CanonicalRequest::build(
            'v1/' . $expiredSeconds,
            $method,
            $path,
            '',
            CanonicalRequest::canonicalHeaders($headers)
        );
        $signature = RsaSigner::sign($canonical, $this->config->privateKey);
        $signedNames = \array_keys($headers);
        \sort($signedNames, SORT_STRING); // signedHeaders 段按名称排序（跨仓字节级一致）
        $headers[self::HEADER_SIGN] = SignHeader::build(
            $this->config->suite->securityReq,
            $expiredSeconds,
            $signedNames,
            $signature
        );
        // requestId 透传头（附录 I）：在签名落盘**之后**写入，保证不在 signedHeaders 冻结清单中；
        // 商户未传（含 trim 后为空）→ 缺省生成，最终头恒存在
        $headers[self::HEADER_REQUEST_ID] = $resolvedRequestId ?? RequestId::generate();
        if ($apiRoute instanceof ApiEnvironment) {
            $headers['x-wop-api-env'] = $apiRoute->value;
        } elseif ($apiRoute instanceof ApiVersion) {
            $headers['x-wop-api-ver'] = (string) $apiRoute->value;
        }
        // 附录 I/I3 日志义务：info 级打印最终透传头值，供网关 AccessLog 关联排查
        $line = self::HEADER_REQUEST_ID . '=' . $headers[self::HEADER_REQUEST_ID] . ' ' . \strtoupper($method) . ' ' . $path;
        if (self::$outboundLogger !== null) {
            (self::$outboundLogger)($line);
        } else {
            // 缺省写 stderr（对齐 Java JUL/Go log 缺省行为；不污染 stdout 协议输出）
            @\file_put_contents('php://stderr', $line . PHP_EOL);
        }
        return new RequestDraft(\strtoupper($method), $path, $headers, $wireBody);
    }

    /**
     * 验证平台同步响应（canonical URI 取网关 API 路径）。
     *
     * @param array<string, string> $headers
     */
    public function verifyResponse(array $headers, string $body, string $gatewayPath, string $method = 'POST'): VerifyResult
    {
        return $this->verify($headers, $body, $gatewayPath, $method);
    }

    /**
     * 验证平台异步回调（canonical URI 取回调 URL 的 path，不含 query）。
     *
     * @param array<string, string> $headers
     */
    public function verifyCallback(array $headers, string $body, string $callbackUrl): VerifyResult
    {
        $path = (string) \parse_url($callbackUrl, PHP_URL_PATH);
        return $this->verify($headers, $body, $path === '' ? '/' : $path, 'POST');
    }

    /**
     * F6：结构前置校验 → 验签 → digest 复核 → DEK 解包 → alg 族比对（解包后、bulk 解密前）
     * → 信封提取 → bulk 解密。
     *
     * @param array<string, string> $headers
     */
    private function verify(array $headers, string $body, string $canonicalPath, string $method): VerifyResult
    {
        // 0. 头解析与套件装配（解析类/支持类失败语义明确）
        try {
            $signHeader = $this->header($headers, self::HEADER_SIGN) ?? '';
            $parsed = SignHeader::parse($signHeader);
            $suite = Suite::parse($parsed->securityReq);
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        // 响应套件与客户端装配套件一致性（公开结构知识，明确）
        if ($suite->securityReq !== $this->config->suite->securityReq) {
            return VerifyResult::fail(
                '响应套件 ' . $suite->securityReq . ' 与客户端配置 ' . $this->config->suite->securityReq . ' 不符'
            );
        }

        // 1. 结构前置校验（公开协议知识，明确拒绝；均不依赖密钥，先于验签）：
        //    D2 有 body 必传 digest、I1 digest 必入 signedHeaders、D2 反向无 body 不携带
        $hasBody = $body !== '';
        $digestHeader = $this->header($headers, self::HEADER_CONTENT_DIGEST);
        if ($hasBody) {
            if ($digestHeader === null) {
                return VerifyResult::fail(self::REASON_DIGEST_MISMATCH);
            }
            if (!\in_array(self::HEADER_CONTENT_DIGEST, $parsed->signedHeaders, true)) {
                return VerifyResult::fail('x-wop-content-digest 未列入 signedHeaders（I1）');
            }
        } elseif ($digestHeader !== null) {
            return VerifyResult::fail('无响应体不应携带 x-wop-content-digest');
        }

        // 2. 验签（I2：先验签后解密）：按 signedHeaders 从真实响应头重建 canonical；
        //    已签名头缺席为协议类明确错误，签名段 b64url/定长为公开结构知识（明确），
        //    密码学验签失败模糊（I7）
        try {
            $signed = $this->collectSigned($headers, $parsed->signedHeaders);
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        try {
            $signature = Base64Url::decode($parsed->signature);
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        if (\strlen($signature) !== \intdiv($suite->keyLength, 8)) {
            return VerifyResult::fail(
                '签名长度 ' . \strlen($signature) . ' 字节与套件 ' . $suite->securityReq . ' 定长不符'
            );
        }
        $canonical = CanonicalRequest::build(
            $parsed->protocolVersion . '/' . $parsed->expiredSeconds,
            $method,
            $canonicalPath,
            '',
            CanonicalRequest::canonicalHeaders($signed)
        );
        if (!RsaSigner::verify($canonical, $parsed->signature, $this->config->peerPublicKey)) {
            return VerifyResult::fail(self::REASON_SIGN_FAIL);
        }

        // 3. digest 复核（明确；摘要对象 = wire 字节）：格式/族耦合非法 → 协议类；
        //    值不匹配 → 完整性类（n02/n03 分类分界）
        if ($hasBody) {
            try {
                ContentDigest::validate($digestHeader, $suite);
            } catch (WopException $e) {
                return VerifyResult::fail($e->getMessage());
            }
            if (!ContentDigest::matches($digestHeader, $body)) {
                return VerifyResult::fail(self::REASON_DIGEST_MISMATCH);
            }
        }

        try {
            $encryptHeader = EncryptHeader::parse($this->header($headers, self::HEADER_ENCRYPT));
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        if (!$encryptHeader->isEncrypted()) {
            return VerifyResult::ok($body);
        }

        // 4. DEK 解包：裸 L2 缺 dek 段与密文段 b64url 结构非法均为公开头结构知识
        //    → 协议类明确（interop 裁决 0 号，n17）；解包失败与载荷结构畸形为解密类模糊（I7，除 alg 跨族 D8 外）
        if ($encryptHeader->dek === null) {
            return VerifyResult::fail('x-wop-encrypt 为 L2 但缺少 dek 段');
        }
        try {
            Base64Url::decode($encryptHeader->dek);
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        $dekPlain = RsaOaep::unwrap($encryptHeader->dek, $this->config->privateKey);
        if ($dekPlain === null) {
            return VerifyResult::fail(self::REASON_DECRYPT_FAIL);
        }
        try {
            $dek = DekPayload::decode($dekPlain);
        } catch (WopException) {
            return VerifyResult::fail(self::REASON_DECRYPT_FAIL);
        }

        // 5. alg 族比对（bulk 解密前，D8/I3；明确）
        if (!$dek->algMatches($suite->securityReq)) {
            return VerifyResult::fail(self::REASON_DEK_ALG_MISMATCH);
        }

        // 6. 信封提取 + bulk 解密（提取/编码为协议类明确错误；GCM 解密失败模糊，I7）
        try {
            $cipherB64Url = EncryptedEnvelope::extract($body);
            $plaintext = Aes256Gcm::decrypt(Base64Url::decode($cipherB64Url), $dek->iv, $dek->key);
        } catch (WopException $e) {
            return VerifyResult::fail($e->getMessage());
        }
        return $plaintext === null
            ? VerifyResult::fail(self::REASON_DECRYPT_FAIL)
            : VerifyResult::ok($plaintext);
    }

    /**
     * value body 先归一再编码（附录 O6.4/O6.5）：json_encode 会把 DateTime 编成变形对象，
     * 把无公开属性的对象静默编成 {}。
     */
    private static function normalizeBody(string|array|object|null $body): ?string
    {
        if ($body === null || $body === '') {
            return null;
        }
        if (\is_string($body)) {
            return $body;
        }
        $path = [];
        $body = self::normalizeForJson($body, $path, 0) ?? $body;
        try {
            return \json_encode(
                $body,
                \JSON_UNESCAPED_UNICODE | \JSON_UNESCAPED_SLASHES | \JSON_THROW_ON_ERROR
            );
        } catch (\JsonException $e) {
            throw WopException::configuration('body JSON 编码失败: ' . $e->getMessage(), $e);
        }
    }

    /**
     * 把 json_encode 无法忠实表示的值换成契约形态，换不了的抛配置类错误。
     * 返回 null 表示原值可原样编码（归一结果不会是 null）；子树无变化时不产生副本。
     * JsonSerializable 例外：一律换成只回放结果的包装对象，json_encode 不再调用调用方的 jsonSerialize()。
     *
     * @param array<int, object> $path 当前递归路径上的对象（id → 对象），用于识别对象环
     */
    private static function normalizeForJson(mixed $value, array &$path, int $depth): mixed
    {
        if ($value instanceof \DateTimeInterface) {
            return self::formatWallClock($value);
        }
        if (\is_array($value)) {
            if ($depth >= self::MAX_BODY_DEPTH) {
                throw WopException::configuration('body 嵌套深度超过 ' . self::MAX_BODY_DEPTH . ' 层');
            }
            $copy = null;
            foreach ($value as $key => $item) {
                $item = self::normalizeForJson($item, $path, $depth + 1);
                if ($item === null) {
                    continue;
                }
                // 元素可能是指向调用方变量的引用：换成无引用副本后再写，改动不外泄
                $copy ??= \array_map(static fn ($v) => $v, $value);
                $copy[$key] = $item;
            }
            return $copy;
        }
        if (\is_object($value)) {
            // jsonSerialize() 的返回值是 body 值树的一部分：取一次、归一，换成只回放结果的包装对象
            if ($value instanceof \JsonSerializable) {
                // 返回 JsonSerializable 时各计一层：不计时，每次返回新对象的 jsonSerialize() 会让归一无界递归
                if ($depth >= self::MAX_BODY_DEPTH) {
                    throw WopException::configuration('body 嵌套深度超过 ' . self::MAX_BODY_DEPTH . ' 层');
                }
                $id = \spl_object_id($value);
                if (isset($path[$id])) {
                    throw WopException::configuration('body 存在循环引用: ' . \get_class($value));
                }
                $path[$id] = $value;
                $data = $value->jsonSerialize();
                // 返回容器沿用当前层，与普通对象属性表同口径；只有返回 JsonSerializable 才多占一层
                $nextDepth = $data instanceof \JsonSerializable ? $depth + 1 : $depth;
                $normalized = self::normalizeForJson($data, $path, $nextDepth) ?? $data;
                unset($path[$id]);
                return new class($normalized) implements \JsonSerializable {
                    /** @param mixed $value 归一后的 jsonSerialize() 返回值 */
                    public function __construct(private mixed $value) {}

                    /** 只回放保存的值，不调用任何调用方代码。 */
                    public function jsonSerialize(): mixed
                    {
                        return $this->value;
                    }
                };
            }
            // 枚举的 JSON 表示由语言决定（backing 值）
            if ($value instanceof \UnitEnum) {
                return null;
            }
            if ($value instanceof \Closure) {
                throw WopException::configuration('body 含无法编码为 JSON 的闭包');
            }
            $id = \spl_object_id($value);
            if (isset($path[$id])) {
                throw WopException::configuration('body 存在循环引用: ' . \get_class($value));
            }
            $props = [];
            $hidden = false;
            foreach ((array) $value as $key => $item) {
                // "\0" 前缀键是 private/protected 属性，json_encode 同样不输出
                if (\is_int($key) || !\str_starts_with($key, "\0")) {
                    $props[$key] = $item;
                } else {
                    $hidden = true;
                }
            }
            // 丢数据的是被丢掉的部分：被可见性过滤的属性，或没有可见属性的容器 / 生成器持有的内容
            if (
                $props === []
                && ($hidden || $value instanceof \Generator || ($value instanceof \Countable && \count($value) > 0))
            ) {
                throw WopException::configuration(
                    'body 含无法编码为 JSON 的对象（无公开属性）: ' . \get_class($value)
                );
            }
            $path[$id] = $value;
            // 属性表不是一层嵌套：沿用 $depth，深度上限由数组分支把关
            $props = self::normalizeForJson($props, $path, $depth);
            unset($path[$id]);
            return $props === null ? $value : (object) $props;
        }
        return null;
    }

    /** 日期时间换成 +08:00 墙钟（年份须在 0001–9999）：微秒全零不带小数，否则追加毫秒三位（截断）。 */
    private static function formatWallClock(\DateTimeInterface $value): string
    {
        $wall = \DateTime::createFromInterface($value)->setTimezone(new \DateTimeZone('+08:00'));
        // format('Y') 对负年份返回带符号串（如 "-0001"），先转 int 再比范围
        $year = (int) $wall->format('Y');
        if ($year < 1 || $year > 9999) {
            throw WopException::configuration('body 日期时间换算到 +08:00 后年份 ' . $year . ' 超出 0001–9999');
        }
        [$second, $micro] = \explode(',', $wall->format('Y-m-d H:i:s,u'));
        return $micro === '000000' ? $second : $second . '.' . \substr($micro, 0, 3);
    }

    /** @param array<string, string> $headers */
    private function header(array $headers, string $name): ?string
    {
        foreach ($headers as $key => $value) {
            if (\strcasecmp($key, $name) === 0) {
                return $value;
            }
        }
        return null;
    }

    /**
     * 按 signedHeaders 收集真实响应头；已签名头缺席抛 WopException（协议类明确）。
     *
     * @param array<string, string> $headers
     * @param list<string> $signedNames
     * @return array<string, string>
     */
    private function collectSigned(array $headers, array $signedNames): array
    {
        $collected = [];
        foreach ($signedNames as $name) {
            $value = $this->header($headers, $name);
            if ($value === null) {
                throw new WopException('已签名头 ' . $name . ' 在响应中缺失');
            }
            $collected[$name] = $value;
        }
        return $collected;
    }

    /** F9：13 位毫秒 Unix 时间戳。 */
    private function currentMillis(): int
    {
        return (int) (\microtime(true) * 1000);
    }
}
