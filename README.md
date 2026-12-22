# WOP PHP SDK

[![Packagist](https://img.shields.io/packagist/v/wop-platform/wop-php-sdk)](https://packagist.org/packages/wop-platform/wop-php-sdk) [![PHP 8.2+](https://img.shields.io/packagist/php-v/wop-platform/wop-php-sdk)](https://packagist.org/packages/wop-platform/wop-php-sdk) [![Release](https://img.shields.io/github/v/release/wop-platform/wop-php-sdk)](https://github.com/wop-platform/wop-php-sdk/releases)
[![CI](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/github/license/wop-platform/wop-php-sdk)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-100%25%20(line%2Bbranch)-brightgreen)](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml) [![Gherkin](https://img.shields.io/badge/bdd-18%20scenarios-orange)](features/inbound_verification.feature) ![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-php-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-php-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)


> **WOP · 万联易达开放平台** 官方 PHP SDK —— 协议与黄金向量真源：[wop-specs](https://github.com/wop-platform/wop-specs)

WOP 网关商户侧官方 PHP 客户端库：封装协议核心（结构化签名 / 内容摘要 / L2 数字信封 / 验签解密），
商户无需理解 canonicalRequest、套件推导与线上字节格式即可安全对接。

- 协议真源：[crypto-strategy-spec.md](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-strategy-spec.md)（v0.3-reviewed）+ [wop-sdk-spec.md](https://github.com/wop-platform/wop-specs/blob/main/sdk/wop-sdk-spec.md)（v1.0-ratified）
- 向量真源：[crypto-vectors.json](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-vectors.json)（本仓 fixture 为字节级副本，禁手改）
- 正确性锚：黄金向量**字节级**断言 + 负向量（tamper/跨族/带 `=` base64url）必须拒绝

## 快速开始

```bash
composer require wop-platform/wop-php-sdk
```

```php
use Wop\Sdk\WopClient;
use Wop\Sdk\WopConfig;
use Wop\Sdk\Transport\CurlTransport;

$client = new WopClient(new WopConfig(
    appKey:         'app_10012481831',
    securityReq:    'WOP-RSA2048-SHA256',
    privateKey:     $merchantPrivateKeyPemOrBase64,   // 己方私钥（出向加签 / 入向 DEK 解包）
    peerPublicKey:  $platformPublicKeyPemOrBase64,    // 平台公钥（响应/回调验签 / DEK 包装）
));

// 1. 构造请求（L0 明文 / L2 数字信封），得到可直接发送的 RequestDraft
$draft = $client->buildRequest('POST', '/gateway/logistics.order.query', $jsonBody, 'L2');

// 2. 任选 Transport 发送（curl 扩展适配器 / Guzzle peer 适配器，或自带 HTTP 栈）
$transport = new CurlTransport();
$response  = $transport->send($draft->method, 'https://gateway.example.com' . $draft->path,
                              $this->toHeaderLines($draft->headers), $draft->wireBody);

// 3. 验证平台响应（验签 → digest 复核 → DEK 解包 → alg 族比对 → 解密，顺序固定）
$result = $client->verifyResponse(
    $this->toArray($response->headers), $response->body, '/gateway/logistics.order.query');
if ($result->ok) {
    $plaintext = $result->plaintext;
}
```

`RequestDraft::headers` 为 `name => value` 关联数组；curl 需要 `"$name: $value"` 头行、
Guzzle 适配器直接接受数组——`GuzzleTransport::send()` 内部完成转换。

## 指定 API 环境或版本

已获 API 授权的商户可为单次请求选择以下一项。

- 按环境调用时，`x-wop-api-env` 可选 `prod`、`gray`、`draft`。例如 `$client->execute('POST', $path, $body, apiRoute: \Wop\Sdk\ApiEnvironment::Draft)`。
- 按版本调用时，`x-wop-api-ver` 使用 API 业务版本号（1 至 2147483647），请勿填写版本记录 ID。例如 `$client->execute('POST', $path, $body, apiRoute: new \Wop\Sdk\ApiVersion(8))`。

SDK 在签名完成后追加所选请求头，两个头均不参与签名。`apiRoute` 只接受一个环境枚举或业务版本对象。省略路由时沿用默认路由。网关地址和 API 路径保持不变。

## 密钥准备（D12 分发契约）

| 用途 | 格式 |
|------|------|
| RSA 公钥（SPKI） | X.509 SubjectPublicKeyInfo DER 的 Base64 单行，或等价 PEM（`-----BEGIN PUBLIC KEY-----` 包装） |
| RSA 私钥（PKCS8） | PKCS#8 DER 的 Base64 单行，或等价 PEM（`-----BEGIN PRIVATE KEY-----` 包装） |

- SDK 对 PEM / Base64 单行两种入参等价接受（内部 `phpseclib` 解析并缓存）；
- 签名算法族：`WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256`（SHA256withRSA，PKCS#1 v1.5）；
- `SM2` 公钥（`04‖X‖Y` 65B）与 `d` 32B 标量属国密套件，本版不支持（见下方路线图）。

## L0 + L2 示例

**L0（明文 + 摘要 + 签名）**：`buildRequest(method, path, $body, 'L0')` ——
有 body 时自动生成 `x-wop-content-digest: sha-256 <小写hex>`（恰一空格），无 body（GET）则该头缺席；
digest 与 `x-wop-appkey/x-wop-nonce/x-wop-timestamp` 一并进入 signedHeaders（协议不变式 I1）。

**L2（全文数字信封）**：`buildRequest(method, path, $body, 'L2')` ——
CSPRNG 生成 32B DEK + 12B IV，AES-256-GCM 加密 body（密文 = `ciphertext||tag` 尾拼），
DEK 载荷 `AES-256-GCM$b64url(key)$b64url(iv)` 经 RSA-OAEP（**显式双 SHA-256 + 空 label**）包装后
置于 `x-wop-encrypt: L2;dek=<b64url>`；digest 改为对**密文载体**字节计算（D2）。
L2 wire body 恒为 JSON 信封 `{"encrypted":"<base64url 密文>"}`（与网关 CryptoFilter 线上契约一致）；
入向解密时提取 `encrypted` 字段（容忍未知字段），非法结构/缺字段按协议类错误明确拒绝。
**L2 需要非空 body**：body 归一为 none（`null` / `''`）时构造即抛 `WopException`（configuration 类）。
相对旧版这是可见行为变更——旧版会静默降级为明文请求（无信封头、无 digest）。

**body 三类输入（DTO 传参）**：`$body` 接受 `string | array | object | null`，SDK 在本地归一为 wire 字节后进入签名链路：

| 输入 | 处理 |
|------|------|
| `null` / `''` | 无 body：digest 头缺席（D2） |
| `string` | UTF-8 原文直接作为 wire body，绝不做 JSON 引号包裹 |
| `array` / `object`（含 `JsonSerializable`） | 编码为 UTF-8 JSON（`JSON_UNESCAPED_UNICODE \| JSON_UNESCAPED_SLASHES`），不转义中文与 `/` |

**编码规则（wop-specs 附录 O6）**：

| 值 | 线上形态 |
|------|------|
| `DateTimeInterface`（含子类） | `yyyy-MM-dd HH:mm:ss`，+08:00 墙钟；微秒非零追加 `.SSS`（毫秒，截断），如 `2026-12-15 17:00:00.123`；换算后年份须在 `0001–9999` 内 |
| `int`、`float`、`string`、`bool`、`null`、数组 | `json_encode` 标准输出，SDK 不改写 |
| `JsonSerializable` 对象、backed 枚举 | `jsonSerialize()` 的返回值（按同一规则归一）/ backing 值 |
| 其它对象的公开属性 | JSON 对象；private / protected 属性不上线；一个属性都没有的对象输出 `{}` |

digest 与 L2 加密都覆盖编码后的字节。
下列值没有忠实的 JSON 表示，在签名与网络 IO 之前抛 `WopException`（configuration 类）：
`NAN` / `INF`、资源、闭包、纯枚举、循环引用、嵌套超过 512 层、日期时间换算到 +08:00 后年份不在 `0001–9999` 内（如年份 0、负年份或 UTC `9999-12-31 20:00:00`），
以及有 private / protected 属性却没有任何公开属性的对象（如只有 private 属性与 getter 的 DTO），
以及没有任何公开属性却持有内容的容器（非空 `SplStack`、`SplObjectStorage`、`WeakMap`，或任何 `Generator`）。
只有 private 属性的 DTO 改用公开属性或实现 `JsonSerializable`，容器改用数组；空容器照常输出 `{}`。
`jsonSerialize()` 每个出现位置只调用一次，它抛出的异常原样抛出。
一个属性都没有的对象（含属性全是未初始化的 typed 属性、空 `ArrayObject` / `ArrayIterator`、空匿名类、空 `SplStack` / `WeakMap`）按 O6.5 输出 `{}`，不报错。

PHP 没有十进制类型与纯日期类型，超出 int64 的整数字面量在语言层会变成 float。
金额、纯日期、大整数请以字符串传递，SDK 原样上线。
PHP 也没有不带时区的日期时间类型：`new DateTime('2026-12-15 17:00:00')` 附着 `date.timezone`，SDK 按带时区的值换算到 `+08:00`；要墙钟原样输出就显式传 `+08:00` 时区。
顶层 `string` body 原样直发，不做 UTF-8 校验；非法 UTF-8 只在 value 编码内报错。
加载 Xdebug 且 develop 模式开启时，递归归一受 `xdebug.max_nesting_level` 限制，实际可编码深度低于 512 层；SDK 不读取也不改写调试器配置。
跨语言 JSON 字节不保证一致（字段顺序、浮点格式因编码器而异）。

```php
$client->execute('POST', '/gateway/order/create', ['amount' => 100, 'memo' => '中文']); // 无需 json_encode
```

**回调验证**：`verifyCallback($headers, $body, $callbackUrl)` —— canonical URI 取回调 URL 的 path。

```php
// 商户回调接收端（POST）
$result = $client->verifyCallback($headers, $body, 'https://merchant.example.com/callback/notify');
```

**ISV 子商户身份（D-13）**：代子商户调用业务 API 时，按请求传 `subMchId`（值 = 子商户 `plf_co_id`）：

```php
$draft = $client->buildRequest('POST', '/gateway/order/create', $body, 'L0',
                               subMchId: 'PLF-SUB-001');
// 或一站式调用：$client->execute('POST', '/gateway/order/create', $body, 'L0', subMchId: 'PLF-SUB-001');
```

SDK 自动写入 `x-wop-sub-mch-id` 并纳入 `x-wop-sign` 的 signedHeaders（首尾空白 trim 后发送；
仅接受可打印 ASCII、无内部空白、≤128 字符）。该头仅在网关子商户灰度放行且应用为 ISV 应用
（app_type=20）时生效；不传 = 应用自身身份，头缺席，行为与旧版逐字节一致。

**请求级网关覆盖（K3）**：单笔请求临时改投另一环境网关，`execute` 传 `overrides`：

```php
$client->execute('POST', '/gateway/order/create', $body, 'L0',
                 overrides: ['serverRoot' => 'https://staging.example.com/gateway']);
```

本笔候选集 = 覆盖地址（归一化与构造期同口径），Failover 与跨网关重试关闭，失败异常原样上抛；
签名只覆盖 path，出向字节与不覆盖时一致。仅支持 `serverRoot` 键，非法值调用期即抛 `WopException`；
不传该参数行为与旧版完全一致。

## 向量自测（conformance）

```bash
composer install
vendor/bin/phpunit                  # 139 项断言全绿（含黄金向量套件）
```

- `tests/fixtures/crypto-vectors.json` 与网关真源逐字节一致（CI 校验）；
- RSA 签名（3072/4096）、OAEP 解包（含 **mgf1-sha1 陷阱密文必须拒**）、AES-256-GCM、
  digest 头组装均为字节级断言；`formatRules` 负向量（双空格/大写 hex/跨族标签/带 `=` base64url）全量消费；
- 覆盖率（xdebug `--path-coverage`）：**行 100.00% / 分支 100.00%**（CI 门禁 ≥98%）。

## 错误处理与模糊化（I7）

- 配置/解析/格式/一致性类错误：抛 `Wop\Sdk\WopException`，消息语义明确（帮助集成自查）；
- 验签失败与解密失败（GCM tag / DEK 解包）：**对外文案固定**为「签名验证失败」「解密失败」，
  不区分原因细节，防 padding-oracle 式信息泄露；调用方仅见 `VerifyResult::reason`。

## 破坏性变更与预留字段

- `httpClient.maxRetryCount` 与 `backupServerRoots` 已生效：候选集 = `[serverRoot] ++ backupServerRoots`（去重保序），
  尝试上限 `1 + min(maxRetryCount, 候选数 - 1)`；仅连接阶段失败切下一台（cURL errno 5/6/7；Guzzle `ConnectException`
  按 handler 感知判定——携带 errno 凭 errno 精判，无 errno（StreamHandler 路径）按 PSR-18 契约即建连失败），
  读超时与任何 HTTP 状态码不重试；
- **连接超时不切**：cURL errno 28（`OPERATION_TIMEDOUT`）对连接与读两阶段同码，无法区分，按 K4 fail-safe 处理；
  Guzzle CurlHandler 把 28/52 也归 connectionErrors 抛 `ConnectException`，SDK 凭 errno 精判——读超时不会被误当连接失败重试；
- 未配 `backupServerRoots` 时不发生 Failover，底层异常原样上抛；
- **网关地址 user-info 收紧**：含非空 user-info 的 `serverRoot` / `backupServerRoots` / 请求级 `overrides.serverRoot`
  此前被接受（配置路径凭据被静默剥离，直接 `new WopClient(...)` 更会原样投递），现在配置校验与请求级覆盖均抛 `WopException`；
  直接构造入口与配置入口走同一套地址校验：query/fragment、非法端口、非 HTTPS（唯一例外见下）、控制字符、
  空主机（`https:///gateway`、`https://////gateway`、`https://`）、authority 含反斜杠（`https://host\evil.example.com/gateway`、`https:\\host\gateway`）、
  缺 `//` 的畸形地址（`https:/host/gateway`、`https:\host\gateway`）、凭据（含 `https:/user:pw@host`、`https:///user:pw@host`，原串含 `@` 即拒）
  均在首次 `execute` 时抛 `WopException`、零投递；
  原先因回退被接受的这类地址（如 `https://host/gateway?x=1`、`https://host:abc/gateway`、`foo://`、`https:/host/gateway`）属破坏性收紧；
  唯一例外是回环 http 测试地址（`http` scheme，host 仅 `127.0.0.1` / `localhost` / `::1`（含 `[::1]`），端口合法、不带 query/fragment 与控制字符）仍保留回退；空 user-info `https://@host` 仍放行；
- **网关地址拒绝文案**：文案不再回显凭据——user-info 拒绝只报 host（不带端口；解析不出 host 如 `https://u:p@` 时只报类别不带 host），
  其余地址类拒绝回显剥离 user-info 后的地址；解析不出 host 的地址原串含 `@` 时不回显、只报类别，不含 `@` 照旧回显原地址；
- **`backupServerRoots` 序号从 0 起**：报错字段名与 JSON 数组下标一致（首项 `backupServerRoots[0]`）；配置文件入口中，类型错误沿用解析器现有的失败文案（如 `配置文件 JSON 解析失败: 期望字符串`），不带下标；
- **请求级 serverRoot 覆盖**（`execute` 新增 `overrides` 参数）：单笔请求临时改投另一环境网关，
  `['serverRoot' => 'https://staging.example.com/gateway']`——候选集整组替换为该地址（归一化与构造期同口径），
  本笔 Failover 与跨网关重试关闭，失败异常原样上抛；签名只覆盖 path 不含 host，出向字节与不覆盖时一致；
  仅支持 `serverRoot` 键（多余键、HTTP 明文、query/fragment、user-info 调用期即抛 `WopException`），
  不传该参数时行为与旧版完全一致。

## 依赖说明

| 依赖 | 角色 |
|------|------|
| `phpseclib/phpseclib ^3.0` | 唯一运行时密码库：RSA 签名 + OAEP（**必须**走它——openssl 扩展 OAEP 的 MGF1 写死 SHA-1，不满足 F2 钉子） |
| `ext-openssl`（suggest） | L2 信封 AES-256-GCM bulk 加解密（tag 独立出参，本 SDK 完成尾拼） |
| `ext-curl`（suggest） | `CurlTransport` 默认适配器 |
| `guzzlehttp/guzzle`（suggest） | `GuzzleTransport` peer 适配器（不污染核心依赖面） |

## 国密路线图（SM2-SM3 套件）

本版（0.1.0）按 SDK spec §1.2（裁决 Q7）**仅支持 RSA 套件**；`WOP-SM2-SM3` 配置与报文
将明确抛出 `WopException("SM2-SM3 套件暂未支持，见 README 路线图")`。

计划中的国密支持（SM3withSM2 裸 r‖s 64B / SM4-GCM / SM2 C1C3C2）将以纯 PHP 实现交付，
黄金向量 fixture 已全量就位（`tests/fixtures/crypto-vectors.json` 的 SM 段当前作为
"必须拒"负测试消费），届时无需变更协议层。欢迎在 issue 中反馈需求优先级。

## 🧩 WOP 生态导航 | Ecosystem

| 类别 | 组件 |
|------|------|
| 协议与向量真源 | [wop-specs](https://github.com/wop-platform/wop-specs) —— crypto-strategy-spec · wop-sdk-spec · 黄金测试向量 |
| 官方 SDK（六语言） | [Java](https://github.com/wop-platform/wop-java-sdk) · [Go](https://github.com/wop-platform/wop-go-sdk) · [Python](https://github.com/wop-platform/wop-python-sdk) · [PHP](https://github.com/wop-platform/wop-php-sdk) · [.NET](https://github.com/wop-platform/wop-dotnet-sdk) · [TypeScript](https://github.com/wop-platform/wop-typescript-sdk) |
| 浏览器工作台 | [wop-web-tools](https://github.com/wop-platform/wop-web-tools) —— 密钥生成 · 报文联调 · 国密 · 六语言代码片段 |
| Agent 技能包 | [wop-skills](https://github.com/wop-platform/wop-skills) —— 零代码调用 · 联调对拍 · 62 错误码排错 |
| 平台服务（企业内部） | 统一接入网关 · 核心逻辑服务 · 回调服务 · 开发者门户 · 文档中心 |

## License

MIT（见 [LICENSE](LICENSE)）。
