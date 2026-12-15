# ADR: 请求体接受 DTO（none / raw / value 三态归一）

- 状态: Accepted
- 基线: `ffa8d38`
- 范围: `src/WopClient.php`、`tests/WopClientDtoBodyTest.php`、`tests/WopClientTest.php`

## 背景与裁决

商户此前只能把自己序列化后的字符串或字节传给 `buildRequest` / `execute`，
手写 JSON 序列化既重复，又容易与 digest 口径错位。

**裁决**：`buildRequest` / `execute` 的 `$body` 放宽为 `string|array|object|null`，
在本地归一为 wire 字节后进入既有签名、digest 与 L2 加密链路：
none（`null` / `''`）→ 无 body（digest 头缺席，D2）；
raw（`string`）→ 原文 UTF-8 字节，绝不 JSON 引号包裹；
value（`array` / `object` / `JsonSerializable`）→ `json_encode` 输出的 UTF-8 JSON。
编码失败在签名与任何网络 IO 之前抛 `WopException::configuration`。

跨语言契约：以 `wop-specs` 附录 O（O1–O5）为准。

### 联合类型而非 `mixed`

`string|array|object|null` 让 `int` / `bool` / `float` 在调用期被 PHP 类型系统拒绝
（`declare(strict_types=1)`），而不是编码成 `"123"` 后静默入签。

### 不转义 Unicode 与斜杠

`JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES` 与商户手写 `json_encode` 的默认输出不同：
中文与 `/` 保持原样，减少与其它语言标准编码器的差异。
不承诺跨语言字节相等（字段顺序、浮点格式、转义因编码器而异），也不新增跨语言黄金向量（附录 O3）。

### `''` 与 `null` 都归无 body

与既有 `?string $body` 行为一致：`x-wop-content-digest` 头缺席（D2，不定义空摘要中间态）。

### L2 + none 构造即拒

L2 是商户显式要求的加密级别。归一为 none 时构造期抛
`WopException::configuration('L2 加密需要非空 body')`（附录 O5）：
不静默降级为明文直传（商户会以为发了密文，实际发了明文），
也不加密空明文（语义上不存在的请求体）。
原「L2 降级明文」用例已替换为 `testBuildRequestGetL2WithoutBodyRejects`。

### `JSON_THROW_ON_ERROR` 而非事后 `json_last_error()`

编码失败（`INF` / `NAN`、资源句柄、非法 UTF-8 等）由 `JsonException` 直接携带原因；
捕获后转抛 `WopException::configuration('body JSON 编码失败: ...')`，先于签名与任何网络 IO（附录 O2）。
事后检查 `json_last_error()` 需要在每处手工判断，容易漏查并静默发送 `false`。

**不做**：

- 不改 `verifyResponse` / `verifyCallback`，响应侧仍只接收原始字节与字符串。
- 不改既有字符串调用方的线上字节（不 JSON 引号包裹）与签名结果。
- 不新增第三方 JSON 依赖；编码用 ext-json。
- 不新增跨语言黄金向量。

## 证据

### 1. 三态归一与本地错误（`tests/WopClientDtoBodyTest.php`）

- 关联数组 / 列表 / 普通对象 / `JsonSerializable`：`wireBody` 等于 `json_encode` 输出，
  `x-wop-content-digest` 等于测试内独立算出的 SHA-256。
- 字符串原文无引号；`null` 与 `''` 无 digest 头；`[]` 编码为 `"[]"` 且 digest 入签。
- `INF`、资源句柄、非法 UTF-8 在传输桩零调用下抛 `WopException`。
- L2 加密的是编码后字节，解密明文等于 JSON 字节；L2 + `null` / `''` 构造即拒。

### 2. L2 回归（`tests/WopClientTest.php`）

`testBuildRequestGetL2WithoutBodyRejects` 断言 GET + L2 + `null` 抛
`L2 加密需要非空 body`。

### 3. 门禁

```bash
/opt/homebrew/opt/php@8.5/bin/php vendor/bin/phpunit
python3 scripts/docstring_gate.py
bash .ci/portability-gate.sh
```

- `vendor/bin/phpunit`：316 tests / 864 assertions，OK。
- `scripts/docstring_gate.py`：对外 116/116、内部 56/57，exit 0。
- `.ci/portability-gate.sh`：portability gate: clean。
- 覆盖率门禁（`--path-coverage`）：LINES 955/965 = 98.96%，BRANCHES 857/857 = 100.00%。
