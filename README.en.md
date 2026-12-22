# WOP PHP SDK

[![Packagist](https://img.shields.io/packagist/v/wop-platform/wop-php-sdk)](https://packagist.org/packages/wop-platform/wop-php-sdk) [![PHP 8.2+](https://img.shields.io/packagist/php-v/wop-platform/wop-php-sdk)](https://packagist.org/packages/wop-platform/wop-php-sdk) [![Release](https://img.shields.io/github/v/release/wop-platform/wop-php-sdk)](https://github.com/wop-platform/wop-php-sdk/releases)
[![CI](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/github/license/wop-platform/wop-php-sdk)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-100%25%20(line%2Bbranch)-brightgreen)](https://github.com/wop-platform/wop-php-sdk/actions/workflows/ci.yml) [![Gherkin](https://img.shields.io/badge/bdd-18%20scenarios-orange)](features/inbound_verification.feature) ![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-php-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-php-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)


Official merchant-side PHP client library for the WOP gateway: wraps the protocol core
(structured signing / content digest / L2 digital envelope / verify-and-decrypt) so merchants
can integrate securely without understanding canonicalRequest, suite derivation, or wire formats.

- Protocol source of truth: `crypto-strategy-spec.md v0.3-reviewed` (decisions D1–D13 frozen)
- Vector source of truth: `crypto-vectors.json` (verbatim copy at `tests/fixtures/`, do not edit)
- Correctness anchors: **byte-level** golden-vector assertions plus negative vectors
  (tamper / cross-family / padded base64url) that must be rejected

## Quick Start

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
    privateKey:     $merchantPrivateKeyPemOrBase64,   // own private key (outbound signing / inbound DEK unwrap)
    peerPublicKey:  $platformPublicKeyPemOrBase64,    // platform public key (verify responses / wrap DEK)
));

// 1. Build a signed request (L0 plaintext / L2 digital envelope) -> RequestDraft
$draft = $client->buildRequest('POST', '/gateway/logistics.order.query', $jsonBody, 'L2');

// 2. Send with any Transport (curl adapter / Guzzle peer adapter, or bring your own stack)
$transport = new CurlTransport();
$response  = $transport->send($draft->method, 'https://gateway.example.com' . $draft->path,
                              $this->toHeaderLines($draft->headers), $draft->wireBody);

// 3. Verify the platform response (sign -> digest -> DEK unwrap -> alg family -> decrypt, fixed order)
$result = $client->verifyResponse(
    $this->toArray($response->headers), $response->body, '/gateway/logistics.order.query');
if ($result->ok) {
    $plaintext = $result->plaintext;
}
```

`RequestDraft::headers` is an associative `name => value` array; curl needs `"$name: $value"`
lines, the Guzzle adapter accepts arrays directly — `GuzzleTransport::send()` converts internally.

## Select an API environment or version

Merchants with access to the API can select one route per request.

- Choose `prod`, `gray`, or `draft` with `x-wop-api-env`. Example: `$client->execute('POST', $path, $body, apiRoute: \Wop\Sdk\ApiEnvironment::Draft)`.
- Choose a version number from 1 to 2147483647 with `x-wop-api-ver`. Use the API version number, not the database ID. Example: `$client->execute('POST', $path, $body, apiRoute: new \Wop\Sdk\ApiVersion(8))`.

The SDK adds the selected header after signing. Neither header is signed. Pass one environment enum or version object to `apiRoute`. Omit the route for default routing. The gateway URL and API path stay the same.

## Key Preparation (D12 distribution contract)

| Purpose | Format |
|---------|--------|
| RSA public key (SPKI) | Base64 single line of X.509 SubjectPublicKeyInfo DER, or equivalent PEM (`-----BEGIN PUBLIC KEY-----`) |
| RSA private key (PKCS8) | Base64 single line of PKCS#8 DER, or equivalent PEM (`-----BEGIN PRIVATE KEY-----`) |

- Both PEM and single-line Base64 inputs are accepted equivalently (parsed and cached via phpseclib);
- Signature family: `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256` (SHA256withRSA, PKCS#1 v1.5);
- `SM2` keys (uncompressed point `04‖X‖Y`, 65B; scalar `d` 32B) belong to the SM suite, unsupported here (see roadmap).

## L0 + L2 Examples

**L0 (plaintext + digest + signature)**: `buildRequest(method, path, $body, 'L0')` —
with a body it emits `x-wop-content-digest: sha-256 <lowercase-hex>` (exactly one space);
without a body (GET) the header is absent. The digest joins
`x-wop-appkey/x-wop-nonce/x-wop-timestamp` in signedHeaders (protocol invariant I1).

**L2 (full digital envelope)**: `buildRequest(method, path, $body, 'L2')` —
generates a CSPRNG 32B DEK + 12B IV, encrypts the body with AES-256-GCM
(ciphertext = `ciphertext||tag` tail-concatenated), wraps the DEK payload
`AES-256-GCM$b64url(key)$b64url(iv)` with RSA-OAEP (**explicit dual SHA-256 + empty label**)
into `x-wop-encrypt: L2;dek=<b64url>`; the digest is computed over the **ciphertext carrier** bytes (D2).
The L2 wire body is always the JSON envelope `{"encrypted":"<base64url ciphertext>"}`
(matching the gateway CryptoFilter wire contract); on the inbound path the `encrypted`
field is extracted (unknown fields tolerated) and malformed structures / missing fields
are rejected as explicit protocol errors.
**L2 requires a non-empty body**: when the body normalizes to none (`null` / `''`) the request is
rejected at construction time with `WopException` (configuration class). This is a visible behavior
change from earlier versions, which silently downgraded to a plaintext request (no envelope, no digest).

**Body input types (DTO support)**: `$body` accepts `string | array | object | null`; the SDK normalizes it to wire bytes before signing:

| Input | Handling |
|-------|----------|
| `null` / `''` | No body: the digest header is absent (D2) |
| `string` | Sent verbatim as UTF-8 wire bytes; never JSON-quoted |
| `array` / `object` (incl. `JsonSerializable`) | Encoded to UTF-8 JSON (`JSON_UNESCAPED_UNICODE \| JSON_UNESCAPED_SLASHES`); Chinese characters and `/` stay unescaped |

**Encoding rules (wop-specs appendix O6)**:

| Value | Wire form |
|-------|----------|
| `DateTimeInterface` (incl. subclasses) | `yyyy-MM-dd HH:mm:ss` on the +08:00 wall clock; a non-zero microsecond part appends `.SSS` (milliseconds, truncated), e.g. `2026-12-15 17:00:00.123`; the year after conversion must be within `0001–9999` |
| `int`, `float`, `string`, `bool`, `null`, arrays | Standard `json_encode` output; the SDK does not rewrite them |
| `JsonSerializable` objects, backed enums | The `jsonSerialize()` return value (normalized by the same rules) / the backing value |
| Public properties of any other object | JSON object; private / protected properties are not sent; an object with no properties at all encodes as `{}` |

The digest and L2 encryption both cover the encoded bytes.
The following values have no faithful JSON representation and throw `WopException` (configuration class)
before signing and network IO: `NAN` / `INF`, resources, closures, non-backed enums, circular references,
nesting deeper than 512 levels, a date-time whose year after conversion to +08:00 falls outside `0001–9999` (e.g. year 0, a negative year, or UTC `9999-12-31 20:00:00`),
any object whose private / protected properties are filtered out leaving no public properties (e.g. a DTO holding only private properties and getters),
and any container with no public properties that holds content (a non-empty `SplStack`, `SplObjectStorage` or `WeakMap`, or any `Generator`).
Switch such a DTO to public properties or implement `JsonSerializable`, and pass containers as arrays; empty containers still encode as `{}`.
`jsonSerialize()` is called exactly once per occurrence, and an exception it throws propagates unchanged.
An object with no properties at all (including uninitialized typed properties, an empty `ArrayObject` / `ArrayIterator`, an empty anonymous class, or an empty `SplStack` / `WeakMap`) encodes as `{}`.

PHP has neither a decimal type nor a date-only type, and an integer literal beyond int64 becomes a float at the language level.
Pass amounts, date-only values and big integers as strings; the SDK sends them verbatim.
PHP has no date-time type without a time zone either: `new DateTime('2026-12-15 17:00:00')` carries `date.timezone`, and the SDK converts it to +08:00 as a zoned value; pass the `+08:00` time zone explicitly to send the wall clock verbatim.
A top-level `string` body is sent verbatim without UTF-8 validation; invalid UTF-8 is rejected only inside value encoding.
With Xdebug loaded in develop mode, recursive normalization is capped by `xdebug.max_nesting_level`, so the encodable depth is below 512; the SDK neither reads nor changes debugger settings.
JSON bytes are not guaranteed identical across languages (field order and float formatting vary by encoder).

```php
$client->execute('POST', '/gateway/order/create', ['amount' => 100, 'memo' => '中文']); // no json_encode needed
```

**Callback verification**: `verifyCallback($headers, $body, $callbackUrl)` — the canonical URI
is the path of the callback URL.

```php
// Merchant callback endpoint (POST)
$result = $client->verifyCallback($headers, $body, 'https://merchant.example.com/callback/notify');
```

**ISV sub-merchant identity (D-13)**: when calling business APIs on behalf of a sub-merchant,
pass `subMchId` per request (value = the sub-merchant's `plf_co_id`):

```php
$draft = $client->buildRequest('POST', '/gateway/order/create', $body, 'L0',
                               subMchId: 'PLF-SUB-001');
// or via execute(): $client->execute('POST', '/gateway/order/create', $body, 'L0', subMchId: 'PLF-SUB-001');
```

The SDK writes `x-wop-sub-mch-id` and includes it in the `x-wop-sign` signedHeaders (leading/trailing
whitespace trimmed; printable ASCII only, no internal whitespace, ≤128 chars). The header takes effect
only when the gateway sub-merchant gray gate is open for the app and the app is an ISV app
(app_type=20). Omitting it keeps the app's own identity: the header is absent and behavior is
byte-identical to earlier versions.

## Vector Self-Test (conformance)

```bash
composer install
vendor/bin/phpunit                  # 139 assertions all green (golden-vector suite included)
```

- `tests/fixtures/crypto-vectors.json` is byte-identical to the gateway source (checked in CI);
- RSA signatures (3072/4096), OAEP unwrap (including the **mgf1-sha1 trap cipher that must be
  rejected**), AES-256-GCM, and digest-header assembly are all byte-level assertions;
  the `formatRules` negative vectors (double space / uppercase hex / cross-family label /
  padded base64url) are fully consumed;
- Coverage (xdebug `--path-coverage`): **lines 100.00% / branches 100.00%** (CI gate ≥98%).

## Error Handling & Obfuscation (I7)

- Configuration / parsing / format / consistency errors: throw `Wop\Sdk\WopException` with an
  explicit message (to help integration self-diagnosis);
- Signature verification and decryption failures (GCM tag / DEK unwrap): the outward message is
  **fixed** to `签名验证失败` / `解密失败` without distinguishing causes, preventing
  padding-oracle-style information leaks; callers only see `VerifyResult::reason`.

## Dependencies

| Dependency | Role |
|------------|------|
| `phpseclib/phpseclib ^3.0` | The only runtime crypto library: RSA signing + OAEP (**mandatory** — the openssl extension hard-codes OAEP MGF1 to SHA-1, violating the F2 pin) |
| `ext-openssl` (suggest) | L2 envelope AES-256-GCM bulk encryption (tag is a separate out-param; this SDK tail-concatenates) |
| `ext-curl` (suggest) | `CurlTransport` default adapter |
| `guzzlehttp/guzzle` (suggest) | `GuzzleTransport` peer adapter (kept out of core dependencies) |

## SM2-SM3 Suite Roadmap

Per SDK spec §1.2 (ruling Q7), version 0.1.0 supports **RSA suites only**; `WOP-SM2-SM3`
configuration and messages explicitly throw `WopException("SM2-SM3 套件暂未支持，见 README 路线图")`.

The planned SM support (SM3withSM2 raw r‖s 64B / SM4-GCM / SM2 C1C3C2) will ship as a pure-PHP
implementation. The golden-vector fixture is already in place (the SM sections of
`tests/fixtures/crypto-vectors.json` are currently consumed as must-reject negative tests),
so no protocol-layer changes will be needed. Feedback on priorities is welcome in issues.

## License

MIT (see [LICENSE](LICENSE)).
