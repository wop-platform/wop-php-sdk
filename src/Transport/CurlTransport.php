<?php

declare(strict_types=1);

namespace Wop\Sdk\Transport;

use Wop\Sdk\Config\HttpClientSettings;
use Wop\Sdk\WopException;
use Wop\Sdk\WopTransportException;

/**
 * curl 扩展适配器（默认交付；ext-curl 为 suggest 依赖）。
 */
final class CurlTransport implements TransportInterface
{
    /** 响应体读取上限（10MB 线上体上限 + 信封膨胀余量，防失控读；与 .NET/Go 对齐）。 */
    public const MAX_RESPONSE_BYTES = 11 << 20;

    private const READ_CHUNK = 65536;

    /** 构造：句柄按请求创建，无跨请求可变状态；settings 为全局 httpClient 超时（缺省 10000/30000ms）。 */
    public function __construct(private readonly ?HttpClientSettings $settings = null)
    {
        // ext-curl 为 suggest 依赖（composer.json/README 注明），缺失时 curl_init 未定义会自然报错
    }

    /** 连接超时（ms）：配置值 > 0 生效，否则 §3.3 缺省（Sourcery CR：配置超时须生效）。 */
    private function connectTimeoutMs(): int
    {
        return ($this->settings !== null && $this->settings->connectTimeout > 0)
            ? $this->settings->connectTimeout : 10_000;
    }

    /** 读超时（ms）：配置值 > 0 生效，否则 §3.3 缺省。 */
    private function readTimeoutMs(): int
    {
        return ($this->settings !== null && $this->settings->readTimeout > 0)
            ? $this->settings->readTimeout : 30_000;
    }

    /** 执行传输（实现 TransportInterface）；传输失败/响应体超限抛 WopException。 */
    public function send(string $method, string $url, array $headers, string $body): TransportResponse
    {
        $handle = curl_init($url);

        // 流式计数：write 回调累计响应体字节，超限立即中止下载（而非读完后检查）
        $rawHeader = '';
        $bodyChunks = [];
        $received = 0;
        $overflow = false;
        \curl_setopt_array($handle, [
            CURLOPT_CUSTOMREQUEST => \strtoupper($method),
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_CONNECTTIMEOUT_MS => $this->connectTimeoutMs(),
            CURLOPT_TIMEOUT_MS => $this->readTimeoutMs(),
            // §7.4.1：不跟随重定向——3xx 按非 2xx 处理，跟随会改写已签名语义
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_BUFFERSIZE => self::READ_CHUNK,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$rawHeader): int {
                $rawHeader .= $line;
                return \strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$bodyChunks, &$received, &$overflow): int {
                $received += \strlen($chunk);
                if ($received > self::MAX_RESPONSE_BYTES) {
                    $overflow = true;
                    return -1; // 非长度返回值中止传输
                }
                $bodyChunks[] = $chunk;
                return \strlen($chunk);
            },
        ]);
        $raw = curl_exec($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        // PHP 8.0+ 句柄随引用释放自动关闭（curl_close 已于 8.5 弃用）

        if ($overflow) {
            throw new WopException('响应体超过 ' . self::MAX_RESPONSE_BYTES . ' 字节上限');
        }
        if ($raw === false) {
            $errno = \curl_errno($handle);
            throw new WopTransportException(
                '传输失败: ' . $error,
                self::classifyErrno($errno),
                $errno,
            );
        }

        return new TransportResponse($statusCode, self::parseHeaders($rawHeader), \implode('', $bodyChunks));
    }


    /**
     * cURL errno → 传输阶段（§7.3/K4）。
     *
     * 5 COULDNT_RESOLVE_PROXY / 6 COULDNT_RESOLVE_HOST / 7 COULDNT_CONNECT 属连接阶段；
     * 28 OPERATION_TIMEDOUT 无法区分连接超时与读超时，按 sent 处理（fail-safe）；
     * 其余（含 55/56 发送或接收失败）一律 sent，避免非幂等 POST 重复提交。
     */
    private static function classifyErrno(int $errno): string
    {
        return match ($errno) {
            5, 6, 7 => WopTransportException::PHASE_CONNECT,
            default => WopTransportException::PHASE_SENT,
        };
    }

    /** @return array<string, string> */
    private static function parseHeaders(string $headerBlock): array
    {
        $headers = [];
        foreach (\preg_split('/\r?\n/', $headerBlock) ?: [] as $line) {
            $pos = \strpos($line, ':');
            if ($pos !== false) {
                $headers[\trim(\substr($line, 0, $pos))] = \trim(\substr($line, $pos + 1));
            }
        }
        return $headers;
    }
}
