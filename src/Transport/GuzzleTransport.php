<?php

declare(strict_types=1);

namespace Wop\Sdk\Transport;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use Wop\Sdk\WopException;
use Wop\Sdk\WopTransportException;

/**
 * Guzzle peer 适配器（guzzlehttp/guzzle 为 suggest 依赖，不污染核心依赖面）。
 */
final class GuzzleTransport implements TransportInterface
{
    /** 响应体读取上限（10MB 线上体上限 + 信封膨胀余量，防失控读；与 .NET/Go/curl 对齐）。 */
    public const MAX_RESPONSE_BYTES = 11 << 20;

    private const READ_CHUNK = 65536;

    private readonly Client $client;
    /** 注入自定义 Client；缺省 30s 超时、http_errors=false（状态码自判）。 */
    public function __construct(?Client $client = null)
    {
        // guzzlehttp/guzzle 为 suggest/peer 依赖，缺失时 autoload 自然报错（README 注明）
        // allow_redirects=false（§7.4.1）：跟随重定向会改写已签名语义
        $this->client = $client ?? new Client([
            'http_errors' => false,
            'timeout' => 30,
            'allow_redirects' => false,
        ]);
    }

    /** 执行传输（实现 TransportInterface）；传输失败/响应体超限抛 WopException。 */
    public function send(string $method, string $url, array $headers, string $body): TransportResponse
    {
        try {
            $response = $this->client->request(\strtoupper($method), $url, [
                'headers' => self::toAssoc($headers),
                'body' => $body,
                'stream' => true, // 流式响应体：限额在读取过程中生效
                // 注入的 Client 可能已开跟随重定向，此处逐请求关闭（§7.4.1）
                'allow_redirects' => false,
            ]);
        } catch (GuzzleException $e) {
            // handler 感知（§7.3/K4）：ConnectException 按 PSR-18 契约即「连接未建立」——
            // StreamHandler 路径不携带 errno 且其 ConnectException 只出现在建连阶段（读阶段
            // 走 RequestException/psr7 异常），无 errno 直接判 connect；CurlHandler 路径把
            // 28/52 也归 connectionErrors，须凭 errno 精判防读超时被当连接失败重试。
            // RequestException 与无 errno 的非连接异常一律 sent（fail-safe）。
            $ctx = $e instanceof \GuzzleHttp\Exception\ConnectException
                || $e instanceof \GuzzleHttp\Exception\RequestException
                ? $e->getHandlerContext() : [];
            $errno = \is_int($ctx['errno'] ?? null) ? $ctx['errno'] : null;
            if ($e instanceof \GuzzleHttp\Exception\ConnectException) {
                $phase = $errno === null
                    ? WopTransportException::PHASE_CONNECT
                    : WopTransportException::phaseFromErrno($errno);
            } else {
                $phase = $errno === null
                    ? WopTransportException::PHASE_SENT
                    : WopTransportException::phaseFromErrno($errno);
            }
            throw new WopTransportException('传输失败: ' . $e->getMessage(), $phase, $errno, $e);
        }

        $responseHeaders = [];
        foreach ($response->getHeaders() as $name => $values) {
            $responseHeaders[$name] = \implode(', ', $values);
        }
        return new TransportResponse($response->getStatusCode(), $responseHeaders, self::readBodyLimited($response->getBody()));
    }

    /** 流式读取并累计字节；超限立即中止（防失控读）。 */
    private static function readBodyLimited(\Psr\Http\Message\StreamInterface $stream): string
    {
        $chunks = [];
        $received = 0;
        while (!$stream->eof()) {
            $chunk = $stream->read(self::READ_CHUNK);
            $received += \strlen($chunk);
            if ($received > self::MAX_RESPONSE_BYTES) {
                throw new WopException('响应体超过 ' . self::MAX_RESPONSE_BYTES . ' 字节上限');
            }
            $chunks[] = $chunk;
        }
        return \implode('', $chunks);
    }

    /**
     * @param list<string> $headerLines
     * @return array<string, string>
     */
    private static function toAssoc(array $headerLines): array
    {
        $assoc = [];
        foreach ($headerLines as $line) {
            $pos = \strpos($line, ':');
            if ($pos !== false) {
                $assoc[\trim(\substr($line, 0, $pos))] = \trim(\substr($line, $pos + 1));
            }
        }
        return $assoc;
    }
}
