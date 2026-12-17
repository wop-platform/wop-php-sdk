<?php

declare(strict_types=1);

namespace Wop\Sdk\Tests;

use Wop\Sdk\Transport\TransportInterface;
use Wop\Sdk\Transport\TransportResponse;
use Wop\Sdk\WopTransportException;

/**
 * 按脚本应答的传输桩：'ok' 返回 2xx，否则抛出给定异常；记录每次投递的目标 URL。
 */
final class ScriptedTransport implements TransportInterface
{
    /** @var list<string> */
    public array $urls = [];

    /** @var list<array<string, string>> */
    public array $headerLines = [];

    /** @var list<string> */
    public array $bodies = [];

    private int $index = 0;

    /**
     * @param list<string|WopTransportException|TransportResponse> $script
     */
    public function __construct(private readonly array $script)
    {
    }

    /**
     * @param list<string> $headers
     */
    public function send(string $method, string $url, array $headers, string $body): TransportResponse
    {
        $this->urls[] = $url;
        $this->headerLines[] = $headers;
        $this->bodies[] = $body;
        $step = $this->script[min($this->index, count($this->script) - 1)] ?? 'ok';
        $this->index++;

        if ($step === 'ok') {
            // 200 + 空头：入向验签失败但不抛（F6/I7），本测试只关心出向投递
            return new TransportResponse(200, [], '');
        }
        if ($step instanceof TransportResponse) {
            return $step;
        }
        throw $step;
    }
}
