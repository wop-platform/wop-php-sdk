<?php

declare(strict_types=1);

namespace Wop\Sdk;

/**
 * 传输层失败（system 类），带传输阶段以判定 Failover 可重试性（config-spec §7.3/K4）。
 *
 * - `connect`：连接尚未建立、请求字节未发出 —— 切备用网关无重复副作用；
 * - `sent`：请求字节已发出（含读超时）—— 重试可能造成非幂等 POST 重复提交，禁止 Failover。
 *
 * 阶段无法判别时取 `sent`（fail-safe：宁可不切，也不冒重复提交风险）。
 */
class WopTransportException extends WopException
{
    public const PHASE_CONNECT = 'connect';
    public const PHASE_SENT = 'sent';

    /**
     * @param string   $message  对外文案
     * @param string   $phase    connect | sent
     * @param int|null $errno    底层错误码（cURL errno / null = 不适用），便于排障
     * @param \Throwable|null $previous 原始异常（保留分类依据）
     */
    public function __construct(
        string $message,
        public readonly string $phase = self::PHASE_SENT,
        public readonly ?int $errno = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * cURL errno → 传输阶段（§7.3/K4），Curl/Guzzle 两适配器共用同一张表。
     *
     * 5 COULDNT_RESOLVE_PROXY / 6 COULDNT_RESOLVE_HOST / 7 COULDNT_CONNECT 属连接阶段；
     * 28 OPERATION_TIMEDOUT 对连接与读两阶段同码、52 GOT_NOTHING 空响应，其余一律 sent
     * （fail-safe：宁可不切，不冒非幂等 POST 重复提交风险）。
     */
    public static function phaseFromErrno(int $errno): string
    {
        return match ($errno) {
            5, 6, 7 => self::PHASE_CONNECT,
            default => self::PHASE_SENT,
        };
    }
}
