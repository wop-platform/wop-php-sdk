<?php

declare(strict_types=1);

namespace Wop\Sdk;

/** API 业务版本号。 */
final readonly class ApiVersion
{
    /** 构造业务版本号（1 至 2147483647）。 */
    public function __construct(public int $value)
    {
        if ($value < 1 || $value > 2147483647) {
            throw WopException::configuration('apiVersion 必须是 1 到 2147483647 的整数');
        }
    }
}
