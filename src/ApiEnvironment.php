<?php

declare(strict_types=1);

namespace Wop\Sdk;

/** 单次请求的 API 环境。 */
enum ApiEnvironment: string
{
    case Prod = 'prod';
    case Gray = 'gray';
    case Draft = 'draft';
}
