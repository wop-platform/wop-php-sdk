# ADR: DTO 请求体的编码保真（日期时间与无法编码的值）

- 状态: Accepted
- 基线: `0725a9d`
- 范围: `src/WopClient.php`、`tests/WopClientEncodingFidelityTest.php`

## 背景与裁决

ADR 0001 让 value body 直接走 `json_encode`。值因此原样失真上线：
`DateTime` / `DateTimeImmutable` 被编成 `{"date":…,"timezone_type":…,"timezone":…}`，
不是平台契约的日期时间形态；属性全部 private / protected 的对象、闭包与持有内容的容器被静默编成 `{}`。
`jsonSerialize()` 的返回值不经归一时，同样的失真在返回值里出现。

**裁决**：`json_encode` 之前先对 value body 做一次递归归一（`normalizeForJson`）。
跨语言契约以 wop-specs 附录 O6 为准：

- O6.4：`DateTimeInterface` 换算到 `+08:00` 墙钟，输出 `yyyy-MM-dd HH:mm:ss`；
  微秒非零时追加毫秒三位，更细部分截断；换算后的年份须在 `0001–9999` 内。
- O6.5：没有忠实 JSON 表示的值抛 `WopException::configuration`，发生在签名与网络 IO 之前。
- O6.1–O6.3：PHP 没有十进制类型，整数与二进制浮点保持标准库输出，SDK 不改写。

### 年份在换算到 `+08:00` 之后判

`formatWallClock` 是 `DateTimeInterface` 的唯一出口：先换到 `+08:00` 墙钟，再取年份。
换算后的年份不在 `0001–9999` 内抛 `WopException::configuration`，消息写明年份与合法范围。
UTC `9999-12-31 20:00:00` 与 `0001-01-01 00:00:00+09:00` 的输入年份在范围内，换算后分别进入 10000 年与 0 年，同样抛错。

### 归一只替换需要替换的子值

`normalizeForJson` 返回 `null` 表示「原值可原样编码」；归一结果不会是 `null`。
数组只在首个子值被替换时才复制，对象只在后代被替换时才换成 `stdClass` 副本。
不含日期时间的 body，线上字节与归一前逐字节相同。
`JsonSerializable` 对象例外：返回值无变化也换成包装对象（见「`JsonSerializable` 的返回值归一后回放」）。

### 复制数组前先解除引用槽

数组元素可能是指向调用方变量的引用（`$body['at'] = &$at`）。
往这种数组的副本里赋值会写穿到调用方的变量上。
首个替换发生时先用 `array_map` 取一份无引用副本，之后的写入只落在这份副本上。

### 公开属性取 `json_encode` 的视图

`(array)` 强转后去掉 `\0` 前缀键（private / protected 属性），剩下的就是 `json_encode` 会输出的属性。
不用 `get_object_vars`：它对 `ArrayObject`、`ArrayIterator` 看不到 storage，
而 `json_encode` 能把 storage 忠实编码成对象。
闭包单列一条：`(array)` 强转的闭包带一个指向自身的槽（PHP 8.5 实测），走通用规则会误报成循环引用。

一个属性都没有的对象（空匿名类、只有未初始化的 typed 属性、空的 `ArrayObject` / `ArrayIterator`）
强转后没有任何键，按 O6.5 原样输出 `{}`，不报错。
没有可见属性、却有数据上不了线时才抛配置类错误：被过滤掉的 private / protected 属性，
或容器与生成器持有的内容（实现 `Countable` 且 `count() > 0`，或是 `Generator`）。
空容器输出 `{}`。有可见属性的对象按可见属性编码，不看它是否实现 `Countable`。
没有实现 `Countable` 的迭代器（如 `IteratorAggregate`）持有多少内容 SDK 无从得知，不运行它的迭代代码，仍输出 `{}`。

对象被替换时统一换成 `stdClass`。`ArrayObject` 的列表 storage 编码成 JSON 对象，与 `json_encode` 的形态一致。

### `JsonSerializable` 的返回值归一后回放

`jsonSerialize()` 的返回值是 body 值树的一部分，与 body 其它位置同规则归一。
归一时显式调用一次 `jsonSerialize()`，递归归一返回值，再用只回放结果的包装对象替换原对象。
`json_encode` 因此不再调用调用方代码；每个出现位置仍只调用一次，兄弟位置出现两次就调用两次。
`jsonSerialize()` 与 `count()` 是调用方代码，它们抛出的异常原样冒泡，不包装成配置类错误。

返回值是 `JsonSerializable` 时各计一层深度；返回值是数组或普通对象时沿用当前层，与普通对象属性表同口径。原对象登记在递归路径上。
返回 `$this` 或含自身的数组报循环引用。
每次返回新对象的 `jsonSerialize()` 链没有可识别的环，由深度上限截断；原生 `json_encode` 在这条链上段错误（PHP 8.5 实测）。

枚举原样放行，backing 值由语言决定。枚举同时实现 `JsonSerializable` 时以 `jsonSerialize()` 的返回值为准，与 `json_encode` 的优先级一致。
纯枚举没有 backing 值，`json_encode` 自己抛 `JsonException`，归一后仍是 configuration 类错误。

### 深度上限与 `json_encode` 对齐

`json_encode` 的栈深上限是 512 层。归一沿用同一上限：
它截断数组引用环（`$a['self'] = &$a` 会让逐层复制无限进行），
又不拒绝 `json_encode` 本来能编码的 body。
对象环（对象出现在自己的后代里）单独报循环引用；同一对象出现在兄弟位置不是环。

归一是 PHP 递归。Xdebug 的 develop 模式按自己的 `xdebug.max_nesting_level` 中止更深的递归
（实测：配置为 512 帧时，512 层的 body 被 Xdebug 中止而不是抛 `WopException`）。
SDK 不读取也不改写调试器配置；测试断言深度边界时临时调高它。

### PHP 语言层的边界

- 没有纯日期类型：午夜的 `DateTime` 是日期时间，输出 `yyyy-MM-dd 00:00:00`。纯日期用字符串传。
- 没有十进制类型：`0.0000001` 以 float 传入即按标准库输出 `1.0e-7`。十进制用字符串传，数字原样上线。
- 超出 int64 的整数字面量在语言层变成 float。大整数用字符串传。
- 只出公开属性是 `json_encode` 的既有语义：私有属性与公开属性并存的对象，私有属性不上线，不报错。
- 没有不带时区的日期时间类型：`new DateTime('2026-12-15 17:00:00')` 附着 `date.timezone`，SDK 按带时区的值换算到 `+08:00`。墙钟原样输出就显式传 `+08:00` 时区。
- 顶层 `string` body 原样直发，不做 UTF-8 校验；非法 UTF-8 只在 value 编码内报错。

**不做**：

- 不改 none / raw body 的行为，不改 `verifyResponse` / `verifyCallback`。
- 不改写 `json_encode` 有专用形态的其它内部类（如 `DateTimeZone`）。
- 不新增第三方 JSON 依赖。

## 证据

### 1. 跨语言向量（`tests/WopClientEncodingFidelityTest.php`）

表驱动用例逐条断言 `wireBody` 与 `x-wop-content-digest`，期望值写死：

- V1–V6：`+08:00`、`Z`、`-05:00` 三种时区输入的墙钟输出，含毫秒截断与换算跨日。
- V7、V8–V10 在 PHP 不适用，各有一行钉住实际行为：午夜仍是日期时间；十进制以字符串原样上线。
- V11、V13：int64 原样上线；二进制浮点只断言往返相等，不断言字节。
- 另钉住 `DateTime` 子类、顶层日期时间、嵌套数组与对象属性、空 `stdClass`、空匿名类、
  未初始化 typed 属性的对象、空 `ArrayObject` / `ArrayIterator`、
  backed 枚举、`JsonSerializable`、`ArrayObject`、同一对象出现在兄弟位置。
- 年份边界放行：UTC `9999-12-31 15:59:59` 换算为 `9999-12-31 23:59:59`，`0001-01-01 00:00:00 +08:00` 原样。
- `jsonSerialize()` 返回值：含 `DateTime` / `DateTimeImmutable` 的数组按 O6.4 输出；顶层 body 是 `JsonSerializable` 同样归一；
  实现 `JsonSerializable` 的枚举以返回值为准。
- 容器边界：空 `SplStack` / `WeakMap` 输出 `{}`；`jsonSerialize()` 返回空容器同样输出 `{}`；实现 `Countable` 的对象有公开属性时按公开属性编码。

### 2. 无法编码的值先于签名与网络 IO

错误用例用私钥不可用的客户端调 `execute`：走到签名必然抛「RSA 私钥解析失败」，
抛出的是编码错误即证明未到签名；同时断言传输桩没有收到调用。
覆盖 `NAN` / `INF`、资源、闭包、纯枚举、无可见属性的对象（私有属性、被过滤的属性加未初始化的公开属性、
持有内容的 `SplStack` / `SplObjectStorage` / `WeakMap` / `Generator`）、对象自环与互环、
数组引用环、512 层边界、年份越界（年份 0、负年份、UTC `9999-12-31 20:00:00`、`0001-01-01 00:00:00+09:00`，各含 `DateTime` 与 `DateTimeImmutable`）、
`jsonSerialize()` 返回的不可编码值（含非空 `SplStack`、`Generator`）与自引用。

### 3. `jsonSerialize()` 的调用次数、异常与链长

`jsonSerialize()` 内计数：同一对象在兄弟位置出现两次，调用两次，线上字节取自各自的返回值。
`jsonSerialize()` 抛 `RuntimeException`：原类原消息冒泡，传输桩没有收到调用。
每次返回新对象的链：512 个对象编码为 `"end"` 或 `{}`，第 513 个按深度上限拒绝。
返回值是数组或普通对象时沿用当前层：`PayloadDto` 包 512 层数组放行、513 层拒绝；
返回对象、对象属性再是返回数组的 `JsonSerializable` 与普通对象属性表同口径。
返回值内嵌的 `JsonSerializable` 各自调用一次，包装对象只回放；引用槽不写穿调用方。

### 4. 不改写调用方数据

数组元素与对象属性都指向同一个 `DateTime` 变量时，归一后该变量与原数据仍是 `DateTime` 对象。
`jsonSerialize()` 返回值里的引用槽指向调用方变量或对象时同样不写穿。

### 5. 变异测试

`.ci/mutation-run.php` 同一算法，范围限定 `src/WopClient.php`：128 个变异体，存活 7 个，
全部落在本 ADR 之前的代码行；新增逻辑无存活变异体。
