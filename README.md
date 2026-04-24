# web-cli

一个使用 Go 编写的 mDNS 资产测绘 CLI。  
程序面向局域网场景，通过 mDNS 发现服务实例，结合 IP 网段和端口范围过滤结果，并对命中的服务进行二次探测，输出结构化 JSON 资产信息。

## 项目目标

输入指定的：

- IP 网段
- 端口范围

输出该范围内通过 mDNS 暴露的资产信息，至少包含：

- `ip`
- `port`
- `hostname`
- `service_name`
- `service_type`
- `banner`

其中 `banner` 除了保留 mDNS 原始 TXT 信息外，还会尽可能补充 HTTP、TLS、TCP 可达性等识别结果。

## 功能说明

当前版本实现了以下能力：

- 发送 `_services._dns-sd._udp.local` 查询，发现局域网内的 mDNS 服务类型
- 对发现的服务类型继续查询并解析 `PTR`、`SRV`、`TXT`、`A`、`AAAA`
- 聚合为统一的服务资产模型
- 按用户输入的 `CIDR` 和端口范围进行过滤
- 对命中的服务做二次探测
- 支持 `--debug` 输出 mDNS 查询与接收日志
- 输出统一 JSON 结果，便于自动化处理

当前识别逻辑包括：

- `HTTP/HTTPS`
  - 探测首页
  - 提取状态码、`Server` 头、页面标题、重定向地址、`WWW-Authenticate`
- `TLS`
  - 提取证书主题、公用名、组织、DNSNames、Issuer
- `TCP`
  - 判断端口是否可达
- `mDNS TXT`
  - 保留原始 TXT 项
  - 对常见字段做结构化提取，例如 `path`、`accessType`、`accessPort`、`model`、`displayModel`、`fwVer`、`fwBuildNum`

## 技术栈

- 语言：Go `1.25.6`
- 标准库能力：
  - `net`：网络接口、UDP 多播、TCP 连接
  - `context`：超时控制
  - `flag`：CLI 参数解析
  - `encoding/json`：结果输出
  - `net/http`：HTTP/HTTPS 探测
  - `crypto/tls`：TLS 证书识别
- 实现方式：
  - 手写 mDNS/DNS 报文构造与解析
  - 手写记录聚合和过滤逻辑
  - 无第三方依赖

## 项目结构

```text
web-clii/
├── main.go                  # CLI 入口
├── internal/
│   ├── filter/              # CIDR 和端口范围过滤
│   ├── model/               # 输出模型定义
│   └── output/              # 结果封装
└── scanner/
    ├── mdns/                # mDNS 查询、报文解析、记录聚合
    └── probe/               # HTTP/TLS/TCP 二次探测
```

## 构建

在项目根目录执行：

```bash
go build .
```

构建完成后会生成可执行文件：

```bash
./web-cli
```

也可以直接运行：

```bash
go run . --cidr 192.168.1.0/24 --ports 1-10000
```

## 使用说明

### 命令参数

```bash
go run . --cidr <CIDR> --ports <START-END> [--timeout 5s] [--iface en0] [--output json] [--debug]
```

参数说明：

- `--cidr`
  - 必填
  - 目标 IP 网段，例如 `192.168.1.0/24`
- `--ports`
  - 必填
  - 端口范围，例如 `1-10000`
- `--timeout`
  - 可选
  - 扫描总超时时间，默认 `5s`
- `--iface`
  - 可选
  - 指定网卡名称，例如 `en0`
  - 不指定时会遍历所有可用的多播网卡
- `--output`
  - 可选
  - 当前仅支持 `json`
- `--debug`
  - 可选
  - 开启 mDNS 调试日志，输出到 `stderr`
  - 适合配合重定向保存 `result.json` 和 `debug.log`

### 示例

```bash
go run . --cidr 192.168.1.0/24 --ports 1-10000 --timeout 8s
```

指定网卡：

```bash
go run . --cidr 192.168.1.0/24 --ports 1-10000 --iface en0
```

构建后二进制运行：

```bash
./web-cli --cidr 192.168.1.0/24 --ports 1-10000
```

保存扫描结果和调试日志：

```bash
go run . --cidr 192.168.124.0/24 --ports 1-10000 --iface en0 --timeout 15s --debug > result.json 2> debug.log
```

### CIDR 输入规则

- `--cidr` 必须传标准 CIDR，不支持裸 IP
- 扫描整个局域网示例：`192.168.124.0/24`
- 仅过滤单台主机示例：`192.168.124.34/32`
- 语法上可以传公网 CIDR，例如 `8.8.8.8/32`
- 但本程序基于 mDNS，多数情况下只适用于本地局域网，不适合公网资产发现

## 输出说明

程序输出为 JSON，顶层结构包括：

- `scan_input`
  - 本次扫描输入参数
- `services`
  - 发现并过滤后的服务资产列表
- `answers`
  - 原始 mDNS 服务类型列表
- `stats`
  - 统计信息

### 实际输出样例

以下是本机在 `192.168.124.0/24`、接口 `en0`、超时 `15s` 条件下的真实扫描结果节选：

```json
{
  "scan_input": {
    "cidr": "192.168.124.0/24",
    "ports": "1-10000",
    "timeout": "15s"
  },
  "services": [
    {
      "ip": "192.168.124.34",
      "ipv6": "fe80::10fd:d175:379d:4e49",
      "port": 7000,
      "hostname": "starlakedeMacBook-Air.local",
      "service_name": "airplay",
      "service_type": "_airplay._tcp.local",
      "instance_name": "starlake的MacBook Air._airplay._tcp.local",
      "ttl": 4500,
      "txt": {
        "deviceid": "7A:53:9E:60:7F:B0",
        "features": "0x4A7FCFD5,0x38174FDE",
        "model": "Mac14,15",
        "protovers": "1.1",
        "srcvers": "940.23.1"
      },
      "banner": {
        "summary": "_airplay._tcp.local txt=...",
        "raw_txt": [
          "act=2",
          "acl=0",
          "deviceid=7A:53:9E:60:7F:B0",
          "features=0x4A7FCFD5,0x38174FDE",
          "model=Mac14,15",
          "protovers=1.1",
          "srcvers=940.23.1"
        ],
        "tcp": {
          "reachable": false,
          "protocol": "tls",
          "note": "dial tcp 192.168.124.34:7000: i/o timeout"
        },
        "fingerprints": {
          "model": "Mac14,15"
        },
        "metadata": {
          "service_type": "_airplay._tcp.local"
        }
      },
      "source": "mdns"
    }
  ],
  "answers": {
    "ptr": [
      "_airplay._tcp.local",
      "_companion-link._tcp.local",
      "_raop._tcp.local",
      "cloudhub.p2p.udp.local"
    ]
  },
  "stats": {
    "service_count": 2
  }
}
```

这次真实测试说明了几件事：

- 程序已经能正确发现本机暴露的 `_airplay._tcp.local` 和 `_raop._tcp.local`
- `answers.ptr` 展示的是发现到的服务类型全集
- `services` 展示的是成功聚合出 `SRV + 地址 + 端口` 且通过过滤后的最终资产
- `answers.ptr` 中的服务类型不一定都会出现在 `services` 中
- mDNS 发现成功，不代表后续 TCP/TLS 二次探测一定成功

## 识别流程

程序执行流程如下：

1. 通过 mDNS 多播查询服务类型列表
2. 对发现的服务类型继续查询实例详情
3. 解析并聚合 `PTR/SRV/TXT/A/AAAA`
4. 依据 `--cidr` 和 `--ports` 过滤资产
5. 对命中结果执行二次探测
6. 以 JSON 输出最终结果

## 调试说明

当你怀疑扫描没有结果或者需要确认查询是否发出时，可以开启：

```bash
go run . --cidr 192.168.124.0/24 --ports 1-10000 --iface en0 --timeout 15s --debug > result.json 2> debug.log
```

`result.json` 保存结构化扫描结果，`debug.log` 保存调试日志。

### 实际日志样例

```text
[mdns] scan interface=en0
[mdns] send iface=en0 qname=_services._dns-sd._udp.local qtype=12
[mdns] recv iface=en0 service_types=_airplay._tcp.local,_raop._tcp.local,_companion-link._tcp.local
[mdns] send iface=en0 qname=_airplay._tcp.local qtype=12
[mdns] send iface=en0 qname=_airplay._tcp.local qtype=255
[mdns] send iface=en0 qname=_raop._tcp.local qtype=12
[mdns] send iface=en0 qname=_raop._tcp.local qtype=255
[mdns] done iface=en0 packets=37 parse_errors=0 discovered_ptr=4
```

### 日志字段说明

- `scan interface=en0`
  - 开始在指定网卡上扫描
- `send iface=en0 qname=... qtype=...`
  - 已经发出 mDNS 查询
- `recv iface=en0 service_types=...`
  - 已经收到 `_services._dns-sd._udp.local` 的 PTR 响应
- `packets=37`
  - 本次扫描期间共收到 37 个 UDP 数据包
- `parse_errors=0`
  - 本次扫描没有 DNS 报文解析错误
- `discovered_ptr=4`
  - 一共发现了 4 个服务类型

### 如何判断程序是否正常

- `result.json` 中 `answers.ptr` 非空：说明 mDNS 发现正常
- `services` 非空：说明至少有部分服务完成了聚合并通过过滤
- `debug.log` 中出现 `recv iface=... service_types=...`：说明收包正常
- `debug.log` 中 `parse_errors=0`：说明报文解析正常
- 如果 `answers.ptr` 非空但 `services` 为空，通常说明服务类型发现到了，但没有聚合出满足条件的实例记录

## 测试

运行单元测试：

```bash
go test ./...
```

当前测试覆盖：

- CLI 参数解析
- CIDR / 端口范围过滤
- mDNS 报文解析和聚合

## 适用范围与限制

- 适用于同一二层网络或可接收 mDNS 多播流量的局域网环境
- `--cidr` 当前用于过滤发现结果，不是逐 IP 主动单播扫描
- 当前仅支持 `json` 输出
- 目前 IPv4 mDNS 发送与监听已实现，资产结果中可保留解析到的 IPv6 地址
- 对 HTTP / HTTPS / TLS 的识别较完整
- 对 SMB / AFP / 设备类服务，当前主要依赖 mDNS TXT 和 TCP 可达性，不包含完整协议握手指纹
- 发现到服务后，二次探测可能仍然失败，例如服务未开放对应 TCP 连接、设备策略限制连接、或协议并非当前探测器已支持的类型
- 当前实测已验证可发现 macOS 暴露的 `_airplay`、`_raop` 等 Bonjour 服务

## 后续可扩展方向

- 增加文本表格输出和文件输出
- 增加 SMB、AFP、MQTT 等协议的专用 Banner 探测
- 增加并发控制和更细粒度的超时配置
- 增加结果导出能力，例如 JSONL、CSV
- 增加真实网络环境下的集成测试样本
