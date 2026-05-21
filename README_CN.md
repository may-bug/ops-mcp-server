# MCP Server Collector

基于 Go 语言实现的 [Model Context Protocol (MCP)](https://modelcontextprotocol.io) 服务端，将主机系统指标、Docker 可观测性以及安全命令执行能力以 MCP 工具的形式暴露给 AI 客户端（如 Claude、Cursor 等）调用。专为 AI 辅助运维（ai-ops）场景设计，内置多层安全边界。

## 功能特性

- **系统指标采集** — 通过 [gopsutil](https://github.com/shirou/gopsutil) 采集 CPU、内存、磁盘、磁盘 I/O、网络、操作系统信息及进程列表
- **Docker 可观测性** — 列出/查看容器、镜像、网络、数据卷；查看及实时流式输出容器日志；获取容器资源使用统计
- **安全命令执行** — 经过完整安全管线（风险分类、黑名单/白名单、参数约束、审批门禁）的主机命令和 `docker exec` 执行
- **多层安全边界** — 速率限制、Shell 注入检测、命令风险分级、结果大小限制、容器范围过滤、审计日志
- **Nacos 服务发现** — 启动时自动注册到 Nacos，支持网关路由与服务发现
- **MCP Streamable HTTP 传输** — 实现 MCP Streamable HTTP 协议，支持 Bearer Token 认证
- **生产就绪** — 结构化 JSON 日志、优雅关闭、可配置超时、Docker 容器化部署

## 快速开始

### 环境要求

- Go 1.25+（源码编译）
- Docker 守护进程（可选，用于 Docker 相关工具）
- Nacos 服务端（可选，用于服务注册发现）

### 编译

```bash
go build -o mcp-server ./cmd/
```

### 运行

```bash
# 复制示例配置并修改
cp configs/config.example.yaml config.yaml

# 启动服务
./mcp-server --config config.yaml
```

命令行参数：

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--config` | `config.yaml` | 配置文件路径 |
| `--log-level` | （来自配置） | 覆盖日志级别：`debug`、`info`、`warn`、`error` |
| `--log-format` | （来自配置） | 覆盖日志格式：`json`、`text` |

### Docker 部署

```bash
docker compose build
# 编译产物输出到 ./dist/mcp-server
```

## MCP 工具列表

### 系统信息

| 工具名称 | 风险等级 | 说明 |
|---------|---------|------|
| `get_cpu_info` | safe | CPU 型号、核心数及使用率 |
| `get_memory_info` | safe | 物理内存与交换分区使用情况 |
| `get_disk_info` | safe | 磁盘分区、使用率及挂载点 |
| `get_disk_io` | restricted | 磁盘读写 I/O 统计 |
| `get_network_info` | safe | 网卡信息、IP 地址、MAC 地址、流量统计 |
| `get_os_info` | safe | 主机名、操作系统、内核版本、运行时长 |
| `get_process_list` | restricted | 运行中的进程列表（默认关闭） |

### Docker 信息

| 工具名称 | 风险等级 | 说明 |
|---------|---------|------|
| `docker_list_containers` | safe | 列出容器，支持名称/状态过滤 |
| `docker_inspect_container` | restricted | 容器详细信息（敏感环境变量已脱敏） |
| `docker_container_stats` | restricted | CPU、内存、网络、块设备 I/O 统计 |
| `docker_list_images` | safe | 列出镜像，支持虚悬镜像过滤 |
| `docker_list_networks` | safe | 列出网络，含驱动、作用域、子网信息 |
| `docker_list_volumes` | safe | 列出数据卷，含驱动与挂载点 |

### Docker 日志

| 工具名称 | 风险等级 | 说明 |
|---------|---------|------|
| `docker_logs_tail` | restricted | 获取容器最后 N 行日志 |
| `docker_logs_since` | restricted | 获取指定时间点之后的日志 |
| `docker_logs_range` | restricted | 获取两个时间点之间的日志 |
| `docker_logs_follow` | sensitive | 实时流式输出日志（受并发数限制） |

### 命令执行

| 工具名称 | 风险等级 | 说明 |
|---------|---------|------|
| `exec_command` | dynamic（动态判定） | 在主机上执行命令（经安全边界检查） |
| `docker_exec` | sensitive | 在运行中的容器内执行命令 |

## HTTP API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/mcp` | POST | JSON-RPC 2.0 端点，处理所有 MCP 操作 |
| `/health` | GET | 健康检查，返回 `{"status":"ok"}` |

### JSON-RPC 方法

| 方法 | 说明 |
|------|------|
| `initialize` | 服务握手，返回协议版本与能力声明 |
| `tools/list` | 列出所有已注册工具及其 JSON Schema 输入定义 |
| `tools/call` | 根据名称和参数调用指定工具 |
| `notifications/cancelled` | 取消会话（清理活跃流） |

### 认证方式

客户端通过 `Authorization: Bearer <token>` 请求头传递认证令牌。网关到服务器的代理场景同时支持 `X-Auth: <token>` 请求头。

## 配置说明

所有配置集中在一个 YAML 文件中。完整注释版示例见 [`configs/config.example.yaml`](configs/config.example.yaml)。

### 环境变量替换

配置值支持 `${ENV_VAR}` 和 `${ENV_VAR:default}` 占位符语法，用于注入密钥等敏感信息：

```yaml
server:
  auth:
    token: "${MCP_AUTH_TOKEN}"
```

### 主要配置项

```yaml
server:
  port: 9090              # HTTP 监听端口
  host: "0.0.0.0"         # 绑定地址（0.0.0.0 表示所有网卡）
  auth:
    enabled: true          # 是否启用 Bearer Token 认证
    token: "${MCP_AUTH_TOKEN}"  # 认证令牌

mcp:
  name: "server-collector" # MCP 服务名称
  version: "1.0.0"        # 版本号

docker:
  enabled: true           # 是否启用 Docker 相关工具
  socket: ""              # 留空自动检测；可手动指定 Docker Socket 路径

server_info:
  process_list_enabled: false  # 是否启用进程列表工具（涉及隐私）
  process_sanitize: true       # 是否对进程命令行参数脱敏

logging:
  level: "info"           # 日志级别：debug | info | warn | error
  format: "json"          # 日志格式：json | text
  output: "stdout"        # 输出目标：stdout | stderr | file:./path/to/log
```

## 安全边界

命令执行路径（`exec_command`、`docker_exec`）会经过多阶段安全管线处理：

1. **速率限制** — 基于令牌桶算法（默认 100 RPS），防止滥用
2. **命令分类** — 分析命令并赋予风险等级（`safe`、`restricted`、`sensitive`、`dangerous`、`blocked`）
3. **Shell 注入检测** — 拦截命令替换（`$(...)`、`` `...` ``）、管道传 Shell（`curl ... | sh`）、Fork 炸弹等注入模式
4. **策略评估** — 依据可配置的黑名单（正则 + 命令名）、白名单（若启用）、参数约束及自动批准阈值进行判定
5. **审批门禁**（可选） — `sensitive` 及以上等级命令需一次性审批令牌
6. **容器范围过滤** — 基于 Glob 模式的白名单，限制 `docker_exec` 可操作的容器
7. **结果限制** — 输出超过可配置字节上限（默认 1 MB）时自动截断

### 风险等级

| 等级 | 示例命令 | 行为 |
|------|---------|------|
| `safe` | `df`、`du`、`free`、`uptime`、`ls`、`pwd`、`whoami`、`docker ps` | 自动批准 |
| `restricted` | `cat`、`tail`、`grep`、`ps`、`netstat`、`ping`、`ss`、`find` | 自动批准（阈值可配置） |
| `sensitive` | `systemctl restart/start/stop`、`docker kill/pause`、`kill`、`killall` | 可能需要审批 |
| `dangerous` | `rm`、`mv`、`chmod`、`apt`、`yum`、`pip`、`shutdown`、`reboot` | 可能需要审批 |
| `blocked` | Shell 注入、`iptables`、`nc`、`rm -rf /`、`mkfs.*` | 始终拒绝 |

### 命令参数约束

针对特定命令的子命令白名单/黑名单，防止危险操作：

```yaml
arg_constraints:
  systemctl:
    sub_commands: ["status", "restart", "start", "stop", "reload", "enable", "disable"]
  docker:
    sub_commands: ["ps", "inspect", "logs", "stats", "images"]
    blocked_sub: ["rm", "rmi", "prune", "system"]
  kubectl:
    sub_commands: ["get", "describe", "logs", "top"]
    blocked_sub: ["delete", "apply", "create", "edit", "patch"]
```

## Nacos 集成

服务端支持启动时自动注册到 [Nacos](https://nacos.io) 服务中心，流程如下：

1. 向 Nacos 发起认证
2. 注册 MCP 服务元数据（名称、版本、协议、工具列表）
3. 注册为 Nacos 服务实例
4. 启动定期心跳上报

关闭时自动执行服务注销。

```yaml
nacos:
  enabled: false                     # 是否启用
  server_addr: "127.0.0.1:8848"      # Nacos 服务地址
  namespace: "public"                # 命名空间 ID
  group: "DEFAULT_GROUP"             # 分组名称
  username: "nacos"                  # 用户名
  password: "${NACOS_PASSWORD}"      # 密码（支持环境变量）
  service_name: "server-collector"   # 服务名称
  protocol: "streamable"             # MCP 协议类型
  export_path: "/mcp"                # MCP 端点路径
  heartbeat_interval: 5              # 心跳间隔（秒）
```

## 项目结构

```
mcp-server/
├── cmd/
│   └── main.go                  # 应用入口
├── internal/
│   ├── config/
│   │   └── config.go            # 配置加载、默认值、环境变量解析
│   ├── mcp/
│   │   ├── server.go            # MCP JSON-RPC 处理（initialize、tools/list、tools/call）
│   │   ├── transport.go         # HTTP 传输层、中间件、路由
│   │   ├── auth.go              # Bearer + X-Auth 令牌认证中间件
│   │   └── logging.go           # 结构化日志（slog）
│   ├── tools/
│   │   ├── registry.go          # 线程安全的工具注册中心
│   │   ├── server_info.go       # 系统指标工具注册
│   │   ├── docker_info.go       # Docker 信息工具注册
│   │   ├── docker_logs.go       # Docker 日志工具注册
│   │   ├── command_exec.go      # exec_command + docker_exec 注册
│   │   └── stream_manager.go    # 并发日志流管理
│   ├── collectors/
│   │   ├── system.go            # 基于 gopsutil 的系统指标采集
│   │   └── docker.go            # Docker SDK 客户端
│   ├── registration/
│   │   ├── nacos.go             # Nacos 客户端（登录、MCP注册、实例注册、心跳、注销）
│   │   └── connection_info.go   # 控制台 + 文件连接信息输出
│   └── boundary/
│       ├── pipeline.go          # 安全管线编排
│       ├── classifier.go        # 命令风险分类器
│       ├── policy_engine.go     # 黑名单/白名单/参数约束执行引擎
│       ├── approval.go          # 一次性审批令牌管理
│       ├── rate_limiter.go      # 令牌桶速率限制器
│       ├── result_limiter.go    # 输出大小截断
│       └── container_scope.go   # 基于 Glob 的容器名称白名单
├── configs/
│   └── config.example.yaml      # 带注释的示例配置文件
├── Dockerfile                   # 多阶段 Docker 构建
├── docker-compose.yml           # Docker Compose 构建
├── go.mod
└── go.sum
```
