# Product Overview

> 最后更新：2026-11-20 | 当前版本：v2.4.42

SSLcat 面向需要管理多个站点的运维人员，提供反向代理、TLS 证书管理、安全防护和 Web 管理后台。

## 当前能力与运行

- HTTP/HTTPS 代理、负载均衡、自动证书申请与续期。
- WAF、限流、威胁情报、CLI / MCP 管理及运行监控。
- Go + SQLite 后端，React / TypeScript / Vite 前端，支持 systemd 部署。
- 构建：`go build -o sslcat .`；运行：`./sslcat --config /etc/sslcat/sslcat.conf`。

## 文档入口

| 文档 | 内容 |
| --- | --- |
| [产品细节](docs/product/details.md) | 既有功能说明与历史设计 |
| [设计审查](docs/design-review.md) | 风险、整改顺序及验收要求 |
| [目录约定](docs/repository-layout.md) | 脚本、示例与历史报告的位置 |
| [更新记录](CHANGELOG.md) | 当前版本及历史归档入口 |

## 已知限制

外部 Tor 情报源在部分网络不可达，默认停用。AI 上游超过默认 10 秒未返回响应头会快速失败，可按规则调整 `response_header_timeout_sec`。设计审查中的安全及配置一致性问题仍待整改。
