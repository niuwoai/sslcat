# 代理站点路径白名单、分流优先级与未匹配策略

本文档说明 SSLcat 反向代理站点的路径白名单（`path_prefixes` / `path_exact`）、子路由分流（`path_prefix_rules`）、站点独立未匹配策略（`unmatched_behavior`）以及与通配域名、全局回退的完整匹配优先级。

---

## 1. 请求匹配优先级（从高到低）

当 HTTP/HTTPS 请求到达 SSLcat 反向代理中间件时，严格按以下流水线决策：

```text
客户端请求
  ├─ 1. 域名匹配：精确域名（大小写不敏感） > 通配域名（*.example.com，后缀最长优先）
  │      └─ 未命中任何启用站点 → 全局 proxy.unmatched_behavior（默认 503）
  │
  ├─ 2. 站点入口路径白名单闸门（path_prefixes + path_exact）
  │      ├─ path_prefixes 为空 → 放行全部路径（向后兼容）
  │      └─ path_prefixes 非空 → 先执行 Fail-Closed 异常路径检查，再按 path_exact（精确/前缀）匹配
  │             └─ 未命中或异常路径 → 立即返回站点生效的 unmatched_behavior（未配置则继承全局）
  │                                    ※ 不触达任何后端、不弹登录页、不回落到通配域名
  │
  ├─ 3. 子路由分流（path_prefix_rules，仅启用规则参与）
  │      ├─ 按最长匹配前缀优先；长度相同时，exact=true 优先于 exact=false
  │      └─ 命中 → 转发至该子路由后端（仍受站点访问控制保护）
  │
  └─ 4. 站点默认后端（backends）
         └─ 经站点访问控制（如启用 auth_enabled）后，转发至默认后端或负载均衡组
```

---

## 2. 关键语义与安全约束

### 2.1 站点级 `unmatched_behavior` 覆盖全局
- 可选值：`""` / `inherit`（继承全局 `proxy.unmatched_behavior`）、`404`、`503`、`502`、`302`、`blank`。
- 当设为 `302` 时，可通过 `unmatched_redirect_url` 指定站点独立跳转地址（省略则继承全局 `proxy.unmatched_redirect_url`）。
- 仅影响当前站点的未命中路径，**不影响其他站点及全局策略**。

### 2.2 Fail-Closed 异常路径拦截
启用站点 `path_prefixes` 或匹配 `path_prefix_rules` 时，会同时检查原始 `RequestURI`、`URL.RawPath` 和 `URL.Path`。凡包含以下特征一律直接拒绝匹配：
- 编码分隔符或空字节：`%2f` / `%2F`、`%2e` / `%2E`、`%5c` / `%5C`、`%00`
- 点段：`.`、`..`（如 `/./mcp`、`/a/../mcp`、`/mcp/.`）
- 反斜杠：`\`（如 `/\mcp`、`/mcp\admin`）
- 重复斜杠：`//`（如 `//mcp`、`/mcp//`）

### 2.3 向后兼容与防误操作
- 既有配置省略 `path_prefixes`、`path_exact`、`unmatched_behavior` 时行为完全不变（全路径放行 + 继承全局未匹配策略）。
- `path_exact: true` 必须同时配置非空的 `path_prefixes`，否则校验失败。
- 更新时严格区分**字段省略**与**显式清除**：
  - 省略 `path_prefixes`：保留原有白名单不动。
  - 传入空数组 `[]` 或空白项：直接报错拒绝，防止意外放开整站。
  - 显式清除：MCP 传 `clear_path_prefixes: true`，CLI 传 `--clear-path-prefixes`。

---

## 3. 使用示例（仅公开精确 `/mcp`，其余返回 404）

### 3.1 通过 MCP 原子创建
```json
{
  "tool": "site_add",
  "arguments": {
    "domain": "mcp.example.com",
    "backend": { "host": "127.0.0.1", "port": 8080 },
    "enabled": true,
    "ssl_only": true,
    "path_prefixes": ["/mcp"],
    "path_exact": true,
    "unmatched_behavior": "404"
  }
}
```
- 后续仅更新其他属性时，`site_update` 省略 `path_prefixes` 会保持白名单不变。
- 查询生效策略：调用 `site_list` 或 `proxy_route_list`，响应包含 `path_prefixes`、`path_exact`、`unmatched_behavior`、`effective_unmatched_behavior`。

### 3.2 通过 CLI 原子配置
```bash
# 一次原子创建并启用受限站点
sslcat proxy add \
  --domain mcp.example.com \
  --target 127.0.0.1 \
  --port 8080 \
  --ssl \
  --path-prefixes /mcp \
  --path-exact \
  --unmatched-behavior 404

# 查看完整生效策略（支持 --json）
sslcat proxy show --domain mcp.example.com --json

# 仅修改后端端口（自动保留路径白名单与 404 策略）
sslcat proxy update --domain mcp.example.com --port 9090

# 显式清空路径白名单并恢复继承全局未匹配策略
sslcat proxy update --domain mcp.example.com --clear-path-prefixes --unmatched-behavior inherit
```

### 3.3 Web 管理台可视化分流走向图
在单个代理站点的 **详情页（概览 / 转发规则）** 以及 **新增/编辑页面** 中，提供了实时更新的 **站点流量分流走向图**，支持：
- 一眼查看 `入口域名 → 站点路径白名单闸门 → 子路由/访问控制 → 上游后端 / 未匹配直接响应` 全链路分支；
- 内置 **路径模拟试算** 输入框与快捷路径芯片，输入任意请求路径（如 `/mcp?x=1`、`/mcp/`、`/admin`、`//mcp`）即可高亮命中分支并展示真实判定结论。
