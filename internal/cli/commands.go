package cli

import (
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xurenlu/sslcat/internal/config"
	"github.com/xurenlu/sslcat/internal/security"
)

// Command 表示一个 CLI 命令
type Command struct {
	Name        string
	Description string
	Handler     func(args []string) error
}

// CLI 管理器
type Manager struct {
	commands   map[string]*Command
	config     *config.Config
	configFile string
	version    string
	build      string
}

// NewManager 创建新的 CLI 管理器
func NewManager() *Manager {
	return &Manager{
		commands: make(map[string]*Command),
	}
}

// RegisterCommand 注册命令
func (m *Manager) RegisterCommand(cmd *Command) {
	m.commands[cmd.Name] = cmd
}

// Execute 执行命令
func (m *Manager) Execute(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("no command specified")
	}

	commandName := args[0]
	cmd, exists := m.commands[commandName]
	if !exists {
		return fmt.Errorf("unknown command: %s", commandName)
	}

	return cmd.Handler(args[1:])
}

// HasCommand 判断命令是否已注册。
func (m *Manager) HasCommand(name string) bool {
	_, exists := m.commands[name]
	return exists
}

// ShowHelp 显示帮助信息
func (m *Manager) ShowHelp() {
	fmt.Println("SSLcat CLI Commands:")
	fmt.Println()

	names := make([]string, 0, len(m.commands))
	for name := range m.commands {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cmd := m.commands[name]
		fmt.Printf("  %-15s %s\n", name, cmd.Description)
	}
	fmt.Println()
	fmt.Println("Use 'sslcat <command> --help' for detailed help")
}

// 配置管理命令
func (m *Manager) RegisterConfigCommands() {
	// config show
	m.RegisterCommand(&Command{
		Name:        "config",
		Description: "Configuration management",
		Handler: func(args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("config subcommand required (show|set|get)")
			}

			subcmd := args[0]
			switch subcmd {
			case "show":
				return m.showConfig(args[1:])
			case "set":
				return m.setConfig(args[1:])
			case "get":
				return m.getConfig(args[1:])
			default:
				return fmt.Errorf("unknown config subcommand: %s", subcmd)
			}
		},
	})
}

// showConfig 显示配置
func (m *Manager) showConfig(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 格式化输出配置
	data, err := json.MarshalIndent(m.config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	fmt.Println(string(data))
	return nil
}

// setConfig 设置配置项
func (m *Manager) setConfig(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: sslcat config set <key> <value>")
	}

	key := args[0]
	value := args[1]

	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 解析配置路径 (例如: server.port, ssl.email)
	keys := strings.Split(key, ".")
	if len(keys) < 2 {
		return fmt.Errorf("invalid config key format, use dot notation (e.g., server.port)")
	}

	// 使用反射设置配置值
	if err := m.setConfigValue(m.config, keys, value); err != nil {
		return fmt.Errorf("failed to set config: %w", err)
	}

	// 保存配置到文件
	if err := m.saveConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("✅ 配置已更新: %s = %s\n", key, value)
	return nil
}

// getConfig 获取配置项
func (m *Manager) getConfig(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sslcat config get <key>")
	}

	key := args[0]

	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 解析配置路径
	keys := strings.Split(key, ".")
	if len(keys) < 2 {
		return fmt.Errorf("invalid config key format, use dot notation (e.g., server.port)")
	}

	// 使用反射获取配置值
	value, err := m.getConfigValue(m.config, keys)
	if err != nil {
		return fmt.Errorf("failed to get config: %w", err)
	}

	fmt.Printf("%s = %v\n", key, value)
	return nil
}

// 代理管理命令
func (m *Manager) RegisterProxyCommands() {
	m.RegisterCommand(&Command{
		Name:        "proxy",
		Description: "Proxy management",
		Handler: func(args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("proxy subcommand required (list|show|add|update|delete|health-check)")
			}

			subcmd := args[0]
			switch subcmd {
			case "list":
				return m.listProxyRules(args[1:])
			case "show":
				return m.showProxyRule(args[1:])
			case "add":
				return m.addProxyRule(args[1:])
			case "update":
				return m.updateProxyRule(args[1:])
			case "delete":
				return m.deleteProxyRule(args[1:])
			case "health-check":
				return m.healthCheckProxy(args[1:])
			default:
				return fmt.Errorf("unknown proxy subcommand: %s", subcmd)
			}
		},
	})
}

func normalizeFlagName(arg string) (name string, val string, hasVal bool) {
	if !strings.HasPrefix(arg, "-") {
		return "", "", false
	}
	trimmed := strings.TrimLeft(arg, "-")
	if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
		return trimmed[:idx], trimmed[idx+1:], true
	}
	return trimmed, "", false
}

func splitCommaPrefixes(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("path-prefixes cannot be empty; omit the flag or use --clear-path-prefixes to clear")
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, p)
	}
	return out, nil
}

func formatRulePolicyJSON(rule config.ProxyRule, globalUnmatched, globalRedirect string) map[string]interface{} {
	effBackends := rule.GetEffectiveBackends()
	backends := make([]map[string]interface{}, 0, len(effBackends))
	for _, b := range effBackends {
		backends = append(backends, map[string]interface{}{
			"id":      b.ID,
			"host":    b.Host,
			"port":    b.Port,
			"weight":  b.Weight,
			"enabled": b.Enabled,
		})
	}
	matchMode := "all"
	if len(rule.PathPrefixes) > 0 {
		if rule.PathExact {
			matchMode = "exact"
		} else {
			matchMode = "prefix"
		}
	}
	return map[string]interface{}{
		"domain":                         rule.Domain,
		"enabled":                        rule.Enabled,
		"ssl_only":                       rule.SSLOnly,
		"target":                         rule.Target,
		"port":                           rule.Port,
		"backends":                       backends,
		"path_prefixes":                  rule.PathPrefixes,
		"path_exact":                     rule.PathExact,
		"path_match_mode":                matchMode,
		"unmatched_behavior":             rule.UnmatchedBehavior,
		"unmatched_redirect_url":         rule.UnmatchedRedirectURL,
		"effective_unmatched_behavior":   rule.EffectiveUnmatchedBehavior(globalUnmatched),
		"effective_unmatched_redirect":   rule.EffectiveUnmatchedRedirectURL(globalRedirect),
		"path_prefix_rules":              rule.PathPrefixRules,
	}
}

func printProxyRuleDetail(idx int, rule config.ProxyRule, globalUnmatched, globalRedirect string) {
	if idx > 0 {
		fmt.Printf("%d. Domain: %s\n", idx, rule.Domain)
	} else {
		fmt.Printf("Domain: %s\n", rule.Domain)
	}
	effBackends := rule.GetEffectiveBackends()
	if len(effBackends) > 0 {
		var addrs []string
		for _, b := range effBackends {
			addrs = append(addrs, fmt.Sprintf("%s:%d", b.Host, b.Port))
		}
		fmt.Printf("   Backends: %s\n", strings.Join(addrs, ", "))
	} else {
		fmt.Printf("   Target: %s:%d\n", rule.Target, rule.Port)
	}
	fmt.Printf("   Enabled: %t\n", rule.Enabled)
	fmt.Printf("   SSL Only: %t\n", rule.SSLOnly)
	if len(rule.PathPrefixes) > 0 {
		mode := "prefix"
		if rule.PathExact {
			mode = "exact"
		}
		fmt.Printf("   Path Prefixes (%s): %s\n", mode, strings.Join(rule.PathPrefixes, ", "))
	} else {
		fmt.Printf("   Path Prefixes: (all paths)\n")
	}
	effBehavior := rule.EffectiveUnmatchedBehavior(globalUnmatched)
	if rule.UnmatchedBehavior != "" {
		fmt.Printf("   Unmatched Behavior: %s (site override)\n", effBehavior)
	} else {
		fmt.Printf("   Unmatched Behavior: %s (inherit global)\n", effBehavior)
	}
	if effBehavior == "302" {
		if target := rule.EffectiveUnmatchedRedirectURL(globalRedirect); target != "" {
			fmt.Printf("   Unmatched Redirect URL: %s\n", target)
		}
	}
	if len(rule.PathPrefixRules) > 0 {
		fmt.Printf("   Path Prefix Rules (%d):\n", len(rule.PathPrefixRules))
		for _, sub := range rule.PathPrefixRules {
			mode := "prefix"
			if sub.Exact {
				mode = "exact"
			}
			fmt.Printf("     - %s [enabled=%t, %s]: %s -> %d backend(s)\n",
				sub.Name, sub.Enabled, mode, strings.Join(sub.Prefixes, ", "), len(sub.Backends))
		}
	}
	fmt.Println()
}

// listProxyRules 列出代理规则（支持 --domain 过滤与 --json 输出完整生效策略）
func (m *Manager) listProxyRules(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	var filterDomain string
	asJSON := false
	for i := 0; i < len(args); i++ {
		name, val, hasVal := normalizeFlagName(args[i])
		switch name {
		case "domain":
			if !hasVal {
				if i+1 >= len(args) {
					return fmt.Errorf("domain value required")
				}
				i++
				val = args[i]
			}
			filterDomain = strings.TrimSpace(val)
		case "json":
			asJSON = true
		}
	}

	matched := make([]config.ProxyRule, 0, len(m.config.Proxy.Rules))
	for _, rule := range m.config.Proxy.Rules {
		if filterDomain != "" && !strings.EqualFold(rule.Domain, filterDomain) {
			continue
		}
		matched = append(matched, rule)
	}

	if asJSON {
		items := make([]map[string]interface{}, 0, len(matched))
		for _, r := range matched {
			items = append(items, formatRulePolicyJSON(r, m.config.Proxy.UnmatchedBehavior, m.config.Proxy.UnmatchedRedirectURL))
		}
		return printJSON(map[string]interface{}{
			"total":                        len(items),
			"global_unmatched_behavior":    m.config.Proxy.UnmatchedBehavior,
			"global_unmatched_redirect_url": m.config.Proxy.UnmatchedRedirectURL,
			"rules":                        items,
		})
	}

	fmt.Println("Proxy Rules:")
	fmt.Println("============")
	for i, rule := range matched {
		printProxyRuleDetail(i+1, rule, m.config.Proxy.UnmatchedBehavior, m.config.Proxy.UnmatchedRedirectURL)
	}
	return nil
}

// showProxyRule 查看单个代理站点的完整生效策略
func (m *Manager) showProxyRule(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	var domain string
	asJSON := false
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") && domain == "" {
			domain = strings.TrimSpace(args[i])
			continue
		}
		name, val, hasVal := normalizeFlagName(args[i])
		switch name {
		case "domain":
			if !hasVal {
				if i+1 >= len(args) {
					return fmt.Errorf("domain value required")
				}
				i++
				val = args[i]
			}
			domain = strings.TrimSpace(val)
		case "json":
			asJSON = true
		}
	}
	if domain == "" {
		return fmt.Errorf("usage: sslcat proxy show --domain <domain> [--json]")
	}
	for _, rule := range m.config.Proxy.Rules {
		if strings.EqualFold(rule.Domain, domain) {
			if asJSON {
				return printJSON(formatRulePolicyJSON(rule, m.config.Proxy.UnmatchedBehavior, m.config.Proxy.UnmatchedRedirectURL))
			}
			printProxyRuleDetail(0, rule, m.config.Proxy.UnmatchedBehavior, m.config.Proxy.UnmatchedRedirectURL)
			return nil
		}
	}
	return fmt.Errorf("proxy rule for domain %s not found", domain)
}

// addProxyRule 添加代理规则（支持一次原子配置路径白名单与站点未匹配策略）
func (m *Manager) addProxyRule(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: sslcat proxy add --domain <domain> --target <target> [--port <port>] [--ssl] [--enabled|--disabled] [--path-prefixes /mcp] [--path-exact] [--unmatched-behavior 404|503|502|302|blank|inherit] [--unmatched-redirect-url <url>]")
	}

	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 解析参数（同时兼容单横线 -flag 与双横线 --flag / --flag=val）
	var domain, target string
	var port int = 80
	var sslOnly, enabled bool = false, true
	var rawPrefixes []string
	var hasPathPrefixes bool
	var pathExact bool
	var unmatchedBehavior, unmatchedRedirectURL string

	for i := 0; i < len(args); i++ {
		name, val, hasVal := normalizeFlagName(args[i])
		nextVal := func(flag string) (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s value required", flag)
			}
			i++
			return args[i], nil
		}

		switch name {
		case "domain":
			v, err := nextVal("domain")
			if err != nil {
				return err
			}
			domain = strings.TrimSpace(v)
		case "target":
			v, err := nextVal("target")
			if err != nil {
				return err
			}
			target = strings.TrimSpace(v)
		case "port":
			v, err := nextVal("port")
			if err != nil {
				return err
			}
			parsed, err := strconv.Atoi(v)
			if err != nil || parsed <= 0 || parsed > 65535 {
				return fmt.Errorf("invalid port: %s", v)
			}
			port = parsed
		case "ssl":
			sslOnly = true
		case "no-ssl":
			sslOnly = false
		case "enabled":
			enabled = true
		case "disabled":
			enabled = false
		case "path-prefixes":
			v, err := nextVal("path-prefixes")
			if err != nil {
				return err
			}
			parts, err := splitCommaPrefixes(v)
			if err != nil {
				return err
			}
			rawPrefixes = append(rawPrefixes, parts...)
			hasPathPrefixes = true
		case "path-exact":
			if hasVal {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return fmt.Errorf("invalid path-exact value: %s", val)
				}
				pathExact = b
			} else {
				pathExact = true
			}
		case "no-path-exact":
			pathExact = false
		case "unmatched-behavior":
			v, err := nextVal("unmatched-behavior")
			if err != nil {
				return err
			}
			unmatchedBehavior = v
		case "unmatched-redirect-url":
			v, err := nextVal("unmatched-redirect-url")
			if err != nil {
				return err
			}
			unmatchedRedirectURL = v
		default:
			return fmt.Errorf("unknown flag: %s", args[i])
		}
	}

	if domain == "" || target == "" {
		return fmt.Errorf("domain and target are required")
	}

	// 检查域名是否已存在
	for _, rule := range m.config.Proxy.Rules {
		if strings.EqualFold(rule.Domain, domain) {
			return fmt.Errorf("proxy rule for domain %s already exists", domain)
		}
	}

	var normPrefixes []string
	if hasPathPrefixes {
		var err error
		normPrefixes, err = config.NormalizeProxyPathPrefixes(rawPrefixes)
		if err != nil {
			return err
		}
	}
	normBehavior, err := config.NormalizeUnmatchedBehavior(unmatchedBehavior)
	if err != nil {
		return err
	}
	normRedirect, err := config.NormalizeUnmatchedRedirectURL(unmatchedRedirectURL)
	if err != nil {
		return err
	}

	// 创建新的代理规则
	newRule := config.ProxyRule{
		Domain:               domain,
		Target:               target,
		Port:                 port,
		Enabled:              enabled,
		SSLOnly:              sslOnly,
		PathPrefixes:         normPrefixes,
		PathExact:            pathExact,
		UnmatchedBehavior:    normBehavior,
		UnmatchedRedirectURL: normRedirect,
		Backends: []config.ProxyBackend{
			{
				ID:      "b1",
				Host:    target,
				Port:    port,
				Weight:  1,
				Enabled: true,
			},
		},
	}
	if err := newRule.ValidatePathPolicy(); err != nil {
		return err
	}

	// 原子添加 + 失败回滚
	origRules := append([]config.ProxyRule(nil), m.config.Proxy.Rules...)
	m.config.Proxy.Rules = append(m.config.Proxy.Rules, newRule)

	if err := m.saveConfig(); err != nil {
		m.config.Proxy.Rules = origRules
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("✅ 代理规则已添加: %s -> %s:%d (SSL: %t, Enabled: %t, Unmatched: %s)\n",
		domain, target, port, sslOnly, enabled, newRule.EffectiveUnmatchedBehavior(m.config.Proxy.UnmatchedBehavior))
	return nil
}

// updateProxyRule 更新代理规则（严格区分字段省略、显式更新与显式清除，失败自动回滚）
func (m *Manager) updateProxyRule(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sslcat proxy update --domain <domain> [--target <target>] [--port <port>] [--ssl|--no-ssl] [--enabled|--disabled] [--path-prefixes /mcp | --clear-path-prefixes] [--path-exact|--no-path-exact] [--unmatched-behavior 404|503|502|302|blank|inherit | --clear-unmatched-behavior] [--unmatched-redirect-url <url>]")
	}

	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 解析参数
	var domain, target string
	var port int = -1
	var sslOnly, enabled *bool = nil, nil
	var rawPrefixes []string
	var hasPathPrefixes bool
	var clearPathPrefixes bool
	var pathExact *bool
	var unmatchedBehavior *string
	var unmatchedRedirectURL *string

	for i := 0; i < len(args); i++ {
		name, val, hasVal := normalizeFlagName(args[i])
		nextVal := func(flag string) (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s value required", flag)
			}
			i++
			return args[i], nil
		}

		switch name {
		case "domain":
			v, err := nextVal("domain")
			if err != nil {
				return err
			}
			domain = strings.TrimSpace(v)
		case "target":
			v, err := nextVal("target")
			if err != nil {
				return err
			}
			target = strings.TrimSpace(v)
		case "port":
			v, err := nextVal("port")
			if err != nil {
				return err
			}
			parsed, err := strconv.Atoi(v)
			if err != nil || parsed <= 0 || parsed > 65535 {
				return fmt.Errorf("invalid port: %s", v)
			}
			port = parsed
		case "ssl":
			b := true
			sslOnly = &b
		case "no-ssl":
			b := false
			sslOnly = &b
		case "enabled":
			b := true
			enabled = &b
		case "disabled":
			b := false
			enabled = &b
		case "path-prefixes":
			v, err := nextVal("path-prefixes")
			if err != nil {
				return err
			}
			parts, err := splitCommaPrefixes(v)
			if err != nil {
				return err
			}
			rawPrefixes = append(rawPrefixes, parts...)
			hasPathPrefixes = true
		case "clear-path-prefixes":
			clearPathPrefixes = true
		case "path-exact":
			b := true
			if hasVal {
				parsed, err := strconv.ParseBool(val)
				if err != nil {
					return fmt.Errorf("invalid path-exact value: %s", val)
				}
				b = parsed
			}
			pathExact = &b
		case "no-path-exact":
			b := false
			pathExact = &b
		case "unmatched-behavior":
			v, err := nextVal("unmatched-behavior")
			if err != nil {
				return err
			}
			unmatchedBehavior = &v
		case "clear-unmatched-behavior":
			v := ""
			unmatchedBehavior = &v
		case "unmatched-redirect-url":
			v, err := nextVal("unmatched-redirect-url")
			if err != nil {
				return err
			}
			unmatchedRedirectURL = &v
		default:
			return fmt.Errorf("unknown flag: %s", args[i])
		}
	}

	if domain == "" {
		return fmt.Errorf("domain is required")
	}
	if clearPathPrefixes && hasPathPrefixes {
		return fmt.Errorf("cannot specify both --clear-path-prefixes and --path-prefixes")
	}

	var normPrefixes []string
	if hasPathPrefixes {
		var err error
		normPrefixes, err = config.NormalizeProxyPathPrefixes(rawPrefixes)
		if err != nil {
			return err
		}
	}
	var normBehavior *string
	if unmatchedBehavior != nil {
		v, err := config.NormalizeUnmatchedBehavior(*unmatchedBehavior)
		if err != nil {
			return err
		}
		normBehavior = &v
	}
	var normRedirect *string
	if unmatchedRedirectURL != nil {
		v, err := config.NormalizeUnmatchedRedirectURL(*unmatchedRedirectURL)
		if err != nil {
			return err
		}
		normRedirect = &v
	}

	// 查找并构建候选规则
	targetIdx := -1
	for i := range m.config.Proxy.Rules {
		if strings.EqualFold(m.config.Proxy.Rules[i].Domain, domain) {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return fmt.Errorf("proxy rule for domain %s not found", domain)
	}

	origRule := m.config.Proxy.Rules[targetIdx]
	candidate := origRule
	if origRule.PathPrefixes != nil {
		candidate.PathPrefixes = append([]string(nil), origRule.PathPrefixes...)
	}
	if origRule.Backends != nil {
		candidate.Backends = append([]config.ProxyBackend(nil), origRule.Backends...)
	}

	if target != "" {
		candidate.Target = target
		if len(candidate.Backends) == 1 {
			candidate.Backends[0].Host = target
		}
	}
	if port != -1 {
		candidate.Port = port
		if len(candidate.Backends) == 1 {
			candidate.Backends[0].Port = port
		}
	}
	if sslOnly != nil {
		candidate.SSLOnly = *sslOnly
	}
	if enabled != nil {
		candidate.Enabled = *enabled
	}
	if clearPathPrefixes {
		candidate.PathPrefixes = nil
		candidate.PathExact = false
	} else if hasPathPrefixes {
		candidate.PathPrefixes = normPrefixes
	}
	if pathExact != nil {
		candidate.PathExact = *pathExact
	}
	if normBehavior != nil {
		candidate.UnmatchedBehavior = *normBehavior
	}
	if normRedirect != nil {
		candidate.UnmatchedRedirectURL = *normRedirect
	}

	if err := candidate.ValidatePathPolicy(); err != nil {
		return err
	}

	// 原子更新 + 失败回滚
	m.config.Proxy.Rules[targetIdx] = candidate
	if err := m.saveConfig(); err != nil {
		m.config.Proxy.Rules[targetIdx] = origRule
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("✅ 代理规则已更新: %s\n", domain)
	return nil
}

// deleteProxyRule 删除代理规则
func (m *Manager) deleteProxyRule(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: sslcat proxy delete -domain <domain>")
	}

	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	// 解析参数
	var domain string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-domain":
			if i+1 >= len(args) {
				return fmt.Errorf("domain value required")
			}
			domain = args[i+1]
			i++
		}
	}

	if domain == "" {
		return fmt.Errorf("domain is required")
	}

	// 查找并删除规则
	found := false
	for i, rule := range m.config.Proxy.Rules {
		if rule.Domain == domain {
			m.config.Proxy.Rules = append(m.config.Proxy.Rules[:i], m.config.Proxy.Rules[i+1:]...)
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("proxy rule for domain %s not found", domain)
	}

	// 保存配置
	if err := m.saveConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("✅ 代理规则已删除: %s\n", domain)
	return nil
}

// RegisterSSLCommands 注册 SSL 证书管理命令
func (m *Manager) RegisterSSLCommands() {
	m.RegisterCommand(&Command{
		Name:        "ssl",
		Description: "SSL certificate management",
		Handler: func(args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("ssl subcommand required (list|show|request|renew|renew-all|delete)")
			}

			subcmd := args[0]
			switch subcmd {
			case "list":
				return m.listCertificates(args[1:])
			case "show":
				return m.showCertificate(args[1:])
			case "request":
				return m.requestCertificate(args[1:])
			case "renew":
				return m.renewCertificate(args[1:])
			case "renew-all":
				return m.renewAllDue(args[1:])
			case "delete":
				return m.deleteCertificate(args[1:])
			default:
				return fmt.Errorf("unknown ssl subcommand: %s", subcmd)
			}
		},
	})
}

// listCertificates 列出所有证书
func (m *Manager) listCertificates(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	if len(args) > 0 {
		return fmt.Errorf("ssl list 不接受额外参数")
	}
	return sslListCerts(m.config)
}

// showCertificate 显示证书详情
func (m *Manager) showCertificate(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	var domain string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-domain", "-d":
			if i+1 >= len(args) {
				return fmt.Errorf("-domain 需要参数")
			}
			domain = args[i+1]
			i++
		default:
			return fmt.Errorf("usage: sslcat ssl show -domain <domain>")
		}
	}
	if domain == "" {
		return fmt.Errorf("usage: sslcat ssl show -domain <domain>")
	}
	return sslShowCert(m.config, domain)
}

// requestCertificate 申请证书（与续期共用 ACME 流程；不预加载磁盘证书，适合新域名首次签发）
func (m *Manager) requestCertificate(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	var email string
	parsed := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-email":
			if i+1 >= len(args) {
				return fmt.Errorf("-email 需要参数")
			}
			email = strings.TrimSpace(args[i+1])
			i++
		default:
			parsed = append(parsed, args[i])
		}
	}
	if email != "" {
		m.config.SSL.Email = email
	}
	domains, err := parseSSLDomainFlags(parsed)
	if err != nil {
		return fmt.Errorf("usage: sslcat ssl request -domain <domain> [-domain <domain> ...] [-email <email>]\n%v", err)
	}
	if strings.TrimSpace(m.config.SSL.Email) == "" {
		return fmt.Errorf("需要 ACME 邮箱：请在配置中设置 ssl.email，或使用 -email，或环境变量 SSLCAT_SSL_EMAIL")
	}
	return sslRenewOrRequest(m.config, domains, false)
}

// renewCertificate 续期证书（若磁盘已有证书会先加载再申请，以便清理 ACME 缓存并强制续期）
func (m *Manager) renewCertificate(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	var allDue bool
	var rest []string
	for _, a := range args {
		if a == "--all" || a == "-a" {
			allDue = true
			continue
		}
		rest = append(rest, a)
	}
	if allDue {
		if len(rest) > 0 {
			return fmt.Errorf("ssl renew --all 不能与 -domain 等参数同时使用；批量续期请仅使用: sslcat ssl renew --all")
		}
		if strings.TrimSpace(m.config.SSL.Email) == "" {
			return fmt.Errorf("需要 ACME 邮箱：请在配置中设置 ssl.email，或环境变量 SSLCAT_SSL_EMAIL")
		}
		return sslRenewDue(m.config)
	}
	domains, err := parseSSLDomainFlags(rest)
	if err != nil {
		return fmt.Errorf("usage: sslcat ssl renew -domain <domain> ... | sslcat ssl renew --all\n%v", err)
	}
	if strings.TrimSpace(m.config.SSL.Email) == "" {
		return fmt.Errorf("需要 ACME 邮箱：请在配置中设置 ssl.email，或环境变量 SSLCAT_SSL_EMAIL")
	}
	return sslRenewOrRequest(m.config, domains, true)
}

// renewAllDue 与 ssl renew --all 相同：续期已过期或 3 天内过期的证书
func (m *Manager) renewAllDue(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	if len(args) > 0 {
		return fmt.Errorf("usage: sslcat ssl renew-all（无额外参数）")
	}
	if strings.TrimSpace(m.config.SSL.Email) == "" {
		return fmt.Errorf("需要 ACME 邮箱：请在配置中设置 ssl.email，或环境变量 SSLCAT_SSL_EMAIL")
	}
	return sslRenewDue(m.config)
}

// deleteCertificate 删除证书（磁盘证书、密钥及 ACME 缓存项）
func (m *Manager) deleteCertificate(args []string) error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}
	domains, err := parseSSLDomainFlags(args)
	if err != nil {
		return fmt.Errorf("usage: sslcat ssl delete -domain <domain> [-domain <domain> ...]\n%v", err)
	}
	return sslDeleteCerts(m.config, domains)
}

// RegisterRenewDueCommand 注册精简命令：sslcat renew（批量续期即将过期/已过期证书）
func (m *Manager) RegisterRenewDueCommand() {
	m.RegisterCommand(&Command{
		Name:        "renew",
		Description: "Renew all certs expired or expiring within 3 days (same as ssl renew --all)",
		Handler: func(args []string) error {
			if m.config == nil {
				return fmt.Errorf("no configuration loaded")
			}
			if len(args) > 0 {
				return fmt.Errorf("renew 不接受参数；指定域名请用: sslcat ssl renew -domain <域名> -config <path>")
			}
			if strings.TrimSpace(m.config.SSL.Email) == "" {
				return fmt.Errorf("需要 ACME 邮箱：请在配置中设置 ssl.email，或环境变量 SSLCAT_SSL_EMAIL")
			}
			return sslRenewDue(m.config)
		},
	})
}

// RegisterHelpCommand 注册帮助命令
func (m *Manager) RegisterHelpCommand() {
	m.RegisterCommand(&Command{
		Name:        "help",
		Description: "Show help information",
		Handler: func(args []string) error {
			m.ShowHelp()
			return nil
		},
	})
}

// RegisterConsoleCommand 注册控制台命令
func (m *Manager) RegisterConsoleCommand() {
	m.RegisterCommand(&Command{
		Name:        "console",
		Description: "Interactive terminal UI console",
		Handler: func(args []string) error {
			if m.config == nil {
				return fmt.Errorf("no configuration loaded")
			}
			return RunConsole(m.config, m.configFile)
		},
	})

	// 同时注册 interactive 作为别名
	m.RegisterCommand(&Command{
		Name:        "interactive",
		Description: "Interactive terminal UI console (alias for console)",
		Handler: func(args []string) error {
			if m.config == nil {
				return fmt.Errorf("no configuration loaded")
			}
			return RunConsole(m.config, m.configFile)
		},
	})
}

// setConfigValue 使用反射设置配置值
func (m *Manager) setConfigValue(obj interface{}, keys []string, value string) error {
	v := reflect.ValueOf(obj)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	// 遍历路径，找到目标字段
	for _, key := range keys[:len(keys)-1] {
		field := v.FieldByName(strings.Title(key))
		if !field.IsValid() {
			return fmt.Errorf("field %s not found", key)
		}

		if field.Kind() == reflect.Ptr {
			if field.IsNil() {
				field.Set(reflect.New(field.Type().Elem()))
			}
			field = field.Elem()
		}

		v = field
	}

	// 设置最后一个字段的值
	lastKey := keys[len(keys)-1]
	field := v.FieldByName(strings.Title(lastKey))
	if !field.IsValid() {
		return fmt.Errorf("field %s not found", lastKey)
	}

	if !field.CanSet() {
		return fmt.Errorf("field %s cannot be set", lastKey)
	}

	// 根据字段类型转换值
	if err := m.setFieldValue(field, value); err != nil {
		return fmt.Errorf("failed to set field %s: %w", lastKey, err)
	}

	return nil
}

// getConfigValue 使用反射获取配置值
func (m *Manager) getConfigValue(obj interface{}, keys []string) (interface{}, error) {
	v := reflect.ValueOf(obj)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	// 遍历路径，找到目标字段
	for _, key := range keys {
		field := v.FieldByName(strings.Title(key))
		if !field.IsValid() {
			return nil, fmt.Errorf("field %s not found", key)
		}

		if field.Kind() == reflect.Ptr {
			if field.IsNil() {
				return nil, fmt.Errorf("field %s is nil", key)
			}
			field = field.Elem()
		}

		v = field
	}

	return v.Interface(), nil
}

// setFieldValue 根据字段类型设置值
func (m *Manager) setFieldValue(field reflect.Value, value string) error {
	switch field.Kind() {
	case reflect.String:
		field.SetString(value)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		intVal, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid integer value: %s", value)
		}
		field.SetInt(intVal)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		uintVal, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid unsigned integer value: %s", value)
		}
		field.SetUint(uintVal)
	case reflect.Bool:
		boolVal, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean value: %s", value)
		}
		field.SetBool(boolVal)
	case reflect.Float32, reflect.Float64:
		floatVal, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("invalid float value: %s", value)
		}
		field.SetFloat(floatVal)
	default:
		return fmt.Errorf("unsupported field type: %s", field.Kind())
	}

	return nil
}

// saveConfig 保存配置到文件
func (m *Manager) saveConfig() error {
	if m.config == nil {
		return fmt.Errorf("no configuration loaded")
	}

	configFile := m.configFile
	if configFile == "" {
		configFile = "sslcat.conf"
	}

	// 使用 Config.Save 方法，它会自动只保存与默认值不同的配置
	if err := m.config.Save(configFile); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	return nil
}

// SetConfig 设置配置
func (m *Manager) SetConfig(cfg *config.Config) {
	m.config = cfg
}

// SetConfigFile 设置配置文件路径
func (m *Manager) SetConfigFile(configFile string) {
	m.configFile = configFile
}

// SetVersion 设置 CLI 输出使用的版本信息。
func (m *Manager) SetVersion(version, build string) {
	m.version = version
	m.build = build
}

// RegisterBlockCommands 注册封禁管理命令
func (m *Manager) RegisterBlockCommands() {
	m.RegisterCommand(&Command{
		Name:        "block",
		Description: "Block IP or User-Agent",
		Handler: func(args []string) error {
			if len(args) < 2 {
				return fmt.Errorf("usage: sslcat block <type> <value> [-duration <duration>] [-reason <reason>]\n  type: ip|user-agent\n  duration: 1h, 24h, 7d, 0 (permanent), default: 24h\n  reason: optional reason for blocking")
			}

			blockType := args[0]
			value := args[1]

			var duration time.Duration = 24 * time.Hour
			reason := "Manual block via CLI"

			// 解析可选参数
			for i := 2; i < len(args); i++ {
				switch args[i] {
				case "-duration", "-d":
					if i+1 >= len(args) {
						return fmt.Errorf("duration value required")
					}
					dur, err := parseDuration(args[i+1])
					if err != nil {
						return fmt.Errorf("invalid duration: %v", err)
					}
					duration = dur
					i++
				case "-reason", "-r":
					if i+1 >= len(args) {
						return fmt.Errorf("reason value required")
					}
					reason = args[i+1]
					i++
				}
			}

			// 创建Security Manager实例
			secMgr := security.NewManager(m.config)
			secMgr.Start()
			defer secMgr.Stop()

			switch blockType {
			case "ip":
				if net.ParseIP(value) == nil {
					return fmt.Errorf("invalid IP address: %s", value)
				}
				secMgr.BlockIP(value, duration, reason)
				fmt.Printf("✅ IP %s blocked successfully (duration: %v, reason: %s)\n", value, duration, reason)

			case "user-agent", "ua":
				secMgr.BlockUserAgent(value, duration, reason)
				fmt.Printf("✅ User-Agent blocked successfully (duration: %v, reason: %s)\n", duration, reason)

			default:
				return fmt.Errorf("unknown block type: %s (supported: ip, user-agent)", blockType)
			}

			return nil
		},
	})

	m.RegisterCommand(&Command{
		Name:        "unblock",
		Description: "Unblock IP or User-Agent",
		Handler: func(args []string) error {
			if len(args) < 2 {
				return fmt.Errorf("usage: sslcat unblock <type> <value>\n  type: ip|user-agent\n  value: IP address or User-Agent string")
			}

			blockType := args[0]
			value := args[1]

			// 创建Security Manager实例
			secMgr := security.NewManager(m.config)
			secMgr.Start()
			defer secMgr.Stop()

			switch blockType {
			case "ip":
				if net.ParseIP(value) == nil {
					return fmt.Errorf("invalid IP address: %s", value)
				}
				secMgr.UnblockIP(value)
				fmt.Printf("✅ IP %s unblocked successfully\n", value)

			case "user-agent", "ua":
				secMgr.UnblockUserAgent(value)
				fmt.Printf("✅ User-Agent unblocked successfully\n")

			default:
				return fmt.Errorf("unknown block type: %s (supported: ip, user-agent)", blockType)
			}

			return nil
		},
	})

	m.RegisterCommand(&Command{
		Name:        "blocked",
		Description: "List blocked IPs and User-Agents",
		Handler: func(args []string) error {
			// 创建Security Manager实例
			secMgr := security.NewManager(m.config)
			secMgr.Start()
			defer secMgr.Stop()

			fmt.Println("Blocked IPs:")
			fmt.Println("============")
			blockedIPs := secMgr.GetBlockedIPs()
			if len(blockedIPs) == 0 {
				fmt.Println("  (none)")
			} else {
				for _, blocked := range blockedIPs {
					fmt.Printf("  IP: %s\n", blocked.IP)
					fmt.Printf("    Reason: %s\n", blocked.Reason)
					fmt.Printf("    Blocked at: %s\n", blocked.BlockTime.Format("2006-01-02 15:04:05"))
					fmt.Printf("    Expires at: %s\n", blocked.ExpireTime.Format("2006-01-02 15:04:05"))
					fmt.Println()
				}
			}

			fmt.Println("Blocked User-Agents:")
			fmt.Println("====================")
			blockedUAs := secMgr.GetBlockedUserAgents()
			if len(blockedUAs) == 0 {
				fmt.Println("  (none)")
			} else {
				for _, blocked := range blockedUAs {
					fmt.Printf("  User-Agent: %s\n", blocked.UserAgent)
					fmt.Printf("    Reason: %s\n", blocked.Reason)
					fmt.Printf("    Blocked at: %s\n", blocked.BlockTime.Format("2006-01-02 15:04:05"))
					fmt.Printf("    Expires at: %s\n", blocked.ExpireTime.Format("2006-01-02 15:04:05"))
					fmt.Println()
				}
			}

			return nil
		},
	})
}

// parseDuration 解析时长字符串（如 "1h", "24h", "7d", "0"表示永久）
func parseDuration(s string) (time.Duration, error) {
	if s == "0" {
		return 0, nil // 永久封禁
	}
	return time.ParseDuration(s)
}
