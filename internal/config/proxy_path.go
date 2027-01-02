package config

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	// MaxProxyPathPrefixes 单站点最多允许配置的路径白名单条数
	MaxProxyPathPrefixes = 100
	// MaxProxyPathPrefixLength 单条路径白名单最大长度
	MaxProxyPathPrefixLength = 512
)

// ValidateProxyPathPrefix 校验并规范化单条代理路径规则（用于 path_prefixes 与 path_prefix_rules.prefixes）。
// 保留末尾斜杠语义（例如 /mcp 与 /mcp/ 在精确匹配和前缀匹配下语义不同），同时拒绝空白、点段、重复斜杠、反斜杠与编码分隔符。
func ValidateProxyPathPrefix(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("路径前缀不能为空")
	}
	if len(p) > MaxProxyPathPrefixLength {
		return "", fmt.Errorf("路径前缀过长（最多 %d 个字符）: %s", MaxProxyPathPrefixLength, p)
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("路径前缀必须以 / 开头: %s", p)
	}
	if strings.ContainsAny(p, " \t\r\n?#\\") {
		return "", fmt.Errorf("路径前缀不能包含空白字符、查询参数(?)、锚点(#)或反斜杠: %s", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("路径前缀包含非法控制字符: %s", p)
		}
	}
	if strings.Contains(p, "//") {
		return "", fmt.Errorf("路径前缀不能包含重复斜杠(//): %s", p)
	}
	if hasDotPathSegment(p) {
		return "", fmt.Errorf("路径前缀不能包含点段(. 或 ..): %s", p)
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return "", fmt.Errorf("路径前缀不能包含编码分隔符或路径穿越序列: %s", p)
	}
	return p, nil
}

// NormalizeProxyPathPrefixes 校验、规范化并去重路径前缀列表。
// 列表中若出现空白项会直接报错，避免静默丢弃导致意外放开全部路径。
func NormalizeProxyPathPrefixes(prefixes []string) ([]string, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(prefixes))
	out := make([]string, 0, len(prefixes))
	for i, raw := range prefixes {
		norm, err := ValidateProxyPathPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("path_prefixes[%d]: %w", i, err)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
		if len(out) > MaxProxyPathPrefixes {
			return nil, fmt.Errorf("路径前缀数量不能超过 %d 条", MaxProxyPathPrefixes)
		}
	}
	return out, nil
}

// NormalizeUnmatchedBehavior 校验并规范化站点级未匹配响应策略。
// 空字符串或 "inherit" 均规范化为空字符串（表示继承全局 proxy.unmatched_behavior）。
func NormalizeUnmatchedBehavior(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "inherit":
		return "", nil
	case "404", "503", "502", "302", "blank":
		return v, nil
	default:
		return "", fmt.Errorf("无效的 unmatched_behavior %q（支持: inherit/空、404、503、502、302、blank）", raw)
	}
}

// NormalizeUnmatchedRedirectURL 校验站点级 302 未匹配跳转目标。
func NormalizeUnmatchedRedirectURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("无效的 unmatched_redirect_url %q（必须为合法的 http/https URL）", raw)
	}
	return v, nil
}

// ValidatePathPolicy 校验代理规则的路径白名单与站点未匹配策略。
func (rule *ProxyRule) ValidatePathPolicy() error {
	if rule == nil {
		return nil
	}
	if len(rule.PathPrefixes) > 0 {
		if _, err := NormalizeProxyPathPrefixes(rule.PathPrefixes); err != nil {
			return err
		}
	}
	if rule.PathExact && len(rule.PathPrefixes) == 0 {
		return fmt.Errorf("启用 path_exact 时必须至少配置一条有效的 path_prefixes")
	}
	if _, err := NormalizeUnmatchedBehavior(rule.UnmatchedBehavior); err != nil {
		return err
	}
	if _, err := NormalizeUnmatchedRedirectURL(rule.UnmatchedRedirectURL); err != nil {
		return err
	}
	for i, sub := range rule.PathPrefixRules {
		if !sub.Enabled && len(sub.Prefixes) == 0 {
			continue
		}
		for j, pre := range sub.Prefixes {
			if _, err := ValidateProxyPathPrefix(pre); err != nil {
				return fmt.Errorf("path_prefix_rules[%d].prefixes[%d]: %w", i, j, err)
			}
		}
	}
	return nil
}

// EffectiveUnmatchedBehavior 返回生效的未匹配行为：站点独立配置优先，未配置时继承全局策略。
func (rule *ProxyRule) EffectiveUnmatchedBehavior(globalBehavior string) string {
	if rule != nil {
		if v := strings.ToLower(strings.TrimSpace(rule.UnmatchedBehavior)); v != "" {
			return v
		}
	}
	if v := strings.ToLower(strings.TrimSpace(globalBehavior)); v != "" {
		return v
	}
	return "502"
}

// EffectiveUnmatchedRedirectURL 返回生效的 302 跳转 URL：站点独立配置优先，未配置时继承全局。
func (rule *ProxyRule) EffectiveUnmatchedRedirectURL(globalRedirectURL string) string {
	if rule != nil {
		if v := strings.TrimSpace(rule.UnmatchedRedirectURL); v != "" {
			return v
		}
	}
	return strings.TrimSpace(globalRedirectURL)
}

func hasDotPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// IsUnsafeProxyRequestPath 检查请求路径是否存在编码斜杠、点段、反斜杠、空字节或重复斜杠。
// 当路径限制启用时，一旦命中异常路径一律按 fail-closed 拒绝匹配。
func IsUnsafeProxyRequestPath(candidates ...string) bool {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if strings.ContainsAny(c, "\\\x00") {
			return true
		}
		if strings.Contains(c, "//") {
			return true
		}
		if hasDotPathSegment(c) {
			return true
		}
		lower := strings.ToLower(c)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			return true
		}
	}
	return false
}

// MatchesRequest 检查 HTTP 请求是否通过代理站点的入口路径白名单（path_prefixes + path_exact）。
//   - 未配置 path_prefixes 时放行所有路径（保持历史兼容）。
//   - 配置了 path_prefixes 时，先对 RequestURI / URL.RawPath / URL.Path 执行 fail-closed 异常路径拦截，
//     拒绝编码斜杠(%2f)、点段(. / .. / %2e)、反斜杠(\ / %5c)、空字节(%00)与重复斜杠(//)。
func (rule *ProxyRule) MatchesRequest(r *http.Request) bool {
	if rule == nil {
		return false
	}
	if len(rule.PathPrefixes) == 0 {
		return true
	}
	if r == nil || r.URL == nil || r.URL.Path == "" {
		return false
	}
	rawURIPath := extractRawRequestURIPath(r)
	if IsUnsafeProxyRequestPath(rawURIPath, r.URL.RawPath, r.URL.Path) {
		return false
	}
	return rule.MatchesPath(r.URL.Path)
}

// MatchPathPrefixRuleRequest 在已启用且合法的子路由规则中查找最佳匹配项。
// 优先级：最长匹配前缀优先；长度相同时，精确匹配优先于前缀匹配。
func (rule *ProxyRule) MatchPathPrefixRuleRequest(r *http.Request) (*PathPrefixRule, string) {
	if rule == nil || len(rule.PathPrefixRules) == 0 || r == nil || r.URL == nil || r.URL.Path == "" {
		return nil, ""
	}
	rawURIPath := extractRawRequestURIPath(r)
	if IsUnsafeProxyRequestPath(rawURIPath, r.URL.RawPath, r.URL.Path) {
		return nil, ""
	}

	reqPath := r.URL.Path
	var bestRule *PathPrefixRule
	var bestPrefix string
	bestExact := false

	for i := range rule.PathPrefixRules {
		sub := &rule.PathPrefixRules[i]
		if !sub.Enabled {
			continue
		}
		for _, prefix := range sub.Prefixes {
			matched := false
			if sub.Exact {
				matched = reqPath == prefix
			} else {
				matched = strings.HasPrefix(reqPath, prefix)
			}
			if !matched {
				continue
			}
			if bestRule == nil ||
				len(prefix) > len(bestPrefix) ||
				(len(prefix) == len(bestPrefix) && sub.Exact && !bestExact) {
				bestRule = sub
				bestPrefix = prefix
				bestExact = sub.Exact
			}
		}
	}
	return bestRule, bestPrefix
}

func matchWildcardDomain(pattern, host string) bool {
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := strings.ToLower(pattern[1:]) // ".example.com"
	h := strings.ToLower(host)
	return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
}
