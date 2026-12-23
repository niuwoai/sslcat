package config

import (
	"fmt"
	"net/http"
	"path"
	"strings"
)

const (
	// DefaultSiteAuthSessionTimeout 默认站点访问控制会话有效期（24 小时）
	DefaultSiteAuthSessionTimeout = 86400
	// MinSiteAuthSessionTimeout 最小站点访问控制会话有效期（60 秒）
	MinSiteAuthSessionTimeout = 60
	// MaxSiteAuthSessionTimeout 最大站点访问控制会话有效期（365 天）
	MaxSiteAuthSessionTimeout = 365 * 86400
	// MaxAuthPublicPaths 单站点最多允许配置的公开免认证路径条数
	MaxAuthPublicPaths = 100
	// MaxAuthPublicPathLength 单条公开免认证路径最大长度
	MaxAuthPublicPathLength = 512
	// reservedSiteAuthPrefix SSLcat 内置站点认证路径前缀（禁止加入路径规则）
	reservedSiteAuthPrefix = "/__sslcat_auth"
	// SiteAuthScopeProtectAll 默认模式：全站受保护，AuthPublicPaths 作为公开免认证例外
	SiteAuthScopeProtectAll = "protect_all"
	// SiteAuthScopeProtectPaths 按路径保护模式：默认全站公开，仅 AuthProtectedPaths 需要认证
	SiteAuthScopeProtectPaths = "protect_paths"
)

// SiteAuthConfig 站点统一访问控制配置（代理规则、静态站点、PHP 站点复用）。
type SiteAuthConfig struct {
	Domain              string          `json:"-"`
	AuthEnabled         bool            `json:"auth_enabled"`
	AuthUsers           []ProxyAuthUser `json:"auth_users,omitempty"`
	AuthSessionTimeout  int             `json:"auth_session_timeout"`
	AuthCookieDomain    string          `json:"auth_cookie_domain"`
	AuthRequireUsername *bool           `json:"auth_require_username,omitempty"` // nil 默认为 true
	AuthPasswordEnabled *bool           `json:"auth_password_enabled,omitempty"` // nil 默认为 true
	AuthWebAuthnEnabled bool            `json:"auth_webauthn_enabled,omitempty"`
	AuthSessionSliding  *bool           `json:"auth_session_sliding,omitempty"`  // nil 默认为 true（活跃请求自动顺延有效期）
	AuthScope           string          `json:"auth_scope,omitempty"`            // protect_all（默认）或 protect_paths
	AuthPublicPaths     []string        `json:"auth_public_paths,omitempty"`     // protect_all 模式下的公开免认证路径列表
	AuthProtectedPaths  []string        `json:"auth_protected_paths,omitempty"`  // protect_paths 模式下的受保护路径列表
}

// EffectiveAuthScope 返回生效的保护范围模式（默认 protect_all）。
func (c *SiteAuthConfig) EffectiveAuthScope() string {
	if c != nil && strings.EqualFold(strings.TrimSpace(c.AuthScope), SiteAuthScopeProtectPaths) {
		return SiteAuthScopeProtectPaths
	}
	return SiteAuthScopeProtectAll
}

// IsRequireUsername 返回是否需要输入用户名（默认 true，保持历史兼容）。
func (c *SiteAuthConfig) IsRequireUsername() bool {
	if c == nil || c.AuthRequireUsername == nil {
		return true
	}
	return *c.AuthRequireUsername
}

// IsPasswordEnabled 返回是否启用密码认证（默认 true，保持历史兼容）。
func (c *SiteAuthConfig) IsPasswordEnabled() bool {
	if c == nil || c.AuthPasswordEnabled == nil {
		return true
	}
	return *c.AuthPasswordEnabled
}

// IsWebAuthnEnabled 返回是否启用指纹 / Passkey 认证。
func (c *SiteAuthConfig) IsWebAuthnEnabled() bool {
	if c == nil {
		return false
	}
	return c.AuthWebAuthnEnabled
}

// IsSessionSliding 返回是否在收到请求时自动刷新登录有效期（默认 true）。
func (c *SiteAuthConfig) IsSessionSliding() bool {
	if c == nil || c.AuthSessionSliding == nil {
		return true
	}
	return *c.AuthSessionSliding
}

// EffectiveSessionTimeout 返回生效的会话超时（秒），默认 86400（24 小时）。
func (c *SiteAuthConfig) EffectiveSessionTimeout() int {
	if c == nil || c.AuthSessionTimeout <= 0 {
		return DefaultSiteAuthSessionTimeout
	}
	if c.AuthSessionTimeout < MinSiteAuthSessionTimeout {
		return MinSiteAuthSessionTimeout
	}
	if c.AuthSessionTimeout > MaxSiteAuthSessionTimeout {
		return MaxSiteAuthSessionTimeout
	}
	return c.AuthSessionTimeout
}

// EffectiveCookieDomain 返回生效的 Cookie 作用域，默认站点域名。
func (c *SiteAuthConfig) EffectiveCookieDomain() string {
	if c == nil {
		return ""
	}
	if d := strings.TrimSpace(c.AuthCookieDomain); d != "" {
		return d
	}
	return strings.TrimSpace(c.Domain)
}

// normalizeAuthPathRule 规范化并校验单条路径规则（供公开白名单和受保护路径列表复用）。
func normalizeAuthPathRule(raw string, bareRootErrMsg string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > MaxAuthPublicPathLength {
		return "", fmt.Errorf("路径规则过长（最多 %d 个字符）: %s", MaxAuthPublicPathLength, s)
	}

	exact := false
	p := s
	if strings.HasPrefix(p, "=") {
		exact = true
		p = strings.TrimSpace(p[1:])
	}

	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("路径必须以 / 开头（精确匹配请使用 =/path）: %s", s)
	}
	if strings.ContainsAny(p, " \t\r\n?#\\") {
		return "", fmt.Errorf("路径不能包含空白字符、查询参数(?)、锚点(#)或反斜杠: %s", s)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("路径包含非法控制字符: %s", s)
		}
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "..") || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return "", fmt.Errorf("路径不能包含路径穿越或编码分隔符: %s", s)
	}

	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if cleaned == reservedSiteAuthPrefix || strings.HasPrefix(cleaned, reservedSiteAuthPrefix+"/") {
		return "", fmt.Errorf("不允许将内置认证路径 %s 加入路径规则", reservedSiteAuthPrefix)
	}
	if !exact && cleaned == "/" {
		return "", fmt.Errorf("%s", bareRootErrMsg)
	}

	if exact {
		return "=" + cleaned, nil
	}
	return cleaned, nil
}

// NormalizeAuthPublicPath 规范化并校验单条公开免认证路径规则。
// 支持两种语法：
//   - 前缀匹配（默认，按路径段边界）：例如 /mcp 匹配 /mcp、/mcp/、/mcp/v1，不匹配 /mcp-admin
//   - 精确匹配（以 = 开头）：例如 =/health 仅匹配 /health，=/ 仅匹配根路径 /
func NormalizeAuthPublicPath(raw string) (string, error) {
	return normalizeAuthPathRule(
		raw,
		"不允许将 / 设为公开前缀（会导致整站免认证）；如仅放行首页请使用 =/，或直接关闭访问控制",
	)
}

// NormalizeAuthProtectedPath 规范化并校验单条受保护路径规则。
func NormalizeAuthProtectedPath(raw string) (string, error) {
	return normalizeAuthPathRule(
		raw,
		"保护整个站点请直接选择「全站保护」模式；如仅保护首页请使用 =/",
	)
}

func normalizeAuthPathList(paths []string, normalizer func(string) (string, error)) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(paths))
	result := make([]string, 0, len(paths))
	for _, raw := range paths {
		norm, err := normalizer(raw)
		if err != nil {
			return nil, err
		}
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		result = append(result, norm)
		if len(result) > MaxAuthPublicPaths {
			return nil, fmt.Errorf("路径规则数量不能超过 %d 条", MaxAuthPublicPaths)
		}
	}
	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}

// NormalizeAuthPublicPaths 规范化、校验并去重公开免认证路径列表。
func NormalizeAuthPublicPaths(paths []string) ([]string, error) {
	return normalizeAuthPathList(paths, NormalizeAuthPublicPath)
}

// NormalizeAuthProtectedPaths 规范化、校验并去重受保护路径列表。
func NormalizeAuthProtectedPaths(paths []string) ([]string, error) {
	return normalizeAuthPathList(paths, NormalizeAuthProtectedPath)
}

func hasDotDotPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// isUnsafeBypassCandidatePath 检查请求路径是否存在路径穿越或编码混淆；
// 一旦命中则返回 true，调用方必须拒绝免认证放行（fail-closed）。
func isUnsafeBypassCandidatePath(candidates ...string) bool {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if strings.ContainsAny(c, "\\\x00") {
			return true
		}
		if hasDotDotPathSegment(c) {
			return true
		}
		lower := strings.ToLower(c)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			return true
		}
	}
	return false
}

// MatchAuthPublicPath 判断规范化后的请求路径是否命中单条公开路径规则。
func MatchAuthPublicPath(rule, cleanPath string) bool {
	if rule == "" || cleanPath == "" {
		return false
	}
	if strings.HasPrefix(rule, "=") {
		return cleanPath == rule[1:]
	}
	return cleanPath == rule || strings.HasPrefix(cleanPath, rule+"/")
}

func extractRawRequestURIPath(r *http.Request) string {
	if r == nil || r.RequestURI == "" {
		return ""
	}
	rawURIPath := r.RequestURI
	if idx := strings.IndexByte(rawURIPath, '?'); idx >= 0 {
		rawURIPath = rawURIPath[:idx]
	}
	if strings.HasPrefix(rawURIPath, "http://") || strings.HasPrefix(rawURIPath, "https://") {
		if schemeEnd := strings.Index(rawURIPath, "://"); schemeEnd >= 0 {
			rest := rawURIPath[schemeEnd+3:]
			if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
				rawURIPath = rest[slashIdx:]
			} else {
				rawURIPath = "/"
			}
		}
	}
	return rawURIPath
}

func matchAnyPathRule(rules []string, cleanPath string, normalizer func(string) (string, error)) (string, bool) {
	for _, rawRule := range rules {
		normRule, err := normalizer(rawRule)
		if err != nil || normRule == "" {
			continue
		}
		if MatchAuthPublicPath(normRule, cleanPath) {
			return normRule, true
		}
	}
	return "", false
}

// MatchPublicPath 返回请求路径命中的公开免认证规则（仅适用于 protect_all 模式；若存在穿越风险则返回 "", false）。
func (c *SiteAuthConfig) MatchPublicPath(rawPath, decodedPath string) (string, bool) {
	if c == nil || !c.AuthEnabled || c.EffectiveAuthScope() != SiteAuthScopeProtectAll || len(c.AuthPublicPaths) == 0 {
		return "", false
	}
	if decodedPath == "" {
		return "", false
	}
	if isUnsafeBypassCandidatePath(rawPath, decodedPath) {
		return "", false
	}
	cleanPath := path.Clean(decodedPath)
	if !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}
	if cleanPath == reservedSiteAuthPrefix || strings.HasPrefix(cleanPath, reservedSiteAuthPrefix+"/") {
		return "", false
	}
	return matchAnyPathRule(c.AuthPublicPaths, cleanPath, NormalizeAuthPublicPath)
}

// RequiresAuth 检查 HTTP 请求是否需要通过 SSLcat 访问控制认证。
// 安全原则（Fail-Closed）：
//   - 任意模式下检测到路径穿越或编码分隔符（.. / %2e / %2f / \ / %00），一律返回 true（强制认证）；
//   - protect_all（默认）：命中 AuthPublicPaths 返回 false，其余返回 true；
//   - protect_paths：命中 AuthProtectedPaths 返回 true（规则为空时 fail-closed 返回 true），其余返回 false。
func (c *SiteAuthConfig) RequiresAuth(r *http.Request) bool {
	if c == nil || !c.AuthEnabled {
		return false
	}
	if r == nil || r.URL == nil || r.URL.Path == "" {
		return true
	}
	rawURIPath := extractRawRequestURIPath(r)
	if isUnsafeBypassCandidatePath(rawURIPath, r.URL.RawPath, r.URL.Path) {
		return true
	}
	cleanPath := path.Clean(r.URL.Path)
	if !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}
	if cleanPath == reservedSiteAuthPrefix || strings.HasPrefix(cleanPath, reservedSiteAuthPrefix+"/") {
		return true
	}

	if c.EffectiveAuthScope() == SiteAuthScopeProtectPaths {
		if len(c.AuthProtectedPaths) == 0 {
			return true
		}
		_, matched := matchAnyPathRule(c.AuthProtectedPaths, cleanPath, NormalizeAuthProtectedPath)
		return matched
	}

	if len(c.AuthPublicPaths) == 0 {
		return true
	}
	_, matched := matchAnyPathRule(c.AuthPublicPaths, cleanPath, NormalizeAuthPublicPath)
	return !matched
}

// IsPublicRequest 检查 HTTP 请求是否可跳过当前站点的访问控制（即无需认证）。
func (c *SiteAuthConfig) IsPublicRequest(r *http.Request) bool {
	if c == nil || !c.AuthEnabled {
		return true
	}
	return !c.RequiresAuth(r)
}

// NormalizeAndValidate 规范化并校验站点访问控制配置。
func (c *SiteAuthConfig) NormalizeAndValidate() error {
	if c == nil {
		return nil
	}
	if !c.AuthEnabled {
		c.AuthUsers = nil
		c.AuthSessionTimeout = 0
		c.AuthCookieDomain = ""
		c.AuthRequireUsername = nil
		c.AuthPasswordEnabled = nil
		c.AuthWebAuthnEnabled = false
		c.AuthSessionSliding = nil
		c.AuthScope = ""
		c.AuthPublicPaths = nil
		c.AuthProtectedPaths = nil
		return nil
	}

	scope := strings.ToLower(strings.TrimSpace(c.AuthScope))
	switch scope {
	case "", SiteAuthScopeProtectAll:
		c.AuthScope = SiteAuthScopeProtectAll
		publicPaths, err := NormalizeAuthPublicPaths(c.AuthPublicPaths)
		if err != nil {
			return err
		}
		c.AuthPublicPaths = publicPaths
		c.AuthProtectedPaths = nil
	case SiteAuthScopeProtectPaths:
		c.AuthScope = SiteAuthScopeProtectPaths
		protectedPaths, err := NormalizeAuthProtectedPaths(c.AuthProtectedPaths)
		if err != nil {
			return err
		}
		if len(protectedPaths) == 0 {
			return fmt.Errorf("已选择「仅保护指定路径」模式，请至少添加一条需要保护的路径")
		}
		c.AuthProtectedPaths = protectedPaths
		c.AuthPublicPaths = nil
	default:
		return fmt.Errorf("不支持的访问控制范围模式: %s", c.AuthScope)
	}

	requireUsername := c.IsRequireUsername()
	passwordEnabled := c.IsPasswordEnabled()
	webauthnEnabled := c.IsWebAuthnEnabled()

	if !passwordEnabled && !webauthnEnabled {
		return fmt.Errorf("请至少启用一种认证方式（密码或指纹/Passkey）")
	}

	c.AuthRequireUsername = BoolPtr(requireUsername)
	c.AuthPasswordEnabled = BoolPtr(passwordEnabled)
	c.AuthWebAuthnEnabled = webauthnEnabled
	c.AuthSessionSliding = BoolPtr(c.IsSessionSliding())

	if passwordEnabled {
		normalized := make([]ProxyAuthUser, 0, len(c.AuthUsers))
		for i, u := range c.AuthUsers {
			username := strings.TrimSpace(u.Username)
			password := strings.TrimSpace(u.Password)
			if requireUsername {
				if username == "" && password == "" {
					continue
				}
				if username == "" || password == "" {
					return fmt.Errorf("第 %d 个用户的用户名和密码不能为空", i+1)
				}
				normalized = append(normalized, ProxyAuthUser{
					Username: username,
					Password: password,
				})
			} else {
				if password == "" {
					continue
				}
				normalized = append(normalized, ProxyAuthUser{
					Username: "",
					Password: password,
				})
			}
		}
		if len(normalized) == 0 {
			if requireUsername {
				return fmt.Errorf("启用密码认证时至少需要配置一个有效的用户名和密码")
			}
			return fmt.Errorf("启用仅密码认证时至少需要配置一个访问密码")
		}
		c.AuthUsers = normalized
	} else {
		c.AuthUsers = nil
	}

	if c.AuthSessionTimeout <= 0 {
		c.AuthSessionTimeout = DefaultSiteAuthSessionTimeout
	} else if c.AuthSessionTimeout < MinSiteAuthSessionTimeout {
		return fmt.Errorf("登录有效期不能少于 %d 秒", MinSiteAuthSessionTimeout)
	} else if c.AuthSessionTimeout > MaxSiteAuthSessionTimeout {
		return fmt.Errorf("登录有效期不能超过 %d 天（%d 秒）", MaxSiteAuthSessionTimeout/86400, MaxSiteAuthSessionTimeout)
	}
	c.AuthCookieDomain = strings.TrimSpace(c.AuthCookieDomain)
	if c.AuthCookieDomain == "" {
		c.AuthCookieDomain = strings.TrimSpace(c.Domain)
	}
	return nil
}

// AccessControlConfig 返回代理规则的统一访问控制配置。
func (r *ProxyRule) AccessControlConfig() *SiteAuthConfig {
	if r == nil {
		return nil
	}
	return &SiteAuthConfig{
		Domain:              r.Domain,
		AuthEnabled:         r.AuthEnabled,
		AuthUsers:           r.AuthUsers,
		AuthSessionTimeout:  r.AuthSessionTimeout,
		AuthCookieDomain:    r.AuthCookieDomain,
		AuthRequireUsername: r.AuthRequireUsername,
		AuthPasswordEnabled: r.AuthPasswordEnabled,
		AuthWebAuthnEnabled: r.AuthWebAuthnEnabled,
		AuthSessionSliding:  r.AuthSessionSliding,
		AuthScope:           r.AuthScope,
		AuthPublicPaths:     r.AuthPublicPaths,
		AuthProtectedPaths:  r.AuthProtectedPaths,
	}
}

// ApplyAccessControl 将统一访问控制配置回写到代理规则。
func (r *ProxyRule) ApplyAccessControl(c *SiteAuthConfig) {
	if r == nil || c == nil {
		return
	}
	r.AuthEnabled = c.AuthEnabled
	r.AuthUsers = c.AuthUsers
	r.AuthSessionTimeout = c.AuthSessionTimeout
	r.AuthCookieDomain = c.AuthCookieDomain
	r.AuthRequireUsername = c.AuthRequireUsername
	r.AuthPasswordEnabled = c.AuthPasswordEnabled
	r.AuthWebAuthnEnabled = c.AuthWebAuthnEnabled
	r.AuthSessionSliding = c.AuthSessionSliding
	r.AuthScope = c.AuthScope
	r.AuthPublicPaths = c.AuthPublicPaths
	r.AuthProtectedPaths = c.AuthProtectedPaths
}

// AccessControlConfig 返回静态站点的统一访问控制配置。
func (s *StaticSite) AccessControlConfig() *SiteAuthConfig {
	if s == nil {
		return nil
	}
	return &SiteAuthConfig{
		Domain:              s.Domain,
		AuthEnabled:         s.AuthEnabled,
		AuthUsers:           s.AuthUsers,
		AuthSessionTimeout:  s.AuthSessionTimeout,
		AuthCookieDomain:    s.AuthCookieDomain,
		AuthRequireUsername: s.AuthRequireUsername,
		AuthPasswordEnabled: s.AuthPasswordEnabled,
		AuthWebAuthnEnabled: s.AuthWebAuthnEnabled,
		AuthSessionSliding:  s.AuthSessionSliding,
		AuthScope:           s.AuthScope,
		AuthPublicPaths:     s.AuthPublicPaths,
		AuthProtectedPaths:  s.AuthProtectedPaths,
	}
}

// ApplyAccessControl 将统一访问控制配置回写到静态站点。
func (s *StaticSite) ApplyAccessControl(c *SiteAuthConfig) {
	if s == nil || c == nil {
		return
	}
	s.AuthEnabled = c.AuthEnabled
	s.AuthUsers = c.AuthUsers
	s.AuthSessionTimeout = c.AuthSessionTimeout
	s.AuthCookieDomain = c.AuthCookieDomain
	s.AuthRequireUsername = c.AuthRequireUsername
	s.AuthPasswordEnabled = c.AuthPasswordEnabled
	s.AuthWebAuthnEnabled = c.AuthWebAuthnEnabled
	s.AuthSessionSliding = c.AuthSessionSliding
	s.AuthScope = c.AuthScope
	s.AuthPublicPaths = c.AuthPublicPaths
	s.AuthProtectedPaths = c.AuthProtectedPaths
}

// AccessControlConfig 返回 PHP 站点的统一访问控制配置。
func (s *PHPSite) AccessControlConfig() *SiteAuthConfig {
	if s == nil {
		return nil
	}
	return &SiteAuthConfig{
		Domain:              s.Domain,
		AuthEnabled:         s.AuthEnabled,
		AuthUsers:           s.AuthUsers,
		AuthSessionTimeout:  s.AuthSessionTimeout,
		AuthCookieDomain:    s.AuthCookieDomain,
		AuthRequireUsername: s.AuthRequireUsername,
		AuthPasswordEnabled: s.AuthPasswordEnabled,
		AuthWebAuthnEnabled: s.AuthWebAuthnEnabled,
		AuthSessionSliding:  s.AuthSessionSliding,
		AuthScope:           s.AuthScope,
		AuthPublicPaths:     s.AuthPublicPaths,
		AuthProtectedPaths:  s.AuthProtectedPaths,
	}
}

// ApplyAccessControl 将统一访问控制配置回写到 PHP 站点。
func (s *PHPSite) ApplyAccessControl(c *SiteAuthConfig) {
	if s == nil || c == nil {
		return
	}
	s.AuthEnabled = c.AuthEnabled
	s.AuthUsers = c.AuthUsers
	s.AuthSessionTimeout = c.AuthSessionTimeout
	s.AuthCookieDomain = c.AuthCookieDomain
	s.AuthRequireUsername = c.AuthRequireUsername
	s.AuthPasswordEnabled = c.AuthPasswordEnabled
	s.AuthWebAuthnEnabled = c.AuthWebAuthnEnabled
	s.AuthSessionSliding = c.AuthSessionSliding
	s.AuthScope = c.AuthScope
	s.AuthPublicPaths = c.AuthPublicPaths
	s.AuthProtectedPaths = c.AuthProtectedPaths
}
