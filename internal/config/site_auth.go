package config

import (
	"fmt"
	"strings"
)

const (
	// DefaultSiteAuthSessionTimeout 默认站点访问控制会话有效期（24 小时）
	DefaultSiteAuthSessionTimeout = 86400
	// MinSiteAuthSessionTimeout 最小站点访问控制会话有效期（60 秒）
	MinSiteAuthSessionTimeout = 60
	// MaxSiteAuthSessionTimeout 最大站点访问控制会话有效期（365 天）
	MaxSiteAuthSessionTimeout = 365 * 86400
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
		return nil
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
}
