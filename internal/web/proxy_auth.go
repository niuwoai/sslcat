package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xurenlu/sslcat/internal/config"
)

// ProxyAuthSession 站点/代理访问控制会话
type ProxyAuthSession struct {
	Domain              string    `json:"domain"`
	Username            string    `json:"username"`
	LoginTime           time.Time `json:"login_time"`
	LastAccessAt        time.Time `json:"last_access_at"`
	ExpiresAt           time.Time `json:"expires_at"`
	SessionID           string    `json:"session_id"`
	LastCookieRefreshAt time.Time `json:"-"`
	LastCookieMaxAge    int       `json:"-"`
}

// ProxyAuthManager 站点/代理访问控制管理器
type ProxyAuthManager struct {
	mu            sync.RWMutex
	persistMu     sync.Mutex
	sessions      map[string]*ProxyAuthSession // sessionID -> session
	webauthnStore *SiteWebAuthnStore
	storagePath   string
	nowFunc       func() time.Time
	log           Logger
}

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// NewProxyAuthManager 创建访问控制管理器
func NewProxyAuthManager(log Logger) *ProxyAuthManager {
	manager := &ProxyAuthManager{
		sessions: make(map[string]*ProxyAuthSession),
		nowFunc:  time.Now,
		log:      log,
	}

	// 启动会话清理 goroutine
	go manager.cleanupExpiredSessions()

	return manager
}

func (p *ProxyAuthManager) now() time.Time {
	if p.nowFunc != nil {
		return p.nowFunc()
	}
	return time.Now()
}

// SetStoragePath 配置会话持久化文件路径并加载未过期的历史会话。
func (p *ProxyAuthManager) SetStoragePath(path string) {
	path = strings.TrimSpace(path)
	p.mu.Lock()
	p.storagePath = path
	p.mu.Unlock()
	if path != "" {
		p.loadSessions()
	}
}

func (p *ProxyAuthManager) loadSessions() {
	p.mu.RLock()
	path := p.storagePath
	p.mu.RUnlock()
	if path == "" {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) && p.log != nil {
			p.log.Warnf("加载站点访问控制会话失败: %v", err)
		}
		return
	}

	var stored []*ProxyAuthSession
	if err := json.Unmarshal(data, &stored); err != nil {
		if p.log != nil {
			p.log.Warnf("解析站点访问控制会话文件失败: %v", err)
		}
		return
	}

	now := p.now()
	loaded := 0
	p.mu.Lock()
	for _, s := range stored {
		if s == nil || s.SessionID == "" || s.Domain == "" || now.After(s.ExpiresAt) {
			continue
		}
		if s.LastAccessAt.IsZero() {
			s.LastAccessAt = s.LoginTime
		}
		p.sessions[s.SessionID] = s
		loaded++
	}
	p.mu.Unlock()

	if loaded > 0 && p.log != nil {
		p.log.Infof("已恢复 %d 个未过期的站点访问控制会话", loaded)
	}
}

func (p *ProxyAuthManager) saveSessions() {
	p.mu.RLock()
	path := p.storagePath
	if path == "" {
		p.mu.RUnlock()
		return
	}
	now := p.now()
	snapshot := make([]*ProxyAuthSession, 0, len(p.sessions))
	for _, s := range p.sessions {
		if s == nil || now.After(s.ExpiresAt) {
			continue
		}
		copied := *s
		snapshot = append(snapshot, &copied)
	}
	p.mu.RUnlock()

	data, err := json.Marshal(snapshot)
	if err != nil {
		if p.log != nil {
			p.log.Warnf("序列化站点访问控制会话失败: %v", err)
		}
		return
	}

	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	if err := writeSensitiveFileAtomically(path, data, 0600); err != nil && p.log != nil {
		p.log.Warnf("持久化站点访问控制会话失败: %v", err)
	}
}

func cookieRefreshInterval(timeoutSec int) time.Duration {
	if timeoutSec <= 0 {
		return 30 * time.Second
	}
	d := time.Duration(timeoutSec) * time.Second / 10
	if d > 30*time.Second {
		return 30 * time.Second
	}
	if d < time.Second {
		return time.Second
	}
	return d
}

func (p *ProxyAuthManager) buildSessionCookie(r *http.Request, authCfg *config.SiteAuthConfig, normDomain, sessionID string, maxAge int) *http.Cookie {
	cookieDomain := authCfg.EffectiveCookieDomain()
	// localhost 或纯 IP 不设置 Domain 属性，交由浏览器作为 host-only cookie 处理
	if strings.EqualFold(cookieDomain, "localhost") || net.ParseIP(cookieDomain) != nil {
		cookieDomain = ""
	}
	return &http.Cookie{
		Name:     p.getSessionCookieName(normDomain),
		Value:    sessionID,
		Path:     "/",
		Domain:   cookieDomain,
		MaxAge:   maxAge,
		Expires:  p.now().Add(time.Duration(maxAge) * time.Second),
		HttpOnly: true,
		Secure:   r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")),
		SameSite: http.SameSiteLaxMode,
	}
}

// SetWebAuthnStore 关联站点 WebAuthn 凭证存储。
func (p *ProxyAuthManager) SetWebAuthnStore(store *SiteWebAuthnStore) {
	p.mu.Lock()
	p.webauthnStore = store
	p.mu.Unlock()
}

// WebAuthnStore 获取站点 WebAuthn 凭证存储。
func (p *ProxyAuthManager) WebAuthnStore() *SiteWebAuthnStore {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.webauthnStore
}

// CheckAuth 检查代理规则访问权限（兼容旧签名）。
func (p *ProxyAuthManager) CheckAuth(r *http.Request, rule *config.ProxyRule) bool {
	if rule == nil {
		return true
	}
	return p.CheckSiteAuth(r, rule.AccessControlConfig())
}

// CheckSiteAuth 检查站点/代理访问权限，返回是否已认证（同时在启用滑动续期时更新服务端会话过期时间）。
func (p *ProxyAuthManager) CheckSiteAuth(r *http.Request, authCfg *config.SiteAuthConfig) bool {
	return p.CheckAndRefreshSiteAuth(nil, r, authCfg)
}

// CheckAndRefreshSiteAuth 检查站点/代理访问权限；若启用滑动续期，每次有效请求都会将
// 服务端会话有效期顺延一个完整周期，并按节流间隔刷新浏览器 Cookie 的 Max-Age/Expires。
func (p *ProxyAuthManager) CheckAndRefreshSiteAuth(w http.ResponseWriter, r *http.Request, authCfg *config.SiteAuthConfig) bool {
	if authCfg == nil || !authCfg.AuthEnabled {
		return true
	}
	if !authCfg.RequiresAuth(r) {
		return true
	}

	normDomain := normalizeSiteDomain(authCfg.Domain)
	cookie, err := r.Cookie(p.getSessionCookieName(normDomain))
	if err != nil || cookie.Value == "" {
		return false
	}

	now := p.now()
	sliding := authCfg.IsSessionSliding()
	timeout := authCfg.EffectiveSessionTimeout()

	p.mu.Lock()
	session, exists := p.sessions[cookie.Value]
	if !exists {
		p.mu.Unlock()
		return false
	}

	if now.After(session.ExpiresAt) {
		delete(p.sessions, cookie.Value)
		p.mu.Unlock()
		p.saveSessions()
		return false
	}

	if !strings.EqualFold(session.Domain, normDomain) {
		p.mu.Unlock()
		return false
	}

	shouldSetCookie := false
	shouldPersist := false
	if sliding {
		session.LastAccessAt = now
		session.ExpiresAt = now.Add(time.Duration(timeout) * time.Second)

		refreshInterval := cookieRefreshInterval(timeout)
		if w != nil && (session.LastCookieMaxAge != timeout ||
			session.LastCookieRefreshAt.IsZero() ||
			now.Sub(session.LastCookieRefreshAt) >= refreshInterval) {
			session.LastCookieRefreshAt = now
			session.LastCookieMaxAge = timeout
			shouldSetCookie = true
			shouldPersist = true
		}
	}
	p.mu.Unlock()

	if shouldSetCookie && w != nil {
		http.SetCookie(w, p.buildSessionCookie(r, authCfg, normDomain, cookie.Value, timeout))
	}
	if shouldPersist {
		p.saveSessions()
	}

	return true
}

// CreateSiteSession 创建站点访问控制会话并写入 HttpOnly Cookie。
func (p *ProxyAuthManager) CreateSiteSession(w http.ResponseWriter, r *http.Request, authCfg *config.SiteAuthConfig, username string) *ProxyAuthSession {
	normDomain := normalizeSiteDomain(authCfg.Domain)
	timeout := authCfg.EffectiveSessionTimeout()
	sessionID := p.generateSessionID()
	now := p.now()
	session := &ProxyAuthSession{
		Domain:              normDomain,
		Username:            username,
		LoginTime:           now,
		LastAccessAt:        now,
		ExpiresAt:           now.Add(time.Duration(timeout) * time.Second),
		SessionID:           sessionID,
		LastCookieRefreshAt: now,
		LastCookieMaxAge:    timeout,
	}

	p.mu.Lock()
	p.sessions[sessionID] = session
	p.mu.Unlock()
	p.saveSessions()

	cookie := p.buildSessionCookie(r, authCfg, normDomain, sessionID, timeout)
	http.SetCookie(w, cookie)
	return session
}

// ShowLoginPage 显示代理登录页面（兼容旧签名）。
func (p *ProxyAuthManager) ShowLoginPage(w http.ResponseWriter, r *http.Request, rule *config.ProxyRule, errorMsg string) {
	if rule == nil {
		return
	}
	p.ShowSiteLoginPage(w, r, rule.AccessControlConfig(), errorMsg)
}

// ShowSiteLoginPage 根据站点访问控制配置渲染自适应登录页面（支持用户名+密码、仅密码、用户名+指纹、仅指纹及组合模式）。
func (p *ProxyAuthManager) ShowSiteLoginPage(w http.ResponseWriter, r *http.Request, authCfg *config.SiteAuthConfig, errorMsg string) {
	requireUsername := authCfg.IsRequireUsername()
	passwordEnabled := authCfg.IsPasswordEnabled()
	webauthnEnabled := authCfg.IsWebAuthnEnabled()

	escapedDomain := html.EscapeString(authCfg.Domain)
	errBlock := ""
	if errorMsg != "" {
		errBlock = fmt.Sprintf(`<div class="error-msg" id="error-box">%s</div>`, html.EscapeString(errorMsg))
	} else {
		errBlock = `<div class="error-msg" id="error-box" style="display:none;"></div>`
	}

	var formHTML strings.Builder

	if passwordEnabled {
		formHTML.WriteString(`<form method="POST" action="" id="password-form">`)
		formHTML.WriteString(`<input type="hidden" name="_sslcat_auth_submit" value="1">`)
		if requireUsername {
			formHTML.WriteString(`
            <div class="form-group">
                <label for="username">用户名</label>
                <input type="text" id="username" name="username" autocomplete="username" autofocus required>
            </div>`)
		}
		autofocusAttr := ""
		if !requireUsername {
			autofocusAttr = " autofocus"
		}
		formHTML.WriteString(fmt.Sprintf(`
            <div class="form-group">
                <label for="password">密码</label>
                <input type="password" id="password" name="password" autocomplete="current-password"%s required>
            </div>
            <button type="submit" class="login-btn">密码登录</button>
        </form>`, autofocusAttr))
	} else if webauthnEnabled && requireUsername {
		// 仅指纹 + 需要用户名
		formHTML.WriteString(`
        <form id="webauthn-only-form" onsubmit="event.preventDefault(); startWebAuthnLogin();">
            <div class="form-group">
                <label for="username">用户名</label>
                <input type="text" id="username" name="username" autocomplete="username webauthn" autofocus required placeholder="请输入用户名">
            </div>
        </form>`)
	}

	if webauthnEnabled {
		if passwordEnabled {
			formHTML.WriteString(`<div class="divider"><span>或</span></div>`)
		}
		btnLabel := "使用指纹 / Passkey 登录"
		btnClass := "webauthn-btn"
		if !passwordEnabled {
			btnClass = "login-btn webauthn-primary"
		}
		hintText := "点击按钮即可通过本机指纹、面容或安全密钥登录"
		if requireUsername {
			hintText = "输入用户名后，使用已绑定的指纹、面容或安全密钥验证"
		}
		formHTML.WriteString(fmt.Sprintf(`
        <div class="webauthn-section">
            <button type="button" id="webauthn-btn" class="%s" onclick="startWebAuthnLogin()">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:8px;">
                    <path d="M12 11c0 3.517-1.009 6.799-2.753 9.571m-3.44-2.04l.054-.09A13.916 13.916 0 008 11a4 4 0 118 0c0 1.017-.07 2.019-.203 3m-2.118 6.844A21.88 21.88 0 0015.171 17m3.839 1.132c.645-2.266.99-4.659.99-7.132A8 8 0 008 4.07M3 15.364c.64-1.319 1-2.8 1-4.364 0-1.457.39-2.823 1.07-4"/>
                </svg>
                <span id="webauthn-btn-text">%s</span>
            </button>
            <div class="webauthn-hint">%s</div>
        </div>`, btnClass, btnLabel, hintText))
	}

	webauthnScript := ""
	if webauthnEnabled {
		webauthnScript = fmt.Sprintf(`<script>
(function() {
    var requireUsername = %t;

    function showError(msg) {
        var box = document.getElementById('error-box');
        if (!box) return;
        box.textContent = msg;
        box.style.display = 'block';
    }

    function hideError() {
        var box = document.getElementById('error-box');
        if (box) box.style.display = 'none';
    }

    function b64urlToBuf(str) {
        if (!str) return new ArrayBuffer(0);
        if (str instanceof ArrayBuffer) return str;
        var base64 = str.replace(/-/g, '+').replace(/_/g, '/');
        while (base64.length %% 4 !== 0) base64 += '=';
        var bin = atob(base64);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes.buffer;
    }

    function bufToB64url(buf) {
        if (!buf) return '';
        var bytes = new Uint8Array(buf);
        var bin = '';
        for (var i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    window.startWebAuthnLogin = async function() {
        hideError();
        if (!window.PublicKeyCredential || !navigator.credentials) {
            showError('当前浏览器不支持指纹 / Passkey 登录');
            return;
        }
        if (!window.isSecureContext) {
            showError('指纹 / Passkey 登录需要在 HTTPS 或 localhost 安全上下文中使用');
            return;
        }

        var username = '';
        if (requireUsername) {
            var input = document.getElementById('username');
            username = input ? input.value.trim() : '';
            if (!username) {
                showError('请先输入用户名');
                if (input) input.focus();
                return;
            }
        }

        var btn = document.getElementById('webauthn-btn');
        var btnText = document.getElementById('webauthn-btn-text');
        if (btn) btn.disabled = true;
        if (btnText) btnText.textContent = '正在等待指纹 / Passkey 验证...';

        try {
            var beginRes = await fetch('/__sslcat_auth/webauthn/login/begin', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({ username: username })
            });
            var beginData = await beginRes.json();
            if (!beginRes.ok || !beginData.success) {
                throw new Error(beginData.error || '无法发起指纹登录');
            }

            var publicKey = beginData.options;
            publicKey.challenge = b64urlToBuf(publicKey.challenge);
            if (Array.isArray(publicKey.allowCredentials)) {
                publicKey.allowCredentials = publicKey.allowCredentials.map(function(c) {
                    return Object.assign({}, c, { id: b64urlToBuf(c.id) });
                });
            }

            var credential = await navigator.credentials.get({ publicKey: publicKey });
            if (!credential) {
                throw new Error('未获取到指纹验证结果');
            }

            var assertionPayload = {
                id: credential.id,
                rawId: bufToB64url(credential.rawId),
                type: credential.type,
                response: {
                    authenticatorData: bufToB64url(credential.response.authenticatorData),
                    clientDataJSON: bufToB64url(credential.response.clientDataJSON),
                    signature: bufToB64url(credential.response.signature),
                    userHandle: credential.response.userHandle ? bufToB64url(credential.response.userHandle) : null
                }
            };

            var finishRes = await fetch('/__sslcat_auth/webauthn/login/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({
                    session_key: beginData.session_key,
                    response: assertionPayload
                })
            });
            var finishData = await finishRes.json();
            if (!finishRes.ok || !finishData.success) {
                throw new Error(finishData.error || '指纹验证失败');
            }

            window.location.reload();
        } catch (err) {
            if (err && err.name === 'NotAllowedError') {
                showError('已取消指纹验证或验证超时');
            } else {
                showError((err && err.message) ? err.message : '指纹登录失败');
            }
        } finally {
            if (btn) btn.disabled = false;
            if (btnText) btnText.textContent = '使用指纹 / Passkey 登录';
        }
    };
})();
</script>`, requireUsername)
	}

	pageHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>访问认证 - %s</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            margin: 0;
            padding: 1rem;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            box-sizing: border-box;
        }
        .login-container {
            background: white;
            padding: 2rem;
            border-radius: 12px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.16);
            width: 100%%;
            max-width: 400px;
        }
        .login-header {
            text-align: center;
            margin-bottom: 1.75rem;
        }
        .login-header h1 {
            color: #1a202c;
            margin: 0;
            font-size: 1.5rem;
        }
        .domain-info {
            color: #718096;
            font-size: 0.9rem;
            margin-top: 0.5rem;
            word-break: break-all;
        }
        .form-group {
            margin-bottom: 1rem;
        }
        label {
            display: block;
            margin-bottom: 0.45rem;
            color: #2d3748;
            font-weight: 500;
            font-size: 0.95rem;
        }
        input[type="text"], input[type="password"] {
            width: 100%%;
            padding: 0.75rem;
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            font-size: 1rem;
            box-sizing: border-box;
            transition: border-color 0.2s;
        }
        input[type="text"]:focus, input[type="password"]:focus {
            outline: none;
            border-color: #667eea;
            box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.15);
        }
        .login-btn {
            width: 100%%;
            padding: 0.8rem;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 1rem;
            font-weight: 500;
            cursor: pointer;
            transition: background-color 0.2s, opacity 0.2s;
        }
        .login-btn:hover {
            background: #5a67d8;
        }
        .login-btn:disabled, .webauthn-btn:disabled {
            opacity: 0.65;
            cursor: not-allowed;
        }
        .webauthn-btn {
            width: 100%%;
            padding: 0.8rem;
            background: #f7fafc;
            color: #2d3748;
            border: 1px solid #cbd5e0;
            border-radius: 6px;
            font-size: 0.98rem;
            font-weight: 500;
            cursor: pointer;
            transition: background-color 0.2s, border-color 0.2s;
        }
        .webauthn-btn:hover {
            background: #edf2f7;
            border-color: #667eea;
        }
        .webauthn-hint {
            text-align: center;
            color: #718096;
            font-size: 0.82rem;
            margin-top: 0.65rem;
        }
        .divider {
            display: flex;
            align-items: center;
            text-align: center;
            margin: 1.25rem 0;
            color: #a0aec0;
            font-size: 0.85rem;
        }
        .divider::before, .divider::after {
            content: '';
            flex: 1;
            border-bottom: 1px solid #e2e8f0;
        }
        .divider span {
            padding: 0 0.75rem;
        }
        .error-msg {
            background: #fff5f5;
            color: #c53030;
            padding: 0.75rem;
            border-radius: 6px;
            margin-bottom: 1rem;
            border: 1px solid #feb2b2;
            font-size: 0.9rem;
        }
        .footer {
            text-align: center;
            margin-top: 1.25rem;
            color: #a0aec0;
            font-size: 0.8rem;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="login-header">
            <h1>访问认证</h1>
            <div class="domain-info">%s</div>
        </div>
        %s
        %s
        <div class="footer">
            由 SSLcat 提供服务
        </div>
    </div>
    %s
</body>
</html>`, escapedDomain, escapedDomain, errBlock, formHTML.String(), webauthnScript)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pageHTML))
}

// ShowWebAuthnEnrollPage 在目标站点域名下渲染指纹 / Passkey 绑定页面。
func (p *ProxyAuthManager) ShowWebAuthnEnrollPage(w http.ResponseWriter, r *http.Request, tok *SiteWebAuthnEnrollToken) {
	escapedDomain := html.EscapeString(tok.Domain)
	escapedToken := html.EscapeString(tok.Token)
	escapedDevice := html.EscapeString(tok.DeviceName)
	userInfo := "无用户名（支持免用户名指纹直接登录）"
	if tok.Username != "" {
		userInfo = "绑定用户：" + html.EscapeString(tok.Username)
	}

	pageHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>绑定指纹 / Passkey - %s</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            margin: 0;
            padding: 1rem;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            box-sizing: border-box;
        }
        .card {
            background: white;
            padding: 2rem;
            border-radius: 12px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.16);
            width: 100%%;
            max-width: 430px;
        }
        h1 { margin: 0 0 0.4rem 0; font-size: 1.4rem; color: #1a202c; text-align: center; }
        .meta { text-align: center; color: #718096; font-size: 0.9rem; margin-bottom: 1.4rem; }
        .badge {
            display: inline-block;
            background: #ebf4ff;
            color: #3182ce;
            padding: 0.25rem 0.7rem;
            border-radius: 999px;
            font-size: 0.85rem;
            margin-top: 0.5rem;
        }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.45rem; color: #2d3748; font-weight: 500; font-size: 0.92rem; }
        input[type="text"] {
            width: 100%%; padding: 0.75rem; border: 1px solid #e2e8f0; border-radius: 6px;
            font-size: 1rem; box-sizing: border-box;
        }
        input[type="text"]:focus { outline: none; border-color: #667eea; }
        .btn {
            width: 100%%; padding: 0.8rem; background: #667eea; color: white; border: none;
            border-radius: 6px; font-size: 1rem; font-weight: 500; cursor: pointer;
        }
        .btn:hover { background: #5a67d8; }
        .btn:disabled { opacity: 0.65; cursor: not-allowed; }
        .msg { padding: 0.75rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.9rem; display: none; }
        .msg.error { background: #fff5f5; color: #c53030; border: 1px solid #feb2b2; display: block; }
        .msg.success { background: #f0fff4; color: #276749; border: 1px solid #9ae6b4; display: block; }
        .msg.warning { background: #fffbeb; color: #975a16; border: 1px solid #fbd38d; display: block; }
        .actions { margin-top: 1rem; text-align: center; display: none; }
        .actions a { color: #667eea; text-decoration: none; font-weight: 500; }
        .footer { text-align: center; margin-top: 1.25rem; color: #a0aec0; font-size: 0.8rem; }
    </style>
</head>
<body>
    <div class="card">
        <h1>绑定指纹 / Passkey</h1>
        <div class="meta">
            <div>%s</div>
            <div class="badge">%s</div>
        </div>
        <div id="status-msg" class="msg"></div>
        <div id="enroll-form">
            <div class="form-group">
                <label for="device-name">设备名称备注</label>
                <input type="text" id="device-name" value="%s" placeholder="例如：MacBook Touch ID / iPhone Face ID">
            </div>
            <button type="button" id="enroll-btn" class="btn" onclick="startEnroll()">开始绑定指纹 / Passkey</button>
        </div>
        <div id="done-actions" class="actions">
            <a href="/">前往站点首页 &rarr;</a>
        </div>
        <div class="footer">此链接为一次性绑定链接 · 由 SSLcat 提供服务</div>
    </div>
    <script>
    (function() {
        var enrollToken = %q;

        function setStatus(type, text) {
            var el = document.getElementById('status-msg');
            el.className = 'msg ' + type;
            el.textContent = text;
        }

        function b64urlToBuf(str) {
            if (!str) return new ArrayBuffer(0);
            if (str instanceof ArrayBuffer) return str;
            var base64 = str.replace(/-/g, '+').replace(/_/g, '/');
            while (base64.length %% 4 !== 0) base64 += '=';
            var bin = atob(base64);
            var bytes = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            return bytes.buffer;
        }

        function bufToB64url(buf) {
            if (!buf) return '';
            var bytes = new Uint8Array(buf);
            var bin = '';
            for (var i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
            return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        }

        window.startEnroll = async function() {
            if (!window.PublicKeyCredential || !navigator.credentials) {
                setStatus('error', '当前浏览器不支持指纹 / Passkey 注册');
                return;
            }
            if (!window.isSecureContext) {
                setStatus('error', '指纹 / Passkey 绑定需要通过 HTTPS 或 localhost 访问');
                return;
            }

            var deviceName = (document.getElementById('device-name').value || '').trim();
            var btn = document.getElementById('enroll-btn');
            btn.disabled = true;
            btn.textContent = '请在设备上验证指纹 / 面容...';

            try {
                var beginRes = await fetch('/__sslcat_auth/webauthn/register/begin', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ token: enrollToken, device_name: deviceName })
                });
                var beginData = await beginRes.json();
                if (!beginRes.ok || !beginData.success) {
                    throw new Error(beginData.error || '无法开始绑定');
                }

                var publicKey = beginData.options;
                publicKey.challenge = b64urlToBuf(publicKey.challenge);
                if (publicKey.user && publicKey.user.id) {
                    publicKey.user.id = b64urlToBuf(publicKey.user.id);
                }
                if (Array.isArray(publicKey.excludeCredentials)) {
                    publicKey.excludeCredentials = publicKey.excludeCredentials.map(function(c) {
                        return Object.assign({}, c, { id: b64urlToBuf(c.id) });
                    });
                }

                var cred = await navigator.credentials.create({ publicKey: publicKey });
                if (!cred) {
                    throw new Error('未获取到设备凭证');
                }

                var responsePayload = {
                    id: cred.id,
                    rawId: bufToB64url(cred.rawId),
                    type: cred.type,
                    response: {
                        attestationObject: bufToB64url(cred.response.attestationObject),
                        clientDataJSON: bufToB64url(cred.response.clientDataJSON)
                    }
                };
                if (typeof cred.response.getTransports === 'function') {
                    responsePayload.response.transports = cred.response.getTransports();
                }

                var finishRes = await fetch('/__sslcat_auth/webauthn/register/finish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({
                        token: enrollToken,
                        session_key: beginData.session_key,
                        device_name: deviceName,
                        response: responsePayload
                    })
                });
                var finishData = await finishRes.json();
                if (!finishRes.ok || !finishData.success) {
                    throw new Error(finishData.error || '绑定失败');
                }

                if (finishData.webauthn_active === false) {
                    setStatus('warning', '指纹设备已绑定成功！但该站点尚未保存「指纹 / Passkey 登录」设置，请返回 SSLcat 管理面板点击保存后再访问站点。');
                } else {
                    setStatus('success', '指纹 / Passkey 绑定成功！现在可以在此站点使用指纹登录了。');
                    document.getElementById('done-actions').style.display = 'block';
                }
                document.getElementById('enroll-form').style.display = 'none';
            } catch (err) {
                if (err && err.name === 'NotAllowedError') {
                    setStatus('error', '已取消指纹绑定或操作超时，请重试');
                } else {
                    setStatus('error', (err && err.message) ? err.message : '绑定失败');
                }
                btn.disabled = false;
                btn.textContent = '开始绑定指纹 / Passkey';
            }
        };
    })();
    </script>
</body>
</html>`, escapedDomain, escapedDomain, userInfo, escapedDevice, escapedToken)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pageHTML))
}

// ProcessLogin 处理代理登录请求（兼容旧签名）。
func (p *ProxyAuthManager) ProcessLogin(w http.ResponseWriter, r *http.Request, rule *config.ProxyRule) bool {
	if rule == nil {
		return false
	}
	return p.ProcessSiteLogin(w, r, rule.AccessControlConfig())
}

// ProcessSiteLogin 处理站点密码登录请求（支持用户名+密码、仅密码模式）。
func (p *ProxyAuthManager) ProcessSiteLogin(w http.ResponseWriter, r *http.Request, authCfg *config.SiteAuthConfig) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if authCfg == nil || !authCfg.IsPasswordEnabled() {
		return false
	}

	requireUsername := authCfg.IsRequireUsername()
	username := strings.TrimSpace(r.FormValue("username"))
	password := strings.TrimSpace(r.FormValue("password"))

	if requireUsername {
		if username == "" || password == "" {
			p.ShowSiteLoginPage(w, r, authCfg, "用户名和密码不能为空")
			return true
		}
	} else {
		if password == "" {
			p.ShowSiteLoginPage(w, r, authCfg, "密码不能为空")
			return true
		}
	}

	var matchedUser *config.ProxyAuthUser
	for i := range authCfg.AuthUsers {
		u := &authCfg.AuthUsers[i]
		pwdMatch := u.Password != "" && subtle.ConstantTimeCompare([]byte(u.Password), []byte(password)) == 1
		if !pwdMatch {
			continue
		}
		if requireUsername {
			if subtle.ConstantTimeCompare([]byte(u.Username), []byte(username)) == 1 {
				matchedUser = u
				break
			}
		} else {
			matchedUser = u
			break
		}
	}

	if matchedUser == nil {
		if p.log != nil {
			p.log.Warnf("站点访问控制密码登录失败: domain=%s, require_username=%v, username=%s", authCfg.Domain, requireUsername, username)
		}
		if requireUsername {
			p.ShowSiteLoginPage(w, r, authCfg, "用户名或密码错误")
		} else {
			p.ShowSiteLoginPage(w, r, authCfg, "密码错误")
		}
		return true
	}

	sessionUser := matchedUser.Username
	if sessionUser == "" {
		sessionUser = "password_user"
	}

	p.CreateSiteSession(w, r, authCfg, sessionUser)

	if p.log != nil {
		p.log.Infof("站点访问控制密码登录成功: domain=%s, user=%s", authCfg.Domain, sessionUser)
	}

	redirectURL := r.URL.RequestURI()
	if redirectURL == "" {
		redirectURL = "/"
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
	return true
}

// generateSessionID 生成会话ID
func (p *ProxyAuthManager) generateSessionID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

// getSessionCookieName 获取会话cookie名称
func (p *ProxyAuthManager) getSessionCookieName(domain string) string {
	norm := normalizeSiteDomain(domain)
	return fmt.Sprintf("sslcat_proxy_auth_%s", strings.ReplaceAll(norm, ".", "_"))
}

// cleanupExpiredSessions 定期清理过期会话
func (p *ProxyAuthManager) cleanupExpiredSessions() {
	ticker := time.NewTicker(17 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		now := p.now()
		removed := 0
		p.mu.Lock()
		for sessionID, session := range p.sessions {
			if now.After(session.ExpiresAt) {
				delete(p.sessions, sessionID)
				removed++
				if p.log != nil {
					p.log.Infof("清理过期会话: domain=%s, username=%s", session.Domain, session.Username)
				}
			}
		}
		p.mu.Unlock()
		if removed > 0 {
			p.saveSessions()
		}
	}
}

// LogoutUser 注销用户
func (p *ProxyAuthManager) LogoutUser(w http.ResponseWriter, r *http.Request, domain string) {
	normDomain := normalizeSiteDomain(domain)
	cookie, err := r.Cookie(p.getSessionCookieName(normDomain))
	if err == nil {
		p.mu.Lock()
		delete(p.sessions, cookie.Value)
		p.mu.Unlock()
		p.saveSessions()

		http.SetCookie(w, &http.Cookie{
			Name:     p.getSessionCookieName(normDomain),
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})
	}

	http.Redirect(w, r, "/", http.StatusFound)
}

// GetSessionInfo 获取会话信息（用于调试）
func (p *ProxyAuthManager) GetSessionInfo(domain string) map[string]interface{} {
	normDomain := normalizeSiteDomain(domain)
	count := 0
	users := make([]string, 0)
	now := p.now()

	p.mu.RLock()
	for _, session := range p.sessions {
		if strings.EqualFold(session.Domain, normDomain) && now.Before(session.ExpiresAt) {
			count++
			users = append(users, session.Username)
		}
	}
	p.mu.RUnlock()

	return map[string]interface{}{
		"domain":       normDomain,
		"active_count": count,
		"active_users": users,
	}
}

// ClearDomainSessions 清除指定域名的所有会话
func (p *ProxyAuthManager) ClearDomainSessions(domain string) int {
	normDomain := normalizeSiteDomain(domain)
	cleared := 0
	p.mu.Lock()
	for sessionID, session := range p.sessions {
		if strings.EqualFold(session.Domain, normDomain) {
			delete(p.sessions, sessionID)
			cleared++
		}
	}
	p.mu.Unlock()
	if cleared > 0 {
		p.saveSessions()
		if p.log != nil {
			p.log.Infof("已清除域名 %s 的 %d 个会话", normDomain, cleared)
		}
	}
	return cleared
}

// GetSessionCookieName 获取会话 cookie 名称（导出方法）
func (p *ProxyAuthManager) GetSessionCookieName(domain string) string {
	return p.getSessionCookieName(domain)
}
