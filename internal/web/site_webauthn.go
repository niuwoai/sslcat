package web

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	_ "github.com/mattn/go-sqlite3"
	"github.com/xurenlu/sslcat/internal/config"
)

const siteAuthPathPrefix = "/__sslcat_auth/"

// SiteWebAuthnCredential 站点访问控制 WebAuthn 凭证（按域名隔离）。
type SiteWebAuthnCredential struct {
	ID           string    `json:"id"`
	Domain       string    `json:"domain"`
	UserID       string    `json:"user_id"`
	Username     string    `json:"username"`
	CredentialID string    `json:"credential_id"` // RawURLEncoding
	RawCredID    []byte    `json:"-"`
	PublicKey    []byte    `json:"-"`
	Counter      uint32    `json:"counter"`
	DeviceName   string    `json:"device_name"`
	CreatedAt    time.Time `json:"created_at"`
	LastUsedAt   time.Time `json:"last_used_at"`
	IsActive     bool      `json:"is_active"`
}

// SiteWebAuthnUser 实现 webauthn.User 接口（用于站点级访问控制）。
type SiteWebAuthnUser struct {
	ID          string
	Name        string
	DisplayName string
	Username    string
	Credentials []webauthn.Credential
}

func (u *SiteWebAuthnUser) WebAuthnID() []byte                         { return []byte(u.ID) }
func (u *SiteWebAuthnUser) WebAuthnName() string                       { return u.Name }
func (u *SiteWebAuthnUser) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *SiteWebAuthnUser) WebAuthnIcon() string                       { return "" }
func (u *SiteWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// SiteWebAuthnEnrollToken 管理员生成的一次性站点指纹绑定令牌。
type SiteWebAuthnEnrollToken struct {
	Token      string    `json:"token"`
	Domain     string    `json:"domain"`
	Username   string    `json:"username"`
	DeviceName string    `json:"device_name"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type siteWebAuthnChallenge struct {
	SessionData  *webauthn.SessionData
	Domain       string
	Username     string
	UserID       string
	DeviceName   string
	Discoverable bool
	ExpiresAt    time.Time
}

// SiteWebAuthnStore 站点访问控制 WebAuthn 存储与认证器。
type SiteWebAuthnStore struct {
	db           *sql.DB
	log          Logger
	mu           sync.RWMutex
	enrollTokens map[string]*SiteWebAuthnEnrollToken
	challenges   map[string]*siteWebAuthnChallenge
}

// NewSiteWebAuthnStore 初始化站点访问控制 WebAuthn SQLite 存储。
func NewSiteWebAuthnStore(dataDir string, log Logger) (*SiteWebAuthnStore, error) {
	var dsn string
	if strings.TrimSpace(dataDir) == "" {
		dsn = ":memory:"
	} else {
		if err := os.MkdirAll(dataDir, 0755); err != nil {
			return nil, fmt.Errorf("创建数据目录失败: %w", err)
		}
		dbPath := filepath.Join(dataDir, "site_auth_webauthn.db")
		dsn = fmt.Sprintf("%s?_journal_mode=WAL&_synchronous=NORMAL&_cache_size=5000&_timeout=30000&_busy_timeout=30000", dbPath)
	}

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开站点 WebAuthn 数据库失败: %w", err)
	}
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)

	store := &SiteWebAuthnStore{
		db:           db,
		log:          log,
		enrollTokens: make(map[string]*SiteWebAuthnEnrollToken),
		challenges:   make(map[string]*siteWebAuthnChallenge),
	}

	if err := store.initDB(); err != nil {
		_ = db.Close()
		return nil, err
	}

	go store.cleanupLoop()
	return store, nil
}

func (s *SiteWebAuthnStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SiteWebAuthnStore) initDB() error {
	const schema = `
	CREATE TABLE IF NOT EXISTS site_webauthn_credentials (
		id TEXT PRIMARY KEY,
		domain TEXT NOT NULL,
		user_id TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT '',
		credential_id TEXT NOT NULL UNIQUE,
		public_key_b64 TEXT NOT NULL,
		counter INTEGER DEFAULT 0,
		device_name TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_used_at DATETIME,
		is_active BOOLEAN DEFAULT 1
	);
	CREATE INDEX IF NOT EXISTS idx_site_webauthn_domain ON site_webauthn_credentials(domain);
	CREATE INDEX IF NOT EXISTS idx_site_webauthn_domain_user ON site_webauthn_credentials(domain, username);
	CREATE INDEX IF NOT EXISTS idx_site_webauthn_user_id ON site_webauthn_credentials(user_id);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("初始化站点 WebAuthn 表失败: %w", err)
	}
	return nil
}

func (s *SiteWebAuthnStore) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		s.mu.Lock()
		for k, tok := range s.enrollTokens {
			if now.After(tok.ExpiresAt) {
				delete(s.enrollTokens, k)
			}
		}
		for k, ch := range s.challenges {
			if now.After(ch.ExpiresAt) {
				delete(s.challenges, k)
			}
		}
		s.mu.Unlock()
	}
}

func normalizeSiteDomain(domain string) string {
	d := strings.TrimSpace(strings.ToLower(domain))
	if idx := strings.Index(d, ":"); idx != -1 {
		d = d[:idx]
	}
	return d
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomHexID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CreateEnrollToken 生成一次性绑定令牌（有效期 10 分钟）。
func (s *SiteWebAuthnStore) CreateEnrollToken(domain, username, deviceName string) (*SiteWebAuthnEnrollToken, error) {
	normDomain := normalizeSiteDomain(domain)
	if normDomain == "" {
		return nil, fmt.Errorf("域名不能为空")
	}
	if net.ParseIP(normDomain) != nil {
		return nil, fmt.Errorf("WebAuthn 不支持纯 IP 地址，请使用域名或 localhost")
	}
	tok := &SiteWebAuthnEnrollToken{
		Token:      randomURLToken(32),
		Domain:     normDomain,
		Username:   strings.TrimSpace(username),
		DeviceName: strings.TrimSpace(deviceName),
		ExpiresAt:  time.Now().Add(10 * time.Minute),
	}
	s.mu.Lock()
	s.enrollTokens[tok.Token] = tok
	s.mu.Unlock()
	return tok, nil
}

// GetEnrollToken 查询有效绑定令牌。
func (s *SiteWebAuthnStore) GetEnrollToken(token string) (*SiteWebAuthnEnrollToken, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, false
	}
	s.mu.RLock()
	tok, ok := s.enrollTokens[token]
	s.mu.RUnlock()
	if !ok || time.Now().After(tok.ExpiresAt) {
		if ok {
			s.ConsumeEnrollToken(token)
		}
		return nil, false
	}
	copyTok := *tok
	return &copyTok, true
}

// ConsumeEnrollToken 消费并删除绑定令牌。
func (s *SiteWebAuthnStore) ConsumeEnrollToken(token string) {
	s.mu.Lock()
	delete(s.enrollTokens, token)
	s.mu.Unlock()
}

func (s *SiteWebAuthnStore) saveChallenge(key string, ch *siteWebAuthnChallenge) {
	s.mu.Lock()
	s.challenges[key] = ch
	s.mu.Unlock()
}

func (s *SiteWebAuthnStore) getChallenge(key string) *siteWebAuthnChallenge {
	s.mu.RLock()
	ch, ok := s.challenges[key]
	s.mu.RUnlock()
	if !ok || time.Now().After(ch.ExpiresAt) {
		if ok {
			s.deleteChallenge(key)
		}
		return nil
	}
	return ch
}

func (s *SiteWebAuthnStore) deleteChallenge(key string) {
	s.mu.Lock()
	delete(s.challenges, key)
	s.mu.Unlock()
}

// SaveCredential 保存站点 WebAuthn 凭证。
func (s *SiteWebAuthnStore) SaveCredential(domain, userID, username string, credential *webauthn.Credential, deviceName string) error {
	normDomain := normalizeSiteDomain(domain)
	credIDB64 := base64.RawURLEncoding.EncodeToString(credential.ID)
	pubKeyB64 := base64.StdEncoding.EncodeToString(credential.PublicKey)
	now := time.Now()
	if strings.TrimSpace(deviceName) == "" {
		deviceName = "Passkey 设备"
	}

	const q = `
	INSERT INTO site_webauthn_credentials
		(id, domain, user_id, username, credential_id, public_key_b64, counter, device_name, created_at, last_used_at, is_active)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
	`
	_, err := s.db.Exec(q,
		credIDB64,
		normDomain,
		userID,
		strings.TrimSpace(username),
		credIDB64,
		pubKeyB64,
		credential.Authenticator.SignCount,
		strings.TrimSpace(deviceName),
		now,
		now,
	)
	if err != nil {
		return fmt.Errorf("保存站点 WebAuthn 凭证失败: %w", err)
	}
	return nil
}

func (s *SiteWebAuthnStore) scanCredentials(rows *sql.Rows) ([]SiteWebAuthnCredential, error) {
	var list []SiteWebAuthnCredential
	for rows.Next() {
		var c SiteWebAuthnCredential
		var pubKeyB64 string
		var lastUsed sql.NullTime
		if err := rows.Scan(
			&c.ID,
			&c.Domain,
			&c.UserID,
			&c.Username,
			&c.CredentialID,
			&pubKeyB64,
			&c.Counter,
			&c.DeviceName,
			&c.CreatedAt,
			&lastUsed,
			&c.IsActive,
		); err != nil {
			continue
		}
		if lastUsed.Valid {
			c.LastUsedAt = lastUsed.Time
		}
		rawID, err := base64.RawURLEncoding.DecodeString(c.CredentialID)
		if err != nil {
			continue
		}
		pubKey, err := base64.StdEncoding.DecodeString(pubKeyB64)
		if err != nil {
			continue
		}
		c.RawCredID = rawID
		c.PublicKey = pubKey
		list = append(list, c)
	}
	return list, nil
}

// ListCredentials 列出某个域名的所有已激活凭证。
func (s *SiteWebAuthnStore) ListCredentials(domain string) ([]SiteWebAuthnCredential, error) {
	normDomain := normalizeSiteDomain(domain)
	rows, err := s.db.Query(`
		SELECT id, domain, user_id, username, credential_id, public_key_b64, counter, device_name, created_at, last_used_at, is_active
		FROM site_webauthn_credentials
		WHERE domain = ? AND is_active = 1
		ORDER BY created_at DESC
	`, normDomain)
	if err != nil {
		return nil, fmt.Errorf("查询站点凭证失败: %w", err)
	}
	defer rows.Close()
	return s.scanCredentials(rows)
}

// GetCredentialsByDomainAndUsername 获取指定域名和用户名的所有凭证。
func (s *SiteWebAuthnStore) GetCredentialsByDomainAndUsername(domain, username string) ([]SiteWebAuthnCredential, error) {
	normDomain := normalizeSiteDomain(domain)
	rows, err := s.db.Query(`
		SELECT id, domain, user_id, username, credential_id, public_key_b64, counter, device_name, created_at, last_used_at, is_active
		FROM site_webauthn_credentials
		WHERE domain = ? AND username = ? AND is_active = 1
		ORDER BY last_used_at DESC
	`, normDomain, strings.TrimSpace(username))
	if err != nil {
		return nil, fmt.Errorf("查询用户凭证失败: %w", err)
	}
	defer rows.Close()
	return s.scanCredentials(rows)
}

// GetCredentialByRawID 根据域名和原始凭证 ID 查询凭证。
func (s *SiteWebAuthnStore) GetCredentialByRawID(domain string, rawID []byte) (*SiteWebAuthnCredential, error) {
	normDomain := normalizeSiteDomain(domain)
	credIDB64 := base64.RawURLEncoding.EncodeToString(rawID)
	rows, err := s.db.Query(`
		SELECT id, domain, user_id, username, credential_id, public_key_b64, counter, device_name, created_at, last_used_at, is_active
		FROM site_webauthn_credentials
		WHERE domain = ? AND credential_id = ? AND is_active = 1
		LIMIT 1
	`, normDomain, credIDB64)
	if err != nil {
		return nil, fmt.Errorf("查询凭证失败: %w", err)
	}
	defer rows.Close()
	list, err := s.scanCredentials(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("未找到匹配的指纹凭证")
	}
	return &list[0], nil
}

// CountByDomain 返回指定域名已绑定的有效凭证数量。
func (s *SiteWebAuthnStore) CountByDomain(domain string) (int, error) {
	normDomain := normalizeSiteDomain(domain)
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM site_webauthn_credentials WHERE domain = ? AND is_active = 1`, normDomain).Scan(&count)
	return count, err
}

// UpdateCounter 更新凭证签名计数与最近使用时间。
func (s *SiteWebAuthnStore) UpdateCounter(domain, credentialID string, counter uint32) error {
	normDomain := normalizeSiteDomain(domain)
	_, err := s.db.Exec(`
		UPDATE site_webauthn_credentials
		SET counter = ?, last_used_at = ?
		WHERE domain = ? AND credential_id = ? AND is_active = 1
	`, counter, time.Now(), normDomain, credentialID)
	return err
}

// DeleteCredential 删除指定域名的某个凭证。
func (s *SiteWebAuthnStore) DeleteCredential(domain, credentialID string) error {
	normDomain := normalizeSiteDomain(domain)
	res, err := s.db.Exec(`
		UPDATE site_webauthn_credentials
		SET is_active = 0
		WHERE domain = ? AND credential_id = ? AND is_active = 1
	`, normDomain, strings.TrimSpace(credentialID))
	if err != nil {
		return fmt.Errorf("删除凭证失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("凭证不存在或已删除")
	}
	return nil
}

// BuildWebAuthnForRequest 根据当前站点请求构造该域名专属的 WebAuthn 实例。
func BuildWebAuthnForRequest(r *http.Request, domain string) (*webauthn.WebAuthn, string, error) {
	rpID := normalizeSiteDomain(domain)
	if rpID == "" {
		return nil, "", fmt.Errorf("站点域名为空")
	}
	if net.ParseIP(rpID) != nil {
		return nil, "", fmt.Errorf("WebAuthn 不支持 IP 地址，请使用域名或 localhost 访问")
	}

	reqHost := strings.TrimSpace(r.Host)
	reqHostname := normalizeSiteDomain(reqHost)
	if reqHostname != "" && reqHostname != rpID && !strings.HasSuffix(reqHostname, "."+rpID) {
		return nil, "", fmt.Errorf("当前访问域名 %s 与站点配置域名 %s 不一致", reqHostname, rpID)
	}

	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}

	originHost := reqHost
	if originHost == "" {
		originHost = rpID
	}
	if scheme == "https" && strings.HasSuffix(originHost, ":443") {
		originHost = strings.TrimSuffix(originHost, ":443")
	}
	if scheme == "http" && strings.HasSuffix(originHost, ":80") {
		originHost = strings.TrimSuffix(originHost, ":80")
	}
	origin := fmt.Sprintf("%s://%s", scheme, originHost)

	origins := []string{origin}
	if hdrOrigin := strings.TrimSpace(r.Header.Get("Origin")); hdrOrigin != "" && hdrOrigin != origin {
		// 仅当 Origin 头与当前 RPID 匹配且协议为 http/https 时接受
		if strings.HasPrefix(hdrOrigin, "https://"+rpID) || strings.HasPrefix(hdrOrigin, "http://"+rpID) {
			origins = append(origins, hdrOrigin)
		}
	}

	wcfg := &webauthn.Config{
		RPDisplayName: "SSLcat - " + rpID,
		RPID:          rpID,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		},
	}

	wa, err := webauthn.New(wcfg)
	if err != nil {
		return nil, "", fmt.Errorf("初始化站点 WebAuthn 失败: %w", err)
	}
	return wa, origin, nil
}

func extractPublicKeyOptions(options interface{}) (map[string]interface{}, error) {
	raw, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if pk, ok := m["publicKey"].(map[string]interface{}); ok {
		return pk, nil
	}
	if pk, ok := m["PublicKey"].(map[string]interface{}); ok {
		return pk, nil
	}
	if resp, ok := m["Response"].(map[string]interface{}); ok {
		if pk, ok := resp["PublicKey"].(map[string]interface{}); ok {
			return pk, nil
		}
		if pk, ok := resp["publicKey"].(map[string]interface{}); ok {
			return pk, nil
		}
		return resp, nil
	}
	return m, nil
}

func toWebAuthnCredentials(creds []SiteWebAuthnCredential) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(creds))
	for _, c := range creds {
		out = append(out, webauthn.Credential{
			ID:        c.RawCredID,
			PublicKey: c.PublicKey,
			Authenticator: webauthn.Authenticator{
				SignCount: c.Counter,
			},
		})
	}
	return out
}

// BeginRegistration 使用管理员签发的一次性令牌启动站点指纹绑定。
func (s *SiteWebAuthnStore) BeginRegistration(r *http.Request, tokenStr, deviceNameOverride string) (map[string]interface{}, string, error) {
	tok, ok := s.GetEnrollToken(tokenStr)
	if !ok {
		return nil, "", fmt.Errorf("绑定链接无效或已过期，请在管理面板重新生成")
	}

	wa, _, err := BuildWebAuthnForRequest(r, tok.Domain)
	if err != nil {
		return nil, "", err
	}

	deviceName := strings.TrimSpace(deviceNameOverride)
	if deviceName == "" {
		deviceName = tok.DeviceName
	}
	if deviceName == "" {
		deviceName = "Passkey 设备"
	}

	var userID, name, displayName string
	var existingCreds []SiteWebAuthnCredential

	if tok.Username != "" {
		userID = fmt.Sprintf("site:%s:u:%s", tok.Domain, tok.Username)
		name = tok.Username
		displayName = fmt.Sprintf("%s (%s)", tok.Username, tok.Domain)
		existingCreds, _ = s.GetCredentialsByDomainAndUsername(tok.Domain, tok.Username)
	} else {
		// 无需用户名模式：为每次绑定分配唯一 userID，避免多设备在同一 Passkey 管理器中相互覆盖
		userID = fmt.Sprintf("site:%s:anon:%s", tok.Domain, randomHexID(8))
		name = deviceName
		displayName = fmt.Sprintf("%s (%s)", deviceName, tok.Domain)
	}

	user := &SiteWebAuthnUser{
		ID:          userID,
		Name:        name,
		DisplayName: displayName,
		Username:    tok.Username,
		Credentials: toWebAuthnCredentials(existingCreds),
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(existingCreds))
	for _, c := range existingCreds {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.RawCredID,
		})
	}

	opts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
	}
	if len(exclusions) > 0 {
		opts = append(opts, webauthn.WithExclusions(exclusions))
	}

	creation, sessionData, err := wa.BeginRegistration(user, opts...)
	if err != nil {
		return nil, "", fmt.Errorf("生成指纹注册选项失败: %w", err)
	}

	pkOpts, err := extractPublicKeyOptions(creation)
	if err != nil {
		return nil, "", fmt.Errorf("序列化指纹注册选项失败: %w", err)
	}

	sessionKey := "site_wa_reg_" + randomURLToken(16)
	s.saveChallenge(sessionKey, &siteWebAuthnChallenge{
		SessionData: sessionData,
		Domain:      tok.Domain,
		Username:    tok.Username,
		UserID:      userID,
		DeviceName:  deviceName,
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	})

	return pkOpts, sessionKey, nil
}

// FinishRegistration 验证并保存站点指纹凭证，同时消费一次性令牌。
func (s *SiteWebAuthnStore) FinishRegistration(r *http.Request, tokenStr, sessionKey, deviceNameOverride string, responseJSON []byte) (*SiteWebAuthnCredential, error) {
	tok, ok := s.GetEnrollToken(tokenStr)
	if !ok {
		return nil, fmt.Errorf("绑定链接无效或已过期")
	}

	ch := s.getChallenge(sessionKey)
	if ch == nil || ch.Domain != tok.Domain {
		return nil, fmt.Errorf("注册会话已过期，请刷新页面重试")
	}

	wa, _, err := BuildWebAuthnForRequest(r, tok.Domain)
	if err != nil {
		return nil, err
	}

	deviceName := strings.TrimSpace(deviceNameOverride)
	if deviceName == "" {
		deviceName = ch.DeviceName
	}
	if deviceName == "" {
		deviceName = "Passkey 设备"
	}

	user := &SiteWebAuthnUser{
		ID:          ch.UserID,
		Name:        ch.Username,
		DisplayName: deviceName,
		Username:    ch.Username,
	}

	clonedReq := r.Clone(r.Context())
	clonedReq.Body = io.NopCloser(bytes.NewReader(responseJSON))

	cred, err := wa.FinishRegistration(user, *ch.SessionData, clonedReq)
	if err != nil {
		return nil, fmt.Errorf("指纹注册校验失败: %w", err)
	}

	if err := s.SaveCredential(tok.Domain, ch.UserID, ch.Username, cred, deviceName); err != nil {
		return nil, err
	}

	s.deleteChallenge(sessionKey)
	s.ConsumeEnrollToken(tokenStr)

	return &SiteWebAuthnCredential{
		ID:           base64.RawURLEncoding.EncodeToString(cred.ID),
		Domain:       tok.Domain,
		UserID:       ch.UserID,
		Username:     ch.Username,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		DeviceName:   deviceName,
		CreatedAt:    time.Now(),
		IsActive:     true,
	}, nil
}

// BeginLogin 启动站点指纹登录（自动支持用户名+指纹和无需用户的仅指纹模式）。
func (s *SiteWebAuthnStore) BeginLogin(r *http.Request, authCfg *config.SiteAuthConfig, username string) (map[string]interface{}, string, error) {
	if authCfg == nil || !authCfg.AuthEnabled || !authCfg.IsWebAuthnEnabled() {
		return nil, "", fmt.Errorf("当前站点未启用指纹/Passkey 登录")
	}

	normDomain := normalizeSiteDomain(authCfg.Domain)
	wa, _, err := BuildWebAuthnForRequest(r, normDomain)
	if err != nil {
		return nil, "", err
	}

	requireUsername := authCfg.IsRequireUsername()
	username = strings.TrimSpace(username)

	var assertion *protocol.CredentialAssertion
	var sessionData *webauthn.SessionData
	var userID string
	var discoverable bool

	if requireUsername {
		if username == "" {
			return nil, "", fmt.Errorf("请输入用户名")
		}
		creds, err := s.GetCredentialsByDomainAndUsername(normDomain, username)
		if err != nil {
			return nil, "", err
		}
		if len(creds) == 0 {
			return nil, "", fmt.Errorf("用户 %q 尚未绑定指纹/Passkey", username)
		}
		userID = creds[0].UserID
		user := &SiteWebAuthnUser{
			ID:          userID,
			Name:        username,
			DisplayName: username,
			Username:    username,
			Credentials: toWebAuthnCredentials(creds),
		}
		assertion, sessionData, err = wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err != nil {
			return nil, "", fmt.Errorf("生成指纹登录选项失败: %w", err)
		}
	} else {
		count, err := s.CountByDomain(normDomain)
		if err != nil {
			return nil, "", err
		}
		if count == 0 {
			return nil, "", fmt.Errorf("当前站点尚未绑定任何指纹/Passkey 设备")
		}
		discoverable = true
		assertion, sessionData, err = wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err != nil {
			return nil, "", fmt.Errorf("生成免用户名指纹登录选项失败: %w", err)
		}
	}

	pkOpts, err := extractPublicKeyOptions(assertion)
	if err != nil {
		return nil, "", fmt.Errorf("序列化指纹登录选项失败: %w", err)
	}

	sessionKey := "site_wa_login_" + randomURLToken(16)
	s.saveChallenge(sessionKey, &siteWebAuthnChallenge{
		SessionData:  sessionData,
		Domain:       normDomain,
		Username:     username,
		UserID:       userID,
		Discoverable: discoverable,
		ExpiresAt:    time.Now().Add(5 * time.Minute),
	})

	return pkOpts, sessionKey, nil
}

// FinishLogin 校验站点指纹登录断言，返回匹配到的用户名与设备名。
func (s *SiteWebAuthnStore) FinishLogin(r *http.Request, authCfg *config.SiteAuthConfig, sessionKey string, responseJSON []byte) (string, string, error) {
	if authCfg == nil || !authCfg.AuthEnabled || !authCfg.IsWebAuthnEnabled() {
		return "", "", fmt.Errorf("当前站点未启用指纹/Passkey 登录")
	}

	normDomain := normalizeSiteDomain(authCfg.Domain)
	ch := s.getChallenge(sessionKey)
	if ch == nil || ch.Domain != normDomain {
		return "", "", fmt.Errorf("登录验证已过期，请重试")
	}

	wa, _, err := BuildWebAuthnForRequest(r, normDomain)
	if err != nil {
		return "", "", err
	}

	clonedReq := r.Clone(r.Context())
	clonedReq.Body = io.NopCloser(bytes.NewReader(responseJSON))

	var matchedCred *webauthn.Credential
	var matchedUsername string
	var matchedDevice string

	if ch.Discoverable {
		var foundRecord *SiteWebAuthnCredential
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			rec, err := s.GetCredentialByRawID(normDomain, rawID)
			if err != nil {
				return nil, err
			}
			if len(userHandle) > 0 && string(userHandle) != rec.UserID {
				return nil, fmt.Errorf("凭证用户标识不匹配")
			}
			foundRecord = rec
			return &SiteWebAuthnUser{
				ID:          rec.UserID,
				Name:        rec.Username,
				DisplayName: rec.DeviceName,
				Username:    rec.Username,
				Credentials: toWebAuthnCredentials([]SiteWebAuthnCredential{*rec}),
			}, nil
		}
		matchedCred, err = wa.FinishDiscoverableLogin(handler, *ch.SessionData, clonedReq)
		if err != nil {
			return "", "", fmt.Errorf("指纹验证失败: %w", err)
		}
		if foundRecord != nil {
			matchedUsername = foundRecord.Username
			matchedDevice = foundRecord.DeviceName
		}
	} else {
		creds, err := s.GetCredentialsByDomainAndUsername(normDomain, ch.Username)
		if err != nil || len(creds) == 0 {
			return "", "", fmt.Errorf("未找到用户凭证")
		}
		user := &SiteWebAuthnUser{
			ID:          ch.UserID,
			Name:        ch.Username,
			DisplayName: ch.Username,
			Username:    ch.Username,
			Credentials: toWebAuthnCredentials(creds),
		}
		matchedCred, err = wa.FinishLogin(user, *ch.SessionData, clonedReq)
		if err != nil {
			return "", "", fmt.Errorf("指纹验证失败: %w", err)
		}
		matchedUsername = ch.Username
		credIDB64 := base64.RawURLEncoding.EncodeToString(matchedCred.ID)
		for _, c := range creds {
			if c.CredentialID == credIDB64 {
				matchedDevice = c.DeviceName
				break
			}
		}
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(matchedCred.ID)
	_ = s.UpdateCounter(normDomain, credIDB64, matchedCred.Authenticator.SignCount)
	s.deleteChallenge(sessionKey)

	if matchedUsername == "" {
		if matchedDevice != "" {
			matchedUsername = "passkey:" + matchedDevice
		} else {
			matchedUsername = "passkey"
		}
	}
	return matchedUsername, matchedDevice, nil
}
