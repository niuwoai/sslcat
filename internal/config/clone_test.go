package config

import (
	"testing"
	"time"
)

// 构造一份把每种可变字段都填上的配置，用来验证深拷贝不共享底层数据。
func populatedConfig() *Config {
	c := getDefaultConfig()
	c.ConfigFile = "/etc/sslcat/sslcat.conf"
	c.AdminPrefix = "/sslcat-admin"
	c.SSL.Domains = []string{"a.example", "b.example"}
	c.SSL.DNSProviders = []DNSProvider{{Name: "cf", Type: "cloudflare"}}
	c.SSL.AutoRenew = BoolPtr(false)
	c.SSL.SessionResumption = &SessionResumptionConfig{Enabled: true, Mode: "both"}
	c.Proxy.Rules = []ProxyRule{{
		Domain:          "a.example",
		Target:          "127.0.0.1:8080",
		ResponseHeaders: map[string]string{"X-Frame": "DENY"},
	}}
	c.Security.IPWhitelist = []string{"10.0.0.0/8"}
	c.Security.BlockDuration = 5 * time.Minute
	c.StaticSites = []StaticSite{{Domain: "static.example", Root: "/var/www"}}
	c.PHPSites = []PHPSite{{Domain: "php.example", Root: "/var/www/php"}}
	return c
}

func TestCloneNil(t *testing.T) {
	var c *Config
	out, err := c.Clone()
	if err != nil {
		t.Fatalf("nil 配置克隆应成功: %v", err)
	}
	if out != nil {
		t.Fatalf("nil 配置克隆应返回 nil，得到 %#v", out)
	}
}

func TestCloneDoesNotShareMutableData(t *testing.T) {
	original := populatedConfig()

	copied, err := original.Clone()
	if err != nil {
		t.Fatalf("克隆失败: %v", err)
	}

	// 值与隐藏字段都应保留。
	if copied.ConfigFile != original.ConfigFile {
		t.Errorf("ConfigFile 未保留: %q", copied.ConfigFile)
	}
	if copied.Security.BlockDuration != 5*time.Minute {
		t.Errorf("BlockDuration 未保留: %v", copied.Security.BlockDuration)
	}
	if copied.SSL.IsAutoRenewEnabled() {
		t.Errorf("AutoRenew=false 被克隆成了开启")
	}

	// 改副本的切片、map、指针和嵌套结构，原对象必须保持原样。
	copied.SSL.Domains[0] = "changed.example"
	copied.SSL.Domains = append(copied.SSL.Domains, "extra.example")
	copied.SSL.DNSProviders[0].Name = "changed"
	*copied.SSL.AutoRenew = true
	copied.SSL.SessionResumption.Mode = "ticket"
	copied.Proxy.Rules[0].ResponseHeaders["X-Frame"] = "ALLOW"
	copied.Proxy.Rules[0].ResponseHeaders["X-New"] = "1"
	copied.Security.IPWhitelist[0] = "192.168.0.0/16"
	copied.StaticSites[0].Root = "/tmp"
	copied.PHPSites = append(copied.PHPSites, PHPSite{Domain: "more.example"})

	if original.SSL.Domains[0] != "a.example" || len(original.SSL.Domains) != 2 {
		t.Errorf("克隆修改了原配置的域名切片: %#v", original.SSL.Domains)
	}
	if original.SSL.DNSProviders[0].Name != "cf" {
		t.Errorf("克隆修改了原配置的 DNS 提供商: %#v", original.SSL.DNSProviders)
	}
	if original.SSL.IsAutoRenewEnabled() {
		t.Errorf("克隆通过指针修改了原配置的 AutoRenew")
	}
	if original.SSL.SessionResumption.Mode != "both" {
		t.Errorf("克隆通过指针修改了原配置的 SessionResumption")
	}
	if got := original.Proxy.Rules[0].ResponseHeaders; got["X-Frame"] != "DENY" || got["X-New"] != "" {
		t.Errorf("克隆修改了原配置的响应头 map: %#v", got)
	}
	if original.Security.IPWhitelist[0] != "10.0.0.0/8" {
		t.Errorf("克隆修改了原配置的白名单: %#v", original.Security.IPWhitelist)
	}
	if original.StaticSites[0].Root != "/var/www" {
		t.Errorf("克隆修改了原配置的静态站点: %#v", original.StaticSites)
	}
	if len(original.PHPSites) != 1 {
		t.Errorf("克隆修改了原配置的 PHP 站点: %#v", original.PHPSites)
	}
}

func TestClonePreservesNilCollections(t *testing.T) {
	original := getDefaultConfig()
	original.SSL.Domains = nil
	original.SSL.AutoRenew = nil

	copied, err := original.Clone()
	if err != nil {
		t.Fatalf("克隆失败: %v", err)
	}
	if copied.SSL.Domains != nil {
		t.Errorf("nil 切片被克隆成了非 nil: %#v", copied.SSL.Domains)
	}
	if copied.SSL.AutoRenew != nil {
		t.Errorf("nil 指针被克隆成了非 nil")
	}
}
