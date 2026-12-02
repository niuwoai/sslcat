package web

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/xurenlu/sslcat/internal/config"
)

func TestGitDeployRoutesAreNotRegistered(t *testing.T) {
	const prefix = "/sslcat-panel"
	s := &Server{config: &config.Config{AdminPrefix: prefix}, mux: http.NewServeMux()}
	s.registerRuntimeDetectorRoute()
	s.setupFrontendRoutes()

	for _, path := range []string{
		prefix + "/api/git-server/apps",
		prefix + "/api/git-server/apps/demo/deploy",
		prefix + "/api/git-server/templates/deploy",
		prefix + "/api/internal/deploy-notification",
		prefix + "/git-server",
	} {
		_, pattern := s.mux.Handler(&http.Request{Method: http.MethodGet, URL: mustParseGitDeployRoute(t, path)})
		if pattern != "" {
			t.Errorf("Git deployment route %s remains registered as %s", path, pattern)
		}
	}
	_, pattern := s.mux.Handler(&http.Request{Method: http.MethodPost, URL: mustParseGitDeployRoute(t, prefix+"/api/runtime-detector/detect")})
	if pattern != prefix+"/api/runtime-detector/detect" {
		t.Errorf("runtime detector route missing: %q", pattern)
	}
}

func mustParseGitDeployRoute(t *testing.T, path string) *url.URL {
	t.Helper()
	u, err := url.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
