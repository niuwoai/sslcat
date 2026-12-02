package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xurenlu/sslcat/internal/config"
	"github.com/xurenlu/sslcat/internal/mcp"
)

func TestSiteWritersUseConfigTransaction(t *testing.T) {
	deps, _, _ := newWritableDeps()
	initial := deps.Config
	var published atomic.Pointer[config.Config]
	published.Store(initial)
	var mu sync.Mutex
	failSave := true
	deps.EditConfig = func(edit func(*config.Config) error) error {
		mu.Lock()
		defer mu.Unlock()
		data, err := json.Marshal(published.Load())
		if err != nil {
			return err
		}
		var candidate config.Config
		if err := json.Unmarshal(data, &candidate); err != nil {
			return err
		}
		if err := edit(&candidate); err != nil {
			return err
		}
		if failSave {
			return errors.New("save failed")
		}
		published.Store(&candidate)
		return nil
	}
	reg := mcp.NewRegistry()
	if err := RegisterSiteWriters(reg, deps); err != nil {
		t.Fatal(err)
	}
	args := `{"domain":"new.example.com","backend":{"host":"127.0.0.1","port":8081}}`
	if result := callWriter(t, reg, "site_add", args, true); !result.IsError {
		t.Fatal("save failure was reported as a successful site add")
	}
	if len(published.Load().Proxy.Rules) != 1 || len(initial.Proxy.Rules) != 1 {
		t.Fatal("save failure changed the published config")
	}
	failSave = false
	tool, ok := reg.GetTool("site_add")
	if !ok {
		t.Fatal("site_add tool missing")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			args := fmt.Sprintf(`{"domain":"site-%d.example.com","backend":{"host":"127.0.0.1","port":8081}}`, i)
			result, err := tool.Handler(context.Background(), json.RawMessage(args), &mcp.CallContext{
				Scopes: []mcp.Scope{mcp.ScopeSiteWrite}, Confirmed: true,
			})
			if err != nil {
				errs <- err
			} else if result.IsError {
				errs <- fmt.Errorf("site add failed: %s", result.Content[0].Text)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(published.Load().Proxy.Rules) != 3 {
		t.Fatalf("concurrent site adds lost an update: got %d rules", len(published.Load().Proxy.Rules))
	}
	if len(initial.Proxy.Rules) != 1 {
		t.Fatal("published snapshot was modified in place")
	}
}

func TestProxyRouteWriterKeepsPublishedConfigOnSaveFailure(t *testing.T) {
	deps, _ := newProxyDeps()
	published := deps.Config
	deps.EditConfig = func(edit func(*config.Config) error) error {
		data, err := json.Marshal(published)
		if err != nil {
			return err
		}
		var candidate config.Config
		if err := json.Unmarshal(data, &candidate); err != nil {
			return err
		}
		if err := edit(&candidate); err != nil {
			return err
		}
		return errors.New("save failed")
	}
	reg := mcp.NewRegistry()
	if err := RegisterProxyTools(reg, deps); err != nil {
		t.Fatal(err)
	}
	args := `{"domain":"site.example.com","rule":{"name":"api-v2","prefixes":["/api/v2/"],"backends":[{"host":"10.0.0.11","port":8081}]}}`
	if result := callProxyTool(t, reg, "proxy_route_add", args, true); !result.IsError {
		t.Fatal("save failure was reported as a successful route add")
	}
	if len(published.Proxy.Rules[0].PathPrefixRules) != 1 {
		t.Fatal("save failure modified the published proxy route")
	}
}
