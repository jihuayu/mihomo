//go:build with_gvisor && !no_tailscale

package route

import (
	"context"
	"encoding/json"
	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestTailscaleParsedProxySupportsManagementWithoutStarting(t *testing.T) {
	proxy, err := adapter.ParseProxy(map[string]any{"name": "test-tailscale", "type": "tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, proxy))
	response := httptest.NewRecorder()
	manageTailscale(response, req)
	if response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body.String())
	}
	var status C.TailscaleStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.State != "NotStarted" || status.AuthURL != "" {
		t.Fatal("GET unexpectedly started login")
	}
}
