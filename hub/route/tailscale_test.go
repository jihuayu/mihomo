package route

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	C "github.com/metacubex/mihomo/constant"
)

type managedProxy struct {
	C.Proxy
	adapter C.ProxyAdapter
}

func (p managedProxy) Adapter() C.ProxyAdapter { return p.adapter }

type fakeTailscale struct {
	C.ProxyAdapter
	method  string
	failure bool
}

func (f *fakeTailscale) TailscaleStatus(context.Context) (C.TailscaleStatus, error) {
	f.method = "status"
	if f.failure {
		return C.TailscaleStatus{}, errors.New("private token must not be returned")
	}
	return C.TailscaleStatus{State: "Running", Hostname: "test-node"}, nil
}
func (f *fakeTailscale) TailscaleLogin(context.Context) (C.TailscaleStatus, error) {
	f.method = "login"
	return C.TailscaleStatus{State: "NeedsLogin", AuthURL: "https://login.tailscale.com/a/test"}, nil
}
func (f *fakeTailscale) TailscaleLogout(context.Context) error { f.method = "logout"; return nil }
func (f *fakeTailscale) TailscaleDisconnect(context.Context) error {
	f.method = "disconnect"
	return nil
}

func TestTailscaleManagement(t *testing.T) {
	for _, tc := range []struct {
		method, operation string
		code              int
	}{
		{http.MethodGet, "status", http.StatusOK},
		{http.MethodPost, "login", http.StatusOK},
		{http.MethodDelete, "logout", http.StatusNoContent},
		{http.MethodPatch, "disconnect", http.StatusNoContent},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			adapter := &fakeTailscale{}
			req := httptest.NewRequest(tc.method, "/", nil)
			req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, managedProxy{adapter: adapter}))
			response := httptest.NewRecorder()
			manageTailscale(response, req)
			if response.Code != tc.code || adapter.method != tc.operation {
				t.Fatalf("%d %s", response.Code, adapter.method)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("auth response must not be cached")
			}
			if tc.method == http.MethodGet {
				var status C.TailscaleStatus
				if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil || status.State != "Running" {
					t.Fatal("invalid status response")
				}
			}
		})
	}
}

func TestTailscaleManagementRedactsErrors(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, managedProxy{adapter: &fakeTailscale{failure: true}}))
	response := httptest.NewRecorder()
	manageTailscale(response, req)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatal(response.Code)
	}
	var payload map[string]string
	_ = json.Unmarshal(response.Body.Bytes(), &payload)
	if payload["message"] != "Tailscale operation failed; retry after checking the core connection" {
		t.Fatal("unexpected error response")
	}
}
