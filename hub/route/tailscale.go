package route

import (
	"context"
	"time"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

// Mounted behind the controller's existing authentication and proxy lookup.
func manageTailscale(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	manager, ok := outbound.TailscaleManagerFor(proxy.Adapter())
	if !ok {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("This proxy does not support Tailscale management"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var status C.TailscaleStatus
	var err error
	switch r.Method {
	case http.MethodPost:
		status, err = manager.TailscaleLogin(ctx)
	case http.MethodDelete:
		err = manager.TailscaleLogout(ctx)
	case http.MethodPatch:
		err = manager.TailscaleDisconnect(ctx)
	default:
		status, err = manager.TailscaleStatus(ctx)
	}
	if err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		render.JSON(w, r, newError("Tailscale operation failed; retry after checking the core connection"))
		return
	}
	if r.Method == http.MethodDelete || r.Method == http.MethodPatch {
		render.NoContent(w, r)
		return
	}
	render.JSON(w, r, status)
}
