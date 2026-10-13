//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tailscale/ipn"
)

var _ C.TailscaleManager = (*Tailscale)(nil)

func (t *Tailscale) TailscaleStatus(ctx context.Context) (C.TailscaleStatus, error) {
	if !t.managementReady.Load() {
		return C.TailscaleStatus{State: "NotStarted"}, nil
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return C.TailscaleStatus{}, err
	}
	s, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return C.TailscaleStatus{}, err
	}
	out := C.TailscaleStatus{State: s.BackendState, AuthURL: s.AuthURL}
	if s.Self != nil {
		out.Hostname = s.Self.HostName
		out.DNSName = strings.TrimSuffix(s.Self.DNSName, ".")
	}
	for _, ip := range s.TailscaleIPs {
		out.IPs = append(out.IPs, ip.String())
	}
	if s.CurrentTailnet != nil {
		out.Tailnet = s.CurrentTailnet.Name
	}
	if out.State == "Running" {
		out.AuthURL = ""
	}
	return out, nil
}

func (t *Tailscale) TailscaleLogin(ctx context.Context) (C.TailscaleStatus, error) {
	if err := t.ensureStarted(ctx); err != nil {
		return C.TailscaleStatus{}, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return C.TailscaleStatus{}, err
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true}); err != nil {
		return C.TailscaleStatus{}, err
	}
	s, err := t.TailscaleStatus(ctx)
	if err != nil || s.State == "Running" || s.AuthURL != "" {
		return s, err
	}
	if err := lc.StartLoginInteractive(ctx); err != nil {
		return C.TailscaleStatus{}, err
	}
	return t.TailscaleStatus(ctx)
}

// Disconnect stops the node immediately while retaining its persisted identity.
func (t *Tailscale) TailscaleDisconnect(ctx context.Context) error {
	if !t.managementReady.Load() {
		return nil
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true})
	return err
}

func (t *Tailscale) TailscaleLogout(ctx context.Context) error {
	if !t.managementReady.Load() {
		return nil
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	return lc.Logout(ctx)
}
