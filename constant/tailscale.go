package constant

import "context"

// TailscaleStatus is the desktop management view. Never include keys or peers.
type TailscaleStatus struct {
	State    string   `json:"state"`
	AuthURL  string   `json:"auth_url,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	DNSName  string   `json:"dns_name,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Tailnet  string   `json:"tailnet,omitempty"`
}

type TailscaleManager interface {
	TailscaleStatus(context.Context) (TailscaleStatus, error)
	TailscaleLogin(context.Context) (TailscaleStatus, error)
	TailscaleLogout(context.Context) error
	TailscaleDisconnect(context.Context) error
}
