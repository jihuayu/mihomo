//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tailscale/net/tsaddr"
	"github.com/metacubex/tailscale/types/nettype"
)

const (
	inboundUDPIdleTimeout    = 2 * time.Minute
	inboundUDPDNSIdleTimeout = 30 * time.Second
	inboundUDPBufferSize     = 65535
)

var (
	ipv4Loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	ipv6Loopback = netip.IPv6Loopback()
)

type inboundUDPSessionKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

type inboundUDPSession struct {
	cancel  context.CancelFunc
	client  net.PacketConn
	backend net.PacketConn
}

func (s *inboundUDPSession) close() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.client != nil {
		_ = s.client.Close()
	}
	if s.backend != nil {
		_ = s.backend.Close()
	}
}

func prepareTailscaleInbound(option *TailscaleOption) (netip.Addr, map[uint16]struct{}, []netip.Prefix, error) {
	target, err := parseInboundTarget(option.InboundTarget)
	if err != nil {
		return netip.Addr{}, nil, nil, err
	}
	ports, err := parseInboundPorts(option.InboundPorts)
	if err != nil {
		return netip.Addr{}, nil, nil, err
	}
	routes, err := parseAdvertiseRoutes(option.AdvertiseRoutes)
	if err != nil {
		return netip.Addr{}, nil, nil, err
	}
	return target, ports, routes, nil
}

func parseInboundTarget(raw string) (netip.Addr, error) {
	if raw == "" {
		return ipv4Loopback, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid inbound-target %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("invalid inbound-target %q", raw)
	}
	return addr, nil
}

func parseInboundPorts(ports []int) (map[uint16]struct{}, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	set := make(map[uint16]struct{}, len(ports))
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("invalid inbound-ports value %d", port)
		}
		set[uint16(port)] = struct{}{}
	}
	return set, nil
}

func parseAdvertiseRoutes(routes []string) ([]netip.Prefix, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	parsed := make([]netip.Prefix, 0, len(routes))
	seen := make(map[netip.Prefix]struct{}, len(routes))
	for _, route := range routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return nil, fmt.Errorf("invalid advertise-routes CIDR %q: %w", route, err)
		}
		prefix = prefix.Masked()
		if _, ok := seen[prefix]; ok {
			continue
		}
		seen[prefix] = struct{}{}
		parsed = append(parsed, prefix)
	}
	return parsed, nil
}

func inboundPortAllowed(port uint16, ports map[uint16]struct{}) bool {
	if port == 0 {
		return false
	}
	if len(ports) == 0 {
		return true
	}
	_, ok := ports[port]
	return ok
}

func inboundLoopbackTarget(configured netip.Addr, dst netip.Addr) netip.Addr {
	if !configured.IsLoopback() {
		return configured
	}
	if dst.Is6() && !dst.Is4In6() {
		return ipv6Loopback
	}
	return ipv4Loopback
}

func lookupInboundTarget(dst netip.AddrPort, nodeV4, nodeV6 netip.Addr, allowInbound bool, inboundTarget netip.Addr, ports map[uint16]struct{}, advertised []netip.Prefix) (netip.AddrPort, bool) {
	if !inboundPortAllowed(dst.Port(), ports) {
		return netip.AddrPort{}, false
	}

	dstAddr := tsaddr.UnmapVia(dst.Addr().Unmap())
	if allowInbound && ((nodeV4.IsValid() && dstAddr == nodeV4) || (nodeV6.IsValid() && dstAddr == nodeV6)) {
		return netip.AddrPortFrom(inboundLoopbackTarget(inboundTarget, dstAddr), dst.Port()), true
	}
	for _, prefix := range advertised {
		if prefix.Contains(dstAddr) {
			return netip.AddrPortFrom(dstAddr, dst.Port()), true
		}
	}
	return netip.AddrPort{}, false
}

func (t *Tailscale) inboundEnabled() bool {
	return t.option.AllowInbound || len(t.advertiseRoutes) > 0
}

func (t *Tailscale) lookupInboundTarget(dst netip.AddrPort) (netip.AddrPort, bool) {
	var nodeV4, nodeV6 netip.Addr
	if t.server != nil {
		nodeV4, nodeV6 = t.server.TailscaleIPs()
	}
	return lookupInboundTarget(dst, nodeV4, nodeV6, t.option.AllowInbound, t.inboundTarget, t.inboundPorts, t.advertiseRoutes)
}

func (t *Tailscale) registerInbound() {
	if !t.inboundEnabled() || t.server == nil {
		return
	}
	if t.unregisterTCP != nil || t.unregisterUDP != nil {
		return
	}
	t.unregisterTCP = t.server.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
		target, ok := t.lookupInboundTarget(dst)
		if !ok {
			return nil, false
		}
		return func(conn net.Conn) {
			t.handleInboundTCP(conn, src, dst, target)
		}, true
	})
	t.unregisterUDP = t.server.RegisterFallbackUDPHandler(func(src, dst netip.AddrPort) (handler func(nettype.ConnPacketConn), intercept bool) {
		target, ok := t.lookupInboundTarget(dst)
		if !ok {
			return nil, false
		}
		return func(conn nettype.ConnPacketConn) {
			t.handleInboundUDP(conn, src, dst, target)
		}, true
	})
	log.Infoln("[Tailscale](%s) inbound enabled, target=%s ports=%v advertise-routes=%v", t.Name(), t.inboundTarget, formatInboundPorts(t.inboundPorts), t.advertiseRoutes)
}

func formatInboundPorts(ports map[uint16]struct{}) string {
	if len(ports) == 0 {
		return "all"
	}
	list := make([]int, 0, len(ports))
	for port := range ports {
		list = append(list, int(port))
	}
	sort.Ints(list)
	return fmt.Sprint(list)
}

func (t *Tailscale) closeInbound() {
	if t.unregisterTCP != nil {
		t.unregisterTCP()
		t.unregisterTCP = nil
	}
	if t.unregisterUDP != nil {
		t.unregisterUDP()
		t.unregisterUDP = nil
	}

	t.udpMu.Lock()
	sessions := t.udpSessions
	t.udpSessions = nil
	t.udpMu.Unlock()
	for _, session := range sessions {
		session.close()
	}
}

func (t *Tailscale) handleInboundTCP(conn net.Conn, src, dst, target netip.AddrPort) {
	defer conn.Close()
	if t.ctx.Err() != nil {
		return
	}

	d := dialer.NewDialer(t.DialOptions()...)
	dialCtx, cancel := context.WithTimeout(t.ctx, dialer.DefaultTCPTimeout)
	backend, err := d.DialContext(dialCtx, "tcp", target.String())
	cancel()
	if err != nil {
		log.Warnln("[Tailscale](%s) inbound TCP %s -> %s (via %s) dial failed: %v", t.Name(), src, dst, target, err)
		return
	}

	log.Infoln("[Tailscale](%s) inbound TCP %s -> %s (via %s)", t.Name(), src, dst, target)
	_ = N.RelayContext(t.ctx, conn, backend)
}

func (t *Tailscale) handleInboundUDP(client nettype.ConnPacketConn, src, dst, target netip.AddrPort) {
	defer client.Close()
	if t.ctx.Err() != nil {
		return
	}

	backend, err := t.dialInboundUDP(src, target)
	if err != nil {
		log.Warnln("[Tailscale](%s) inbound UDP %s -> %s (via %s) listen failed: %v", t.Name(), src, dst, target, err)
		return
	}
	defer backend.Close()

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()

	key := inboundUDPSessionKey{src: src, dst: dst}
	session := &inboundUDPSession{cancel: cancel, client: client, backend: backend}
	t.trackUDPSession(key, session)
	defer t.untrackUDPSession(key, session)

	idle := inboundUDPIdleTimeout
	if dst.Port() == 53 {
		idle = inboundUDPDNSIdleTimeout
	}
	timer := time.AfterFunc(idle, func() {
		log.Debugln("[Tailscale](%s) inbound UDP session %s -> %s timed out", t.Name(), src, target)
		session.close()
	})
	defer timer.Stop()
	extend := func() { timer.Reset(idle) }

	log.Infoln("[Tailscale](%s) inbound UDP %s -> %s (via %s)", t.Name(), src, dst, target)
	relayUDPPacketConn(ctx, session.close, client, net.UDPAddrFromAddrPort(src), backend, net.UDPAddrFromAddrPort(target), extend)
}

func (t *Tailscale) dialInboundUDP(src, target netip.AddrPort) (net.PacketConn, error) {
	d := dialer.NewDialer(append(t.DialOptions(), dialer.WithAddrReuse(true))...)
	listenIP := udpListenIP(target.Addr())
	network := "udp"
	if target.Addr().Is6() {
		network = "udp6"
	} else if target.Addr().Is4() {
		network = "udp4"
	}

	listenAddr := net.JoinHostPort(listenIP.String(), strconv.Itoa(int(src.Port())))
	pc, err := d.ListenPacket(t.ctx, network, listenAddr, target)
	if err == nil {
		return pc, nil
	}
	listenAddr = net.JoinHostPort(listenIP.String(), "0")
	return d.ListenPacket(t.ctx, network, listenAddr, target)
}

func udpListenIP(target netip.Addr) netip.Addr {
	if target.IsLoopback() {
		return target
	}
	if target.Is6() {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

func (t *Tailscale) trackUDPSession(key inboundUDPSessionKey, session *inboundUDPSession) {
	t.udpMu.Lock()
	defer t.udpMu.Unlock()
	if t.udpSessions == nil {
		t.udpSessions = make(map[inboundUDPSessionKey]*inboundUDPSession)
	}
	if old, ok := t.udpSessions[key]; ok {
		old.close()
	}
	t.udpSessions[key] = session
}

func (t *Tailscale) untrackUDPSession(key inboundUDPSessionKey, session *inboundUDPSession) {
	t.udpMu.Lock()
	defer t.udpMu.Unlock()
	if current, ok := t.udpSessions[key]; ok && current == session {
		delete(t.udpSessions, key)
	}
}

func relayUDPPacketConn(ctx context.Context, cancel context.CancelFunc, client net.PacketConn, clientAddr net.Addr, backend net.PacketConn, backendAddr net.Addr, extend func()) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyUDPPackets(ctx, cancel, backend, backendAddr, client, extend)
	}()
	go func() {
		defer wg.Done()
		copyUDPPackets(ctx, cancel, client, clientAddr, backend, extend)
	}()
	wg.Wait()
}

func copyUDPPackets(ctx context.Context, cancel context.CancelFunc, dst net.PacketConn, dstAddr net.Addr, src net.PacketConn, extend func()) {
	defer cancel()
	buf := pool.Get(inboundUDPBufferSize)
	defer pool.Put(buf)

	for {
		n, _, err := src.ReadFrom(buf)
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if _, err = dst.WriteTo(buf[:n], dstAddr); err != nil {
			return
		}
		if extend != nil {
			extend()
		}
	}
}
