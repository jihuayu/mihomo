//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseInboundOptions(t *testing.T) {
	t.Parallel()

	target, err := parseInboundTarget("")
	require.NoError(t, err)
	assert.Equal(t, ipv4Loopback, target)

	target, err = parseInboundTarget("::1")
	require.NoError(t, err)
	assert.Equal(t, ipv6Loopback, target)

	_, err = parseInboundTarget("0.0.0.0")
	assert.Error(t, err)
	_, err = parseInboundTarget("not-an-ip")
	assert.Error(t, err)

	ports, err := parseInboundPorts([]int{22, 3389, 22})
	require.NoError(t, err)
	assert.True(t, inboundPortAllowed(22, ports))
	assert.True(t, inboundPortAllowed(3389, ports))
	assert.False(t, inboundPortAllowed(80, ports))
	assert.False(t, inboundPortAllowed(0, ports))

	_, err = parseInboundPorts([]int{0})
	assert.Error(t, err)
	_, err = parseInboundPorts([]int{65536})
	assert.Error(t, err)

	assert.True(t, inboundPortAllowed(22, nil))
	assert.False(t, inboundPortAllowed(0, nil))

	routes, err := parseAdvertiseRoutes([]string{"192.168.1.0/24", "192.168.1.10/24", "10.0.0.0/8"})
	require.NoError(t, err)
	require.Len(t, routes, 2)
	assert.Equal(t, netip.MustParsePrefix("192.168.1.0/24"), routes[0])
	assert.Equal(t, netip.MustParsePrefix("10.0.0.0/8"), routes[1])

	_, err = parseAdvertiseRoutes([]string{"not-a-cidr"})
	assert.Error(t, err)
}

func TestLookupInboundTarget(t *testing.T) {
	t.Parallel()

	nodeV4 := netip.MustParseAddr("100.64.0.1")
	nodeV6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	ports, err := parseInboundPorts([]int{22, 443})
	require.NoError(t, err)
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}

	t.Run("node ipv4 to loopback", func(t *testing.T) {
		got, ok := lookupInboundTarget(
			netip.AddrPortFrom(nodeV4, 22),
			nodeV4, nodeV6, true, ipv4Loopback, ports, nil,
		)
		require.True(t, ok)
		assert.Equal(t, netip.AddrPortFrom(ipv4Loopback, 22), got)
	})

	t.Run("node ipv6 rewrites loopback", func(t *testing.T) {
		got, ok := lookupInboundTarget(
			netip.AddrPortFrom(nodeV6, 443),
			nodeV4, nodeV6, true, ipv4Loopback, ports, nil,
		)
		require.True(t, ok)
		assert.Equal(t, netip.AddrPortFrom(ipv6Loopback, 443), got)
	})

	t.Run("port whitelist", func(t *testing.T) {
		_, ok := lookupInboundTarget(
			netip.AddrPortFrom(nodeV4, 80),
			nodeV4, nodeV6, true, ipv4Loopback, ports, nil,
		)
		assert.False(t, ok)
	})

	t.Run("disabled inbound ignores node ip", func(t *testing.T) {
		_, ok := lookupInboundTarget(
			netip.AddrPortFrom(nodeV4, 22),
			nodeV4, nodeV6, false, ipv4Loopback, nil, nil,
		)
		assert.False(t, ok)
	})

	t.Run("advertise routes forward original dest", func(t *testing.T) {
		dst := netip.MustParseAddrPort("192.168.1.20:3389")
		got, ok := lookupInboundTarget(dst, nodeV4, nodeV6, false, ipv4Loopback, nil, routes)
		require.True(t, ok)
		assert.Equal(t, dst, got)
	})

	t.Run("foreign dest rejected", func(t *testing.T) {
		_, ok := lookupInboundTarget(
			netip.MustParseAddrPort("1.1.1.1:22"),
			nodeV4, nodeV6, true, ipv4Loopback, nil, routes,
		)
		assert.False(t, ok)
	})

	t.Run("zero node ip does not match", func(t *testing.T) {
		_, ok := lookupInboundTarget(
			netip.AddrPortFrom(netip.Addr{}, 22),
			netip.Addr{}, netip.Addr{}, true, ipv4Loopback, nil, nil,
		)
		assert.False(t, ok)
	})
}

func TestTailscaleOptionDecoderInbound(t *testing.T) {
	t.Parallel()

	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	option := &TailscaleOption{}
	err := decoder.Decode(map[string]any{
		"name":             "ts",
		"allow-inbound":    true,
		"inbound-target":   "127.0.0.1",
		"inbound-ports":    []any{22, 3389},
		"advertise-routes": []any{"192.168.1.0/24", "10.0.0.0/8"},
	}, option)
	require.NoError(t, err)
	assert.True(t, option.AllowInbound)
	assert.Equal(t, "127.0.0.1", option.InboundTarget)
	assert.Equal(t, []int{22, 3389}, option.InboundPorts)
	assert.Equal(t, []string{"192.168.1.0/24", "10.0.0.0/8"}, option.AdvertiseRoutes)

	target, ports, routes, err := prepareTailscaleInbound(option)
	require.NoError(t, err)
	assert.Equal(t, ipv4Loopback, target)
	assert.True(t, inboundPortAllowed(22, ports))
	assert.True(t, inboundPortAllowed(3389, ports))
	require.Len(t, routes, 2)
}

func TestBuildTailscaleMaskedPrefsAdvertiseRoutes(t *testing.T) {
	t.Parallel()

	mp, err := buildTailscaleMaskedPrefs(TailscaleOption{
		AdvertiseRoutes: []string{"192.168.8.0/24"},
	})
	require.NoError(t, err)
	require.NotNil(t, mp)
	assert.True(t, mp.AdvertiseRoutesSet)
	require.Len(t, mp.AdvertiseRoutes, 1)
	assert.Equal(t, netip.MustParsePrefix("192.168.8.0/24"), mp.AdvertiseRoutes[0])
}

func TestInboundTCPRelay(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ts := &Tailscale{
		Base: NewBase(BaseOption{Name: "ts-inbound"}),
		ctx:  ctx,
	}

	left, right := net.Pipe()
	defer right.Close()

	target, err := netip.ParseAddrPort(ln.Addr().String())
	require.NoError(t, err)
	src := netip.MustParseAddrPort("100.64.0.2:12345")
	dst := netip.MustParseAddrPort("100.64.0.1:22")

	done := make(chan struct{})
	go func() {
		ts.handleInboundTCP(left, src, dst, target)
		close(done)
	}()

	payload := []byte("hello-inbound")
	_, err = right.Write(payload)
	require.NoError(t, err)

	buf := make([]byte, len(payload))
	require.NoError(t, right.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = io.ReadFull(right, buf)
	require.NoError(t, err)
	assert.Equal(t, payload, buf)

	_ = right.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("inbound TCP relay did not exit")
	}
}

func TestRelayUDPPacketConn(t *testing.T) {
	t.Parallel()

	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer peer.Close()

	tailnet, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tailnet.Close()

	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()

	service, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer service.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		relayUDPPacketConn(ctx, cancel, tailnet, peer.LocalAddr(), backend, service.LocalAddr(), nil)
		close(done)
	}()

	payload := []byte("udp-inbound")
	_, err = peer.WriteTo(payload, tailnet.LocalAddr())
	require.NoError(t, err)

	buf := make([]byte, 64)
	require.NoError(t, service.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, from, err := service.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, payload, buf[:n])

	reply := []byte("udp-reply")
	_, err = service.WriteTo(reply, from)
	require.NoError(t, err)

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, _, err = peer.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, reply, buf[:n])

	cancel()
	_ = tailnet.Close()
	_ = backend.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("udp relay did not exit")
	}
}

func TestInboundUDPSessionTimeout(t *testing.T) {
	t.Parallel()

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer client.Close()
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	session := &inboundUDPSession{cancel: cancel, client: client, backend: backend}

	timer := time.AfterFunc(50*time.Millisecond, session.close)
	defer timer.Stop()

	done := make(chan struct{})
	go func() {
		relayUDPPacketConn(ctx, session.close, client, backend.LocalAddr(), backend, client.LocalAddr(), nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("udp session was not recycled after idle timeout")
	}
}
