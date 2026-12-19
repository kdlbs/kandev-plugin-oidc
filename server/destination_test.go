package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAllowedProviderDestination(t *testing.T) {
	for _, value := range []string{
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
		"::ffff:93.184.216.34",
	} {
		address, err := netip.ParseAddr(value)
		require.NoError(t, err)
		require.True(t, allowedProviderDestination(address), "expected public destination allowed: %s", value)
	}
	for _, value := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
		"255.255.255.255", "::", "::1", "64:ff9b::1", "100::1", "2001::1",
		"2001:db8::1", "2002::1", "fc00::1", "fe80::1", "ff02::1",
		"::ffff:127.0.0.1", "fe80::1%eth0",
	} {
		address, err := netip.ParseAddr(value)
		require.NoError(t, err)
		require.False(t, allowedProviderDestination(address), "expected non-public destination denied: %s", value)
	}
}

func newTestPipeDial(t *testing.T, dialed *[]string, lookedUp *[]string) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	return func(_ context.Context, _ string, address string) (net.Conn, error) {
		*dialed = append(*dialed, address)
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
}

func TestDestinationPolicyDial(t *testing.T) {
	var dialed, lookedUp []string
	policy := defaultDestinationPolicy()
	policy.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookedUp = append(lookedUp, host)
		switch host {
		case "allowed.example":
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("93.184.216.34")}}, nil
		case "blocked.example":
			return []net.IPAddr{{IP: net.ParseIP("10.0.0.7")}, {IP: net.ParseIP("::1")}}, nil
		case "failure.example":
			return nil, errors.New("resolution failed")
		default:
			return nil, nil
		}
	}
	policy.dial = newTestPipeDial(t, &dialed, &lookedUp)

	conn, err := policy.dialContext(t.Context(), "tcp", "93.184.216.34:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, []string{"93.184.216.34:443"}, dialed)
	require.Empty(t, lookedUp)

	conn, err = policy.dialContext(t.Context(), "tcp", "allowed.example:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, []string{"93.184.216.34:443", "93.184.216.34:443"}, dialed)
	require.Equal(t, []string{"allowed.example"}, lookedUp)

	conn, err = policy.dialContext(t.Context(), "tcp", "[2606:2800:220:1:248:1893:25c8:1946]:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, "[2606:2800:220:1:248:1893:25c8:1946]:443", dialed[len(dialed)-1])

	before := len(dialed)
	for _, address := range []string{
		"blocked.example:443",
		"127.0.0.1:443",
		"10.0.0.7:443",
		"169.254.169.254:443",
		"[::1]:443",
		"failure.example:443",
		"empty.example:443",
		"missing-port",
	} {
		_, err := policy.dialContext(t.Context(), "tcp", address)
		require.Error(t, err, "expected denied destination %s", address)
	}
	require.Len(t, dialed, before)
}

func TestProviderClientEnforcesDestinationPolicyAcrossRequests(t *testing.T) {
	cases := []struct {
		name             string
		allowed          int32
		discovery        int32
		exchanges        int32
		keys             int32
		userinfo         int32
		finishSuccess    bool
		startUnavailable bool
	}{
		{name: "discovery denied", allowed: 0, startUnavailable: true},
		{name: "token denied", allowed: 1, discovery: 1},
		{name: "jwks denied", allowed: 2, discovery: 1, exchanges: 1},
		{name: "userinfo denied", allowed: 3, discovery: 1, exchanges: 1, keys: 1},
		{name: "all allowed", allowed: 4, discovery: 1, exchanges: 1, keys: 1, userinfo: 1, finishSuccess: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOIDCExchangeFixture(t)
			f.updateConfig(func(config *oidcConfig) { config.groupSource = groupSourceUserInfo })
			var attempts atomic.Int32
			policy := fixtureDestinationPolicy()
			baseAllow := policy.allow
			policy.allow = func(address netip.Addr) bool {
				if !baseAllow(address) {
					return false
				}
				return attempts.Add(1) <= tc.allowed
			}
			f.adapter = f.newAdapterWithPolicy(policy, true)
			req := f.startRequest()
			if tc.startUnavailable {
				resp := f.start(t, f.adapter, req)
				requireStartError(t, resp, codeUnavailable)
				require.Zero(t, f.discoveryCount.Load())
				require.Zero(t, f.tokenCount.Load())
				require.Zero(t, f.keysCount.Load())
				require.Zero(t, f.userinfoCount.Load())
				return
			}
			f.authorize(t, req)
			if tc.finishSuccess {
				success := f.validFinish(t, req)
				require.Equal(t, []string{"team"}, success.Groups.Values)
			} else {
				requireFinishRejected(t, f.finish(t, f.finishRequest(req)))
			}
			require.EqualValues(t, tc.discovery, f.discoveryCount.Load())
			require.EqualValues(t, tc.exchanges, f.tokenCount.Load())
			require.EqualValues(t, tc.keys, f.keysCount.Load())
			require.EqualValues(t, tc.userinfo, f.userinfoCount.Load())
		})
	}
}

func TestProviderClientAllowsApprovedPublicDestinationAcrossRequests(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	port := f.server.Listener.Addr().(*net.TCPAddr).Port
	issuer := fmt.Sprintf("https://example.com:%d", port)
	f.mu.Lock()
	f.issuer = issuer
	f.config.issuer = issuer
	f.config.groupSource = groupSourceUserInfo
	f.claims["iss"] = issuer
	f.mu.Unlock()

	policy := defaultDestinationPolicy()
	baseDial := policy.dial
	var mu sync.Mutex
	var dialed []string
	policy.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "example.com" {
			return nil, errProviderDestinationBlocked
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	policy.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		return baseDial(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
	}
	f.adapter = f.newAdapterWithPolicy(policy, false)

	req := f.startRequest()
	location := f.authorize(t, req)
	require.Equal(t, issuer+"/authorize", location.Scheme+"://"+location.Host+location.Path)
	success := f.validFinish(t, req)
	require.Equal(t, []string{"team"}, success.Groups.Values)
	require.EqualValues(t, 1, f.discoveryCount.Load())
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.EqualValues(t, 1, f.keysCount.Load())
	require.EqualValues(t, 1, f.userinfoCount.Load())
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, dialed)
	for _, address := range dialed {
		require.True(t, strings.HasPrefix(address, "93.184.216.34:"), "dialed %s", address)
	}
}

func TestProductionProviderClientBlocksPrivateDestinationAndProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy must not be used", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)

	f := newOIDCExchangeFixture(t)
	production := newOIDCAdapter(nil)
	production.loadConfig = func(context.Context) (oidcConfig, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.config, nil
	}
	limited, ok := production.client.Transport.(*responseLimitTransport)
	require.True(t, ok)
	base, ok := limited.base.(*http.Transport)
	require.True(t, ok)
	require.Nil(t, base.Proxy)
	require.NotNil(t, base.DialContext)

	resp, err := production.StartAuthV2(t.Context(), f.startRequest())
	require.NoError(t, err)
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	require.Zero(t, proxyHits.Load())
}
