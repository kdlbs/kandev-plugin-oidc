package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kdlbs/kandev/pluginsdk"
)

const (
	attemptLifetime          = 5 * time.Minute
	discoveryTTL             = time.Minute
	maxAttempts              = 1024
	networkTimeout           = 10 * time.Second
	maxProviderResponseBytes = 1 << 20
	maxOpaqueBytes           = 4096
	maxGroupClaimBytes       = 256

	codeUnavailable  = "unavailable"
	codeExpired      = "expired"
	codeInvalidToken = "invalid_token"

	groupSourceIDToken  = "id_token"
	groupSourceUserInfo = "userinfo"
)

var (
	errUnavailable                = errors.New("OIDC configuration or discovery unavailable")
	errProviderResponseLarge      = errors.New("OIDC provider response too large")
	errProviderDestinationBlocked = errors.New("OIDC provider destination blocked")
)

var publicProviderIPv6Range = netip.MustParsePrefix("2000::/3")

// Globally reachable special-purpose allocations from the IANA registries.
var globallyRoutableProviderSpecialRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.9/32"),
	netip.MustParsePrefix("192.0.0.10/32"),
	netip.MustParsePrefix("2001:1::1/128"),
	netip.MustParsePrefix("2001:1::2/128"),
	netip.MustParsePrefix("2001:1::3/128"),
	netip.MustParsePrefix("2001:3::/32"),
	netip.MustParsePrefix("2001:4:112::/48"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:30::/28"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
}

var blockedProviderDestinationRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// destinationPolicy validates every provider connection at dial time against
// resolved addresses so redirects, proxies and DNS answers cannot pivot the
// adapter into loopback, private, link-local or reserved networks.
type destinationPolicy struct {
	allow  func(netip.Addr) bool
	lookup func(context.Context, string) ([]net.IPAddr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
}

func defaultDestinationPolicy() destinationPolicy {
	dialer := &net.Dialer{Timeout: networkTimeout, KeepAlive: 30 * time.Second}
	return destinationPolicy{
		allow:  allowedProviderDestination,
		lookup: net.DefaultResolver.LookupIPAddr,
		dial:   dialer.DialContext,
	}
}

func allowedProviderDestination(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() ||
		address.IsPrivate() ||
		address.IsLoopback() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsInterfaceLocalMulticast() ||
		address.IsMulticast() ||
		address.IsUnspecified() {
		return false
	}
	for _, prefix := range globallyRoutableProviderSpecialRanges {
		if prefix.Contains(address) {
			return true
		}
	}
	if address.Is6() && !publicProviderIPv6Range.Contains(address) {
		return false
	}
	for _, prefix := range blockedProviderDestinationRanges {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

type dialDeadlineKey struct{}

func effectiveDialDeadline(ctx context.Context) (time.Time, bool) {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline, true
	}
	deadline, ok := ctx.Value(dialDeadlineKey{}).(time.Time)
	return deadline, ok && !deadline.IsZero()
}

func nextDialAttemptContext(
	ctx context.Context, deadline time.Time, hasDeadline bool, remaining int,
) (context.Context, context.CancelFunc) {
	if remaining <= 1 {
		if hasDeadline {
			return context.WithDeadline(ctx, deadline)
		}
		return ctx, func() {}
	}
	var budget time.Duration
	if hasDeadline {
		left := time.Until(deadline)
		if left <= 0 {
			return context.WithDeadline(ctx, deadline)
		}
		budget = left / time.Duration(remaining)
	} else {
		budget = networkTimeout / time.Duration(remaining)
	}
	if budget <= 0 {
		budget = time.Millisecond
	}
	return context.WithTimeout(ctx, budget)
}

func (p destinationPolicy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return nil, errProviderDestinationBlocked
	}
	var candidates []net.IPAddr
	if parsed := net.ParseIP(host); parsed != nil {
		candidates = []net.IPAddr{{IP: parsed}}
	} else {
		if p.lookup == nil {
			return nil, errProviderDestinationBlocked
		}
		resolved, lookupErr := p.lookup(ctx, host)
		if lookupErr != nil || len(resolved) == 0 {
			return nil, errProviderDestinationBlocked
		}
		candidates = resolved
	}
	approved := make([]netip.Addr, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Zone != "" {
			continue
		}
		ip, ok := netip.AddrFromSlice(candidate.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if p.allow == nil || !p.allow(ip) {
			continue
		}
		approved = append(approved, ip)
	}
	if len(approved) == 0 {
		return nil, errProviderDestinationBlocked
	}
	if p.dial == nil {
		return nil, errProviderDestinationBlocked
	}
	deadline, hasDeadline := effectiveDialDeadline(ctx)
	var lastErr error
	for index, ip := range approved {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if hasDeadline && !time.Now().Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		attemptCtx, cancel := nextDialAttemptContext(
			ctx, deadline, hasDeadline, len(approved)-index,
		)
		connection, dialErr := p.dial(
			attemptCtx,
			network,
			net.JoinHostPort(ip.String(), port),
		)
		cancel()
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasDeadline && !time.Now().Before(deadline) {
		return nil, context.DeadlineExceeded
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errProviderDestinationBlocked
}

func withDialDeadline(ctx context.Context) context.Context {
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithValue(ctx, dialDeadlineKey{}, deadline)
	}
	return ctx
}

type oidcAdapter struct {
	pluginsdk.UnimplementedPlugin
	loadConfig func(context.Context) (oidcConfig, error)
	client     *http.Client
	attempts   attemptStore
	cacheMu    sync.Mutex
	cached     discovery
	now        func() time.Time
}

type oidcConfig struct {
	issuer            string
	clientID          string
	clientSecret      string
	extraScopes       string
	groupSource       string
	coverageConfirmed bool
}

func newOIDCAdapter(client *http.Client) *oidcAdapter {
	return newOIDCAdapterWithPolicy(client, defaultDestinationPolicy())
}

func newOIDCAdapterWithPolicy(client *http.Client, policy destinationPolicy) *oidcAdapter {
	p := &oidcAdapter{client: boundedHTTPClientWithPolicy(client, policy), now: time.Now}
	p.attempts.limit = maxAttempts
	p.attempts.entries = make(map[string]authAttempt)
	p.loadConfig = p.hostConfig
	return p
}

func (p *oidcAdapter) currentTime() time.Time {
	if p.now == nil {
		return time.Now()
	}
	return p.now()
}

func (p *oidcAdapter) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, networkTimeout)
}

func boundedHTTPClient(client *http.Client) *http.Client {
	return boundedHTTPClientWithPolicy(client, defaultDestinationPolicy())
}

func boundedHTTPClientWithPolicy(client *http.Client, policy destinationPolicy) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	clone := *client
	if clone.Timeout <= 0 || clone.Timeout > networkTimeout {
		clone.Timeout = networkTimeout
	}
	clone.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var base *http.Transport
	switch provided := clone.Transport.(type) {
	case nil:
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return rejectProviderClientTransport(&clone)
		}
		base = defaultTransport.Clone()
	case *http.Transport:
		base = provided.Clone()
	default:
		return rejectProviderClientTransport(&clone)
	}
	// No proxy route is permitted: an environment or caller proxy would hide
	// the actual destination from the dial-time policy check.
	base.Proxy = nil
	base.Dial = nil
	base.DialTLS = nil
	base.DialTLSContext = nil
	base.DialContext = policy.dialContext
	clone.Transport = &responseLimitTransport{base: base, limit: maxProviderResponseBytes}
	return &clone
}

type rejectingRoundTripper struct{}

func (rejectingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errProviderDestinationBlocked
}

func rejectProviderClientTransport(client *http.Client) *http.Client {
	client.Transport = rejectingRoundTripper{}
	return client
}

type responseLimitTransport struct {
	base  http.RoundTripper
	limit int64
}

func (t *responseLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// net/http detaches cancellation/deadlines before dialing while retaining
	// context values, so carry the effective request deadline as a value.
	request := req
	if _, ok := req.Context().Deadline(); ok {
		request = req.WithContext(withDialDeadline(req.Context()))
	}
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response.Body != nil {
		response.Body = &limitedBody{body: response.Body, remaining: t.limit}
	}
	return response, nil
}

type limitedBody struct {
	body      io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(buffer []byte) (int, error) {
	if b.remaining <= 0 {
		var one [1]byte
		n, err := b.body.Read(one[:])
		if n > 0 {
			return 0, errProviderResponseLarge
		}
		if err == nil {
			return 0, errProviderResponseLarge
		}
		return 0, err
	}
	if int64(len(buffer)) > b.remaining+1 {
		buffer = buffer[:b.remaining+1]
	}
	n, err := b.body.Read(buffer)
	if int64(n) > b.remaining {
		b.remaining = 0
		return 0, errProviderResponseLarge
	}
	b.remaining -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error {
	return b.body.Close()
}

func (p *oidcAdapter) hostConfig(ctx context.Context) (oidcConfig, error) {
	host := p.Host()
	if host == nil {
		return oidcConfig{}, errUnavailable
	}
	values, err := host.GetConfig(ctx)
	if err != nil {
		return oidcConfig{}, errUnavailable
	}
	return parseOIDCConfig(values)
}

func parseOIDCConfig(values map[string]any) (oidcConfig, error) {
	if values == nil {
		return oidcConfig{}, errUnavailable
	}
	var cfg oidcConfig
	readString := func(key string) (string, bool) {
		raw, present := values[key]
		if !present || raw == nil {
			return "", true
		}
		value, ok := raw.(string)
		return value, ok
	}
	readBool := func(key string) (bool, bool) {
		raw, present := values[key]
		if !present || raw == nil {
			return false, true
		}
		value, ok := raw.(bool)
		return value, ok
	}
	var ok bool
	if cfg.issuer, ok = readString("issuer"); !ok {
		return oidcConfig{}, errUnavailable
	}
	if cfg.clientID, ok = readString("client_id"); !ok {
		return oidcConfig{}, errUnavailable
	}
	if cfg.clientSecret, ok = readString("client_secret"); !ok {
		return oidcConfig{}, errUnavailable
	}
	if cfg.extraScopes, ok = readString("extra_scopes"); !ok {
		return oidcConfig{}, errUnavailable
	}
	if cfg.groupSource, ok = readString("group_source"); !ok {
		return oidcConfig{}, errUnavailable
	}
	if cfg.coverageConfirmed, ok = readBool("group_coverage_confirmed"); !ok {
		return oidcConfig{}, errUnavailable
	}
	return cfg, nil
}

func (p *oidcAdapter) StartAuthV2(ctx context.Context, req *pluginsdk.AuthV2StartRequest) (*pluginsdk.AuthV2StartResponse, error) {
	if !validStartRequest(req) {
		return startError(codeExpired), nil
	}
	if ctx.Err() != nil {
		return startError(codeUnavailable), nil
	}
	cfg, ok := p.startConfig(ctx, req)
	if !ok {
		return startError(codeUnavailable), nil
	}
	scopes, err := buildScopes(cfg.extraScopes)
	if err != nil {
		return startError(codeUnavailable), nil
	}
	opCtx, cancel := p.operationContext(ctx)
	defer cancel()
	approved, err := p.discover(opCtx, req.Issuer)
	if err != nil || opCtx.Err() != nil {
		return startError(codeUnavailable), nil
	}
	verifier, err := newCodeVerifier()
	if err != nil {
		return startError(codeUnavailable), nil
	}
	authorizationURL, err := buildAuthorizationURL(approved.endpoint.AuthURL, req, scopes, verifier)
	if err != nil {
		return startError(codeUnavailable), nil
	}
	attempt := authAttempt{
		binding: req.Binding, revision: req.Revision, attempt: req.Attempt, state: req.State,
		issuer: req.Issuer, clientID: req.ClientID, redirectURI: req.RedirectURI, nonce: req.Nonce,
		groupClaim: req.GroupClaim, groupSource: cfg.groupSource, verifier: verifier,
	}
	if !p.attempts.add(attempt, p.currentTime()) {
		return startError(codeUnavailable), nil
	}
	return &pluginsdk.AuthV2StartResponse{Success: &pluginsdk.AuthV2StartSuccess{
		Attempt: req.Attempt, AuthorizationURL: authorizationURL,
	}}, nil
}

func (p *oidcAdapter) FinishAuthV2(ctx context.Context, req *pluginsdk.AuthV2FinishRequest) (*pluginsdk.AuthV2FinishResponse, error) {
	if !validFinishRequest(req) {
		return finishError(codeExpired), nil
	}
	if ctx.Err() != nil {
		return finishError(codeUnavailable), nil
	}
	attempt, ok := p.attempts.take(req, p.currentTime())
	if !ok {
		return finishError(codeExpired), nil
	}
	cfg, ok := p.finishConfig(ctx, attempt)
	if !ok {
		return finishError(codeUnavailable), nil
	}
	opCtx, cancel := p.operationContext(ctx)
	defer cancel()
	approved, err := p.discover(opCtx, attempt.issuer)
	if err != nil {
		return finishError(codeUnavailable), nil
	}
	success, code := p.exchange(opCtx, approved, cfg, attempt, req.Code)
	if code != "" {
		return finishError(code), nil
	}
	if finishSuccessProtoSize(success) > pluginsdk.AuthV2MaxResponseBytes {
		return finishError(codeInvalidToken), nil
	}
	return &pluginsdk.AuthV2FinishResponse{Success: success}, nil
}

func (p *oidcAdapter) startConfig(ctx context.Context, req *pluginsdk.AuthV2StartRequest) (oidcConfig, bool) {
	cfg, err := p.loadConfig(ctx)
	if err != nil || cfg.issuer == "" || cfg.issuer != req.Issuer ||
		cfg.clientID == "" || cfg.clientID != req.ClientID || cfg.clientSecret == "" {
		return oidcConfig{}, false
	}
	if !cfg.coverageConfirmed || !validGroupSource(cfg.groupSource) {
		return oidcConfig{}, false
	}
	return cfg, true
}

func (p *oidcAdapter) finishConfig(ctx context.Context, attempt authAttempt) (oidcConfig, bool) {
	cfg, err := p.loadConfig(ctx)
	if err != nil || cfg.issuer != attempt.issuer || cfg.clientID != attempt.clientID ||
		cfg.clientSecret == "" || !cfg.coverageConfirmed || !validGroupSource(cfg.groupSource) {
		return oidcConfig{}, false
	}
	if _, err := buildScopes(cfg.extraScopes); err != nil {
		return oidcConfig{}, false
	}
	return cfg, true
}

func validGroupSource(source string) bool {
	return source == groupSourceIDToken || source == groupSourceUserInfo
}

func validStartRequest(req *pluginsdk.AuthV2StartRequest) bool {
	if req == nil || req.Version != pluginsdk.AuthV2Version || req.Revision == 0 ||
		!validOpaque(req.Binding) || !validOpaque(req.Attempt) || !validOpaque(req.State) ||
		!validOpaque(req.Nonce) || !validOpaque(req.ClientID) || !validGroupClaim(req.GroupClaim) {
		return false
	}
	if parsed, err := parseSecureURL(req.Issuer, false); err != nil || parsed.RawQuery != "" {
		return false
	}
	if parsed, err := parseSecureURL(req.RedirectURI, true); err != nil || parsed.Path == "" {
		return false
	}
	return true
}

func validFinishRequest(req *pluginsdk.AuthV2FinishRequest) bool {
	return req != nil && req.Version == pluginsdk.AuthV2Version && req.Revision != 0 &&
		validOpaque(req.Binding) && validOpaque(req.Attempt) && validOpaque(req.State) && validOpaque(req.Code)
}

func validOpaque(value string) bool {
	return value != "" && len(value) <= maxOpaqueBytes && utf8.ValidString(value)
}

func validGroupClaim(claim string) bool {
	if claim == "" || len(claim) > maxGroupClaimBytes || !utf8.ValidString(claim) {
		return false
	}
	for _, char := range claim {
		if char <= ' ' || char == 0x7f {
			return false
		}
	}
	return true
}

func newCodeVerifier() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func startError(code string) *pluginsdk.AuthV2StartResponse {
	return &pluginsdk.AuthV2StartResponse{Error: &pluginsdk.AuthV2Error{Error: code}}
}

func finishError(code string) *pluginsdk.AuthV2FinishResponse {
	return &pluginsdk.AuthV2FinishResponse{Error: &pluginsdk.AuthV2Error{Error: code}}
}

type authAttempt struct {
	binding     string
	revision    uint64
	attempt     string
	state       string
	issuer      string
	clientID    string
	redirectURI string
	nonce       string
	groupClaim  string
	groupSource string
	verifier    string
	until       time.Time
}

type attemptStore struct {
	mu       sync.Mutex
	limit    int
	entries  map[string]authAttempt
	consumed map[string]time.Time
}

func (s *attemptStore) add(attempt authAttempt, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limit <= 0 {
		s.limit = maxAttempts
	}
	if s.entries == nil {
		s.entries = make(map[string]authAttempt)
	}
	if s.consumed == nil {
		s.consumed = make(map[string]time.Time)
	}
	s.cleanup(now)
	if _, exists := s.entries[attempt.attempt]; exists {
		return false
	}
	if _, consumed := s.consumed[attempt.attempt]; consumed {
		return false
	}
	if len(s.entries)+len(s.consumed) >= s.limit {
		return false
	}
	attempt.until = now.Add(attemptLifetime)
	s.entries[attempt.attempt] = attempt
	return true
}

func (s *attemptStore) take(req *pluginsdk.AuthV2FinishRequest, now time.Time) (authAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanup(now)
	attempt, ok := s.entries[req.Attempt]
	if !ok || !attempt.until.After(now) {
		delete(s.entries, req.Attempt)
		return authAttempt{}, false
	}
	if attempt.binding != req.Binding || attempt.revision != req.Revision || attempt.state != req.State {
		delete(s.entries, req.Attempt)
		if s.consumed == nil {
			s.consumed = make(map[string]time.Time)
		}
		s.consumed[req.Attempt] = attempt.until
		return authAttempt{}, false
	}
	delete(s.entries, req.Attempt)
	if s.consumed == nil {
		s.consumed = make(map[string]time.Time)
	}
	s.consumed[req.Attempt] = attempt.until
	return attempt, true
}

func (s *attemptStore) cleanup(now time.Time) {
	for key, attempt := range s.entries {
		if !attempt.until.After(now) {
			delete(s.entries, key)
		}
	}
	for key, until := range s.consumed {
		if !until.After(now) {
			delete(s.consumed, key)
		}
	}
}

func sameNonce(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func finishSuccessProtoSize(success *pluginsdk.AuthV2FinishSuccess) int {
	if success == nil {
		return 0
	}
	message := 0
	message += protoVarintField(1, uint64(success.Version))
	message += protoStringField(2, success.Attempt)
	message += protoStringField(3, success.Issuer)
	message += protoStringField(4, success.Subject)
	message += protoStringField(5, success.Email)
	if success.EmailVerified {
		message += 2
	}
	message += protoStringField(7, success.DisplayName)
	if success.Groups != nil {
		groups := 0
		if success.Groups.Status != 0 {
			groups += 1 + protoVarintLen(uint64(success.Groups.Status))
		}
		for _, value := range success.Groups.Values {
			groups += 1 + protoVarintLen(uint64(len(value))) + len(value)
		}
		message += 1 + protoVarintLen(uint64(groups)) + groups
	}
	return 1 + protoVarintLen(uint64(message)) + message
}

func protoVarintField(field int, value uint64) int {
	if value == 0 {
		return 0
	}
	return 1 + protoVarintLen(value)
}

func protoStringField(field int, value string) int {
	if value == "" {
		return 0
	}
	return 1 + protoVarintLen(uint64(len(value))) + len(value)
}

func protoVarintLen(value uint64) int {
	length := 1
	for value >= 0x80 {
		length++
		value >>= 7
	}
	return length
}

func parseSecureURL(raw string, allowQuery bool) (*url.URL, error) {
	if raw == "" || strings.Contains(raw, "#") || hasURLControl(raw) {
		return nil, errUnavailable
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.Fragment != "" || (!allowQuery && parsed.RawQuery != "") {
		return nil, errUnavailable
	}
	return parsed, nil
}

func hasURLControl(raw string) bool {
	for _, char := range raw {
		if char <= ' ' || char == 0x7f {
			return true
		}
	}
	return false
}
