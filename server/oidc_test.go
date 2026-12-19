package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdlbs/kandev/pluginsdk"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	fixtureClientID     = "client"
	fixtureClientSecret = "fixture-secret"
	fixtureCallback     = "https://team.example.test/api/v1/sso/b7/callback"
	fixtureAccessToken  = "fixture-access"
	fixtureCode         = "fixture-code"
	fixtureAttempt      = "a9"
	fixtureState        = "r1"
	fixtureNonce        = "n2"
	fixtureBinding      = "b7"
	fixtureGroupClaim   = "groups"
	fixtureRevision     = uint64(4)
)

type oidcExchangeFixture struct {
	mu sync.Mutex

	issuer        string
	server        *httptest.Server
	adapter       *oidcAdapter
	config        oidcConfig
	discoveryEdit func(map[string]any)

	discoveryCount   atomic.Int32
	tokenCount       atomic.Int32
	keysCount        atomic.Int32
	userinfoCount    atomic.Int32
	claimSourceCount atomic.Int32
	discoveryStatus  atomic.Int32
	tokenStatus      atomic.Int32
	userinfoStatus   atomic.Int32
	userinfoRedirect string

	keys       map[string]*rsa.PrivateKey
	signingKey *rsa.PrivateKey
	signingKID string
	claims     map[string]any
	userinfo   map[string]any

	lastChallenge string
	lastRedirect  string

	tokenBlock       <-chan struct{}
	userinfoBlock    <-chan struct{}
	tokenStarted     chan struct{}
	tokenStartedOnce sync.Once
}

func newOIDCExchangeFixture(t *testing.T) *oidcExchangeFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := &oidcExchangeFixture{
		signingKey: key,
		signingKID: "k1",
		keys:       map[string]*rsa.PrivateKey{"k1": key},
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.issuer = "https://" + f.server.Listener.Addr().String()
	f.config = oidcConfig{
		issuer:            f.issuer,
		clientID:          fixtureClientID,
		clientSecret:      fixtureClientSecret,
		groupSource:       groupSourceIDToken,
		coverageConfirmed: true,
	}
	f.claims = map[string]any{
		"iss": f.issuer, "sub": "account-1", "aud": fixtureClientID,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"email": "person@example.test", "email_verified": true,
		"name": "A Person", "groups": []any{"team"},
	}
	f.userinfo = map[string]any{
		"sub": "account-1", "email": "person@example.test", "email_verified": true,
		"name": "UserInfo Name", "groups": []any{"team"},
	}
	t.Cleanup(f.server.Close)
	f.server.StartTLS()
	f.adapter = f.newAdapter()
	return f
}

func fixtureDestinationPolicy() destinationPolicy {
	policy := defaultDestinationPolicy()
	policy.allow = func(address netip.Addr) bool {
		return address.IsLoopback() || allowedProviderDestination(address)
	}
	return policy
}

func (f *oidcExchangeFixture) newAdapter() *oidcAdapter {
	return f.newAdapterWithPolicy(fixtureDestinationPolicy(), false)
}

func (f *oidcExchangeFixture) newAdapterWithPolicy(policy destinationPolicy, disableKeepAlives bool) *oidcAdapter {
	client := f.server.Client()
	if transport, ok := client.Transport.(*http.Transport); ok {
		cloned := transport.Clone()
		cloned.DisableKeepAlives = disableKeepAlives
		client = &http.Client{Transport: cloned}
	}
	adapter := newOIDCAdapterWithPolicy(client, policy)
	adapter.loadConfig = func(context.Context) (oidcConfig, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.config, nil
	}
	return adapter
}

func (f *oidcExchangeFixture) updateConfig(change func(*oidcConfig)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.config)
}

func (f *oidcExchangeFixture) updateClaims(change func(map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f.claims)
}

func (f *oidcExchangeFixture) updateUserinfo(change func(map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f.userinfo)
}

func (f *oidcExchangeFixture) startRequest() *pluginsdk.AuthV2StartRequest {
	return &pluginsdk.AuthV2StartRequest{
		Version: pluginsdk.AuthV2Version, Binding: fixtureBinding, Revision: fixtureRevision,
		Attempt: fixtureAttempt, Issuer: f.issuer, ClientID: fixtureClientID,
		RedirectURI: fixtureCallback, State: fixtureState, Nonce: fixtureNonce, GroupClaim: fixtureGroupClaim,
	}
}

func (f *oidcExchangeFixture) finishRequest(req *pluginsdk.AuthV2StartRequest) *pluginsdk.AuthV2FinishRequest {
	return &pluginsdk.AuthV2FinishRequest{
		Version: pluginsdk.AuthV2Version, Binding: req.Binding, Revision: req.Revision,
		Attempt: req.Attempt, State: req.State, Code: fixtureCode,
	}
}

func (f *oidcExchangeFixture) start(t *testing.T, adapter *oidcAdapter, req *pluginsdk.AuthV2StartRequest) *pluginsdk.AuthV2StartResponse {
	t.Helper()
	resp, err := adapter.StartAuthV2(t.Context(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp
}

func (f *oidcExchangeFixture) authorize(t *testing.T, req *pluginsdk.AuthV2StartRequest) *url.URL {
	t.Helper()
	return f.authorizeWith(t, f.adapter, req)
}

func (f *oidcExchangeFixture) authorizeWith(t *testing.T, adapter *oidcAdapter, req *pluginsdk.AuthV2StartRequest) *url.URL {
	t.Helper()
	resp := f.start(t, adapter, req)
	require.NotNil(t, resp.Success, "start returned error: %+v", resp.Error)
	require.Equal(t, req.Attempt, resp.Success.Attempt)
	location, err := url.Parse(resp.Success.AuthorizationURL)
	require.NoError(t, err)
	query := location.Query()
	f.mu.Lock()
	f.lastChallenge = query.Get("code_challenge")
	f.lastRedirect = query.Get("redirect_uri")
	if f.claims != nil {
		f.claims["nonce"] = req.Nonce
	}
	f.mu.Unlock()
	return location
}

func (f *oidcExchangeFixture) finish(t *testing.T, req *pluginsdk.AuthV2FinishRequest) *pluginsdk.AuthV2FinishResponse {
	t.Helper()
	return f.finishWith(t, f.adapter, req)
}

func (f *oidcExchangeFixture) finishWith(t *testing.T, adapter *oidcAdapter, req *pluginsdk.AuthV2FinishRequest) *pluginsdk.AuthV2FinishResponse {
	t.Helper()
	resp, err := adapter.FinishAuthV2(t.Context(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp
}

func (f *oidcExchangeFixture) validFinish(t *testing.T, req *pluginsdk.AuthV2StartRequest) *pluginsdk.AuthV2FinishSuccess {
	t.Helper()
	resp := f.finish(t, f.finishRequest(req))
	require.NotNil(t, resp.Success, "finish returned error: %+v", resp.Error)
	require.Nil(t, resp.Error)
	return resp.Success
}

func (f *oidcExchangeFixture) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		f.handleDiscovery(w, r)
	case "/token":
		f.handleToken(w, r)
	case "/keys":
		f.handleKeys(w, r)
	case "/userinfo":
		f.handleUserinfo(w, r)
	case "/claim-source":
		f.claimSourceCount.Add(1)
		writeJSONResponse(w, http.StatusOK, map[string]any{"groups": []any{"claimed"}})
	default:
		http.NotFound(w, r)
	}
}

func (f *oidcExchangeFixture) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	f.discoveryCount.Add(1)
	if status := f.discoveryStatus.Load(); status != 0 {
		w.WriteHeader(int(status))
		return
	}
	f.mu.Lock()
	doc := map[string]any{
		"issuer":                                f.issuer,
		"authorization_endpoint":                f.issuer + "/authorize",
		"token_endpoint":                        f.issuer + "/token",
		"jwks_uri":                              f.issuer + "/keys",
		"userinfo_endpoint":                     f.issuer + "/userinfo",
		"id_token_signing_alg_values_supported": []any{"RS256"},
	}
	if f.discoveryEdit != nil {
		f.discoveryEdit(doc)
	}
	f.mu.Unlock()
	writeJSONResponse(w, http.StatusOK, doc)
}

func (f *oidcExchangeFixture) handleToken(w http.ResponseWriter, r *http.Request) {
	f.tokenCount.Add(1)
	if f.tokenStarted != nil {
		f.tokenStartedOnce.Do(func() { close(f.tokenStarted) })
	}
	if f.tokenBlock != nil {
		select {
		case <-f.tokenBlock:
		case <-r.Context().Done():
			return
		}
	}
	if status := f.tokenStatus.Load(); status != 0 {
		w.WriteHeader(int(status))
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok || id != fixtureClientID || secret != fixtureClientSecret {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	challenge := f.lastChallenge
	redirect := f.lastRedirect
	signingKey := f.signingKey
	signingKID := f.signingKID
	claims := cloneJSONMap(f.claims)
	f.mu.Unlock()
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != fixtureCode ||
		r.Form.Get("redirect_uri") != redirect {
		http.Error(w, "invalid exchange", http.StatusBadRequest)
		return
	}
	if challenge == "" || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
		http.Error(w, "invalid PKCE proof", http.StatusBadRequest)
		return
	}
	idToken, err := signFixtureToken(claims, signingKey, signingKID)
	if err != nil {
		http.Error(w, "signing failed", http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]string{
		"access_token": fixtureAccessToken, "token_type": "Bearer", "id_token": idToken,
		"refresh_token": "fixture-refresh",
	})
}

func (f *oidcExchangeFixture) handleKeys(w http.ResponseWriter, r *http.Request) {
	f.keysCount.Add(1)
	f.mu.Lock()
	keys := make(map[string]*rsa.PrivateKey, len(f.keys))
	for kid, key := range f.keys {
		keys[kid] = key
	}
	f.mu.Unlock()
	jwks := make([]any, 0, len(keys))
	for kid, key := range keys {
		jwks = append(jwks, map[string]string{
			"kid": kid, "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		})
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"keys": jwks})
}

func (f *oidcExchangeFixture) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	f.userinfoCount.Add(1)
	if f.userinfoBlock != nil {
		select {
		case <-f.userinfoBlock:
		case <-r.Context().Done():
			return
		}
	}
	if status := f.userinfoStatus.Load(); status != 0 {
		w.WriteHeader(int(status))
		return
	}
	f.mu.Lock()
	redirect := f.userinfoRedirect
	body := cloneJSONMap(f.userinfo)
	f.mu.Unlock()
	if redirect != "" {
		w.Header().Set("Location", redirect)
		w.WriteHeader(http.StatusFound)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+fixtureAccessToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSONResponse(w, http.StatusOK, body)
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func signFixtureToken(claims map[string]any, key *rsa.PrivateKey, kid string) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(encoded))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func cloneJSONMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func requireStartError(t *testing.T, resp *pluginsdk.AuthV2StartResponse, code string) {
	t.Helper()
	require.NotNil(t, resp)
	require.Nil(t, resp.Success)
	require.NotNil(t, resp.Error)
	require.Equal(t, code, resp.Error.Error)
}

func requireFinishError(t *testing.T, resp *pluginsdk.AuthV2FinishResponse, code string) {
	t.Helper()
	require.NotNil(t, resp)
	require.Nil(t, resp.Success)
	require.NotNil(t, resp.Error)
	require.Equal(t, code, resp.Error.Error)
}

func requireFinishRejected(t *testing.T, resp *pluginsdk.AuthV2FinishResponse) {
	t.Helper()
	require.NotNil(t, resp)
	require.Nil(t, resp.Success)
	require.NotNil(t, resp.Error)
}

func requireNoProviderExchange(t *testing.T, f *oidcExchangeFixture) {
	t.Helper()
	require.Zero(t, f.tokenCount.Load())
	require.Zero(t, f.userinfoCount.Load())
	require.Zero(t, f.claimSourceCount.Load())
}

func TestOIDCExchange(t *testing.T) {
	t.Run("authorization_request", testAuthorizationRequest)
	t.Run("key_rotation", testKeyRotation)
	t.Run("invalid_binding", testInvalidBinding)
	t.Run("stale_revision", testStaleRevision)
	t.Run("invalid_config", func(t *testing.T) {
		t.Run("issuer", testInvalidConfigIssuer)
		t.Run("client_id", testInvalidConfigClientID)
		t.Run("secret", testInvalidConfigSecret)
	})
	t.Run("invalid_extra_scopes", func(t *testing.T) {
		t.Run("characters", testInvalidExtraScopesCharacters)
		t.Run("count", testInvalidExtraScopesCount)
		t.Run("token_length", testInvalidExtraScopesTokenLength)
		t.Run("input_size", testInvalidExtraScopesInputSize)
		t.Run("offline_access", testInvalidExtraScopesOfflineAccess)
	})
	t.Run("invalid_token", func(t *testing.T) {
		t.Run("issuer", testInvalidTokenIssuer)
		t.Run("audience", testInvalidTokenAudience)
		t.Run("authorized_party", testInvalidTokenAuthorizedParty)
		t.Run("signature", testInvalidTokenSignature)
		t.Run("time", testInvalidTokenTime)
		t.Run("nonce", testInvalidTokenNonce)
	})
	t.Run("unavailable", testUnavailable)
	t.Run("cancelled", testCancelled)
	t.Run("concurrent_finish", testConcurrentFinish)
	t.Run("complete_nonempty", testCompleteNonempty)
	t.Run("complete_empty", testCompleteEmpty)
	t.Run("absent_groups", testAbsentGroups)
	t.Run("malformed_groups", testMalformedGroups)
	t.Run("uncertain_groups", func(t *testing.T) {
		t.Run("unconfirmed_coverage", testUncertainUnconfirmedCoverage)
		t.Run("hasgroups", testUncertainHasgroups)
		t.Run("distributed_claim", testUncertainDistributedClaim)
		t.Run("continuation", testUncertainContinuation)
		t.Run("malformed_metadata", testUncertainMalformedMetadata)
	})
	t.Run("over_limit", func(t *testing.T) {
		t.Run("group_count", testOverLimitGroupCount)
		t.Run("group_bytes", testOverLimitGroupBytes)
		t.Run("response_bytes", testOverLimitResponseBytes)
	})
	t.Run("source_mismatch", testSourceMismatch)
	t.Run("userinfo_subject_mismatch", testUserinfoSubjectMismatch)
	t.Run("userinfo_unapproved_endpoint", testUserinfoUnapprovedEndpoint)
	t.Run("userinfo_identity", testUserinfoIdentity)
	t.Run("userinfo_conflict", testUserinfoConflict)
	t.Run("userinfo_domain_case", testUserinfoDomainCase)
	t.Run("userinfo_partial_pair", testUserinfoPartialPair)
	t.Run("replay", testReplay)
	t.Run("restart", testRestart)
	t.Run("redaction", testRedaction)
}

func testAuthorizationRequest(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.extraScopes = "groups openid groups profile custom" })
	req := f.startRequest()
	req.Attempt = "attempt-auth"
	req.State = "state-auth"
	req.Nonce = "host-nonce-2"
	location := f.authorize(t, req)
	require.Equal(t, f.issuer+"/authorize", location.Scheme+"://"+location.Host+location.Path)
	query, err := url.ParseQuery(location.RawQuery)
	require.NoError(t, err)
	for key := range query {
		require.Len(t, query[key], 1, "duplicate query parameter %s", key)
	}
	require.Equal(t, req.RedirectURI, query.Get("redirect_uri"))
	require.Equal(t, req.State, query.Get("state"))
	require.Equal(t, req.Nonce, query.Get("nonce"))
	require.Equal(t, fixtureClientID, query.Get("client_id"))
	require.Equal(t, "code", query.Get("response_type"))
	require.Equal(t, "S256", query.Get("code_challenge_method"))
	require.Len(t, query.Get("code_challenge"), 43)
	require.Equal(t, []string{"openid", "profile", "email", "groups", "custom"}, strings.Split(query.Get("scope"), " "))
	f.adapter.attempts.mu.Lock()
	stored := f.adapter.attempts.entries[req.Attempt]
	f.adapter.attempts.mu.Unlock()
	require.Equal(t, oauth2.S256ChallengeFromVerifier(stored.verifier), query.Get("code_challenge"))
	require.Equal(t, fixtureCallback, f.lastRedirect)
	f.validFinish(t, req)
	require.EqualValues(t, 1, f.tokenCount.Load())

	f.updateConfig(func(c *oidcConfig) { c.extraScopes = "" })
	defaultReq := f.startRequest()
	defaultReq.Attempt = "attempt-default-scopes"
	defaultLocation := f.authorize(t, defaultReq)
	require.Equal(t, "openid profile email", defaultLocation.Query().Get("scope"))
}

func testKeyRotation(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	first := f.startRequest()
	first.Attempt = "attempt-key-1"
	f.authorize(t, first)
	f.validFinish(t, first)
	require.GreaterOrEqual(t, f.keysCount.Load(), int32(1))

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f.mu.Lock()
	f.keys = map[string]*rsa.PrivateKey{"k2": rotated}
	f.signingKey = rotated
	f.signingKID = "k2"
	f.mu.Unlock()

	second := f.startRequest()
	second.Attempt = "attempt-key-2"
	f.authorize(t, second)
	f.validFinish(t, second)
	require.EqualValues(t, 2, f.tokenCount.Load())
	require.GreaterOrEqual(t, f.keysCount.Load(), int32(2))
}

func testInvalidBinding(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	resp, err := f.adapter.StartAuthV2(t.Context(), nil)
	require.NoError(t, err)
	requireStartError(t, resp, codeExpired)

	cases := []struct {
		name   string
		mutate func(*pluginsdk.AuthV2StartRequest)
	}{
		{"version", func(r *pluginsdk.AuthV2StartRequest) { r.Version = 1 }},
		{"binding", func(r *pluginsdk.AuthV2StartRequest) { r.Binding = "" }},
		{"revision", func(r *pluginsdk.AuthV2StartRequest) { r.Revision = 0 }},
		{"attempt", func(r *pluginsdk.AuthV2StartRequest) { r.Attempt = "" }},
		{"state", func(r *pluginsdk.AuthV2StartRequest) { r.State = "" }},
		{"nonce", func(r *pluginsdk.AuthV2StartRequest) { r.Nonce = "" }},
		{"client_id", func(r *pluginsdk.AuthV2StartRequest) { r.ClientID = "" }},
		{"issuer_url", func(r *pluginsdk.AuthV2StartRequest) { r.Issuer = "http://id.example" }},
		{"issuer_query", func(r *pluginsdk.AuthV2StartRequest) { r.Issuer = f.issuer + "?x=1" }},
		{"redirect_url", func(r *pluginsdk.AuthV2StartRequest) { r.RedirectURI = "http://team.example.test/cb" }},
		{"redirect_fragment", func(r *pluginsdk.AuthV2StartRequest) { r.RedirectURI = fixtureCallback + "#frag" }},
		{"group_claim", func(r *pluginsdk.AuthV2StartRequest) { r.GroupClaim = "bad claim" }},
	}
	for _, tc := range cases {
		req := f.startRequest()
		tc.mutate(req)
		bad, startErr := f.adapter.StartAuthV2(t.Context(), req)
		require.NoError(t, startErr, tc.name)
		requireStartError(t, bad, codeExpired)
	}
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)

	valid := f.startRequest()
	valid.Attempt = "attempt-binding-finish"
	f.authorize(t, valid)
	badFinish := f.finishRequest(valid)
	badFinish.Binding = "other-binding"
	requireFinishError(t, f.finish(t, badFinish), codeExpired)
	requireFinishError(t, f.finish(t, &pluginsdk.AuthV2FinishRequest{Version: 1, Binding: valid.Binding,
		Revision: valid.Revision, Attempt: valid.Attempt, State: valid.State, Code: fixtureCode}), codeExpired)
	requireNoProviderExchange(t, f)
}

func testStaleRevision(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	req.Revision = fixtureRevision
	f.authorize(t, req)
	stale := f.finishRequest(req)
	stale.Revision = fixtureRevision + 1
	requireFinishError(t, f.finish(t, stale), codeExpired)
	requireFinishError(t, f.finish(t, f.finishRequest(req)), codeExpired)
	requireNoProviderExchange(t, f)
}

func testInvalidConfigIssuer(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	req.Issuer = f.issuer + "/other"
	resp := f.start(t, f.adapter, req)
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)

	finishFixture := newOIDCExchangeFixture(t)
	finishReq := finishFixture.startRequest()
	finishFixture.authorize(t, finishReq)
	finishFixture.updateConfig(func(c *oidcConfig) { c.issuer = "https://other.example" })
	requireFinishError(t, finishFixture.finish(t, finishFixture.finishRequest(finishReq)), codeUnavailable)
	requireNoProviderExchange(t, finishFixture)
}

func testInvalidConfigClientID(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	req.ClientID = "other-client"
	resp := f.start(t, f.adapter, req)
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)
}

func testInvalidConfigSecret(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.clientSecret = "" })
	req := f.startRequest()
	resp := f.start(t, f.adapter, req)
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)

	finishFixture := newOIDCExchangeFixture(t)
	finishReq := finishFixture.startRequest()
	finishFixture.authorize(t, finishReq)
	finishFixture.updateConfig(func(c *oidcConfig) { c.clientSecret = "" })
	requireFinishError(t, finishFixture.finish(t, finishFixture.finishRequest(finishReq)), codeUnavailable)
	requireNoProviderExchange(t, finishFixture)
}

func assertInvalidExtraScopes(t *testing.T, extra string) {
	t.Helper()
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.extraScopes = extra })
	resp := f.start(t, f.adapter, f.startRequest())
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)
}

func testInvalidExtraScopesCharacters(t *testing.T) {
	for _, extra := range []string{"groups\"bad", "groups\\bad", "groups\tbad", "groups\u00e9", "groups  bad"} {
		assertInvalidExtraScopes(t, extra)
	}
}

func testInvalidExtraScopesCount(t *testing.T) {
	tokens := make([]string, 17)
	for i := range tokens {
		tokens[i] = fmt.Sprintf("scope-%d", i)
	}
	assertInvalidExtraScopes(t, strings.Join(tokens, " "))
}

func testInvalidExtraScopesTokenLength(t *testing.T) {
	assertInvalidExtraScopes(t, strings.Repeat("a", 129))
}

func testInvalidExtraScopesInputSize(t *testing.T) {
	tokens := make([]string, 16)
	for i := range tokens {
		tokens[i] = strings.Repeat("a", 128)
	}
	extra := strings.Join(tokens, " ")
	require.Greater(t, len(extra), 2<<10)
	assertInvalidExtraScopes(t, extra)
}

func testInvalidExtraScopesOfflineAccess(t *testing.T) {
	assertInvalidExtraScopes(t, "profile offline_access")
}

func runInvalidToken(t *testing.T, mutate func(*oidcExchangeFixture)) {
	t.Helper()
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	mutate(f)
	resp := f.finish(t, f.finishRequest(req))
	requireFinishError(t, resp, codeInvalidToken)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.Zero(t, f.userinfoCount.Load())
	require.Zero(t, f.claimSourceCount.Load())
}

func testInvalidTokenIssuer(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) { c["iss"] = "https://other.example" })
	})
}

func testInvalidTokenAudience(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) { c["aud"] = "other-client" })
	})
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) {
			c["aud"] = []any{fixtureClientID, "other-client"}
			c["azp"] = fixtureClientID
		})
	})
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) {
			c["aud"] = []any{"other-client", fixtureClientID}
			c["azp"] = fixtureClientID
		})
	})
}

func testInvalidTokenAuthorizedParty(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) {
			c["aud"] = []any{fixtureClientID, "other-client"}
			c["azp"] = "other-client"
		})
	})
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) {
			c["aud"] = []any{fixtureClientID, "other-client"}
			delete(c, "azp")
		})
	})
}

func testInvalidTokenSignature(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		wrong, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		f.mu.Lock()
		f.signingKey = wrong
		f.mu.Unlock()
	})
}

func testInvalidTokenTime(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })
	})
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() })
	})
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) {
			c["exp"] = time.Now().Add(time.Hour).Unix()
			c["nbf"] = time.Now().Add(time.Hour).Unix()
		})
	})
}

func testInvalidTokenNonce(t *testing.T) {
	runInvalidToken(t, func(f *oidcExchangeFixture) {
		f.updateClaims(func(c map[string]any) { c["nonce"] = "different-nonce" })
	})
}

func testUnavailable(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.tokenStatus.Store(http.StatusServiceUnavailable)
	req := f.startRequest()
	f.authorize(t, req)
	requireFinishError(t, f.finish(t, f.finishRequest(req)), codeUnavailable)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.Zero(t, f.userinfoCount.Load())

	outage := newOIDCExchangeFixture(t)
	outage.discoveryStatus.Store(http.StatusServiceUnavailable)
	resp := outage.start(t, outage.adapter, outage.startRequest())
	requireStartError(t, resp, codeUnavailable)
	require.EqualValues(t, 1, outage.discoveryCount.Load())
	requireNoProviderExchange(t, outage)
}

func testCancelled(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resp, err := f.adapter.FinishAuthV2(ctx, f.finishRequest(req))
	require.NoError(t, err)
	requireFinishError(t, resp, codeUnavailable)
	requireNoProviderExchange(t, f)

	inFlight := newOIDCExchangeFixture(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	inFlight.tokenStarted = started
	inFlight.tokenBlock = release
	req2 := inFlight.startRequest()
	inFlight.authorize(t, req2)
	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	type result struct {
		resp *pluginsdk.AuthV2FinishResponse
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := inFlight.adapter.FinishAuthV2(ctx2, inFlight.finishRequest(req2))
		done <- result{resp, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("token exchange did not start")
	}
	cancel2()
	closeRelease()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		requireFinishError(t, got.resp, codeUnavailable)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled exchange did not return")
	}
	require.Zero(t, inFlight.userinfoCount.Load())
}

func testConcurrentFinish(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	f.tokenStarted = started
	f.tokenBlock = release
	req := f.startRequest()
	f.authorize(t, req)
	finishReq := f.finishRequest(req)
	type result struct {
		resp *pluginsdk.AuthV2FinishResponse
		err  error
	}
	firstDone := make(chan result, 1)
	go func() {
		resp, err := f.adapter.FinishAuthV2(t.Context(), finishReq)
		firstDone <- result{resp, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first finish did not reach token exchange")
	}
	secondResp, secondErr := f.adapter.FinishAuthV2(t.Context(), finishReq)
	require.NoError(t, secondErr)
	requireFinishError(t, secondResp, codeExpired)
	closeRelease()
	select {
	case first := <-firstDone:
		require.NoError(t, first.err)
		require.NotNil(t, first.resp.Success)
		require.Nil(t, first.resp.Error)
	case <-time.After(5 * time.Second):
		t.Fatal("first finish did not complete")
	}
	require.EqualValues(t, 1, f.tokenCount.Load())
}

func testCompleteNonempty(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	longGroup := strings.Repeat("é", 128)
	f.updateClaims(func(c map[string]any) {
		delete(c, "email")
		delete(c, "email_verified")
		c["azp"] = fixtureClientID
		c["groups"] = []any{"team", "Team", "team", longGroup}
	})
	f.updateUserinfo(func(u map[string]any) {
		u["groups"] = []any{"ignored-userinfo-group"}
	})
	req := f.startRequest()
	req.Attempt = "attempt-complete-nonempty"
	f.authorize(t, req)
	success := f.validFinish(t, req)
	require.Equal(t, "person@example.test", success.Email)
	require.True(t, success.EmailVerified)
	require.Equal(t, "A Person", success.DisplayName)
	require.NotNil(t, success.Groups)
	require.Equal(t, pluginsdk.AuthV2GroupSetStatusComplete, success.Groups.Status)
	require.Equal(t, []string{"team", "Team", longGroup}, success.Groups.Values)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.EqualValues(t, 1, f.userinfoCount.Load())
}

func testCompleteEmpty(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateClaims(func(c map[string]any) { c["groups"] = []any{} })
	req := f.startRequest()
	req.Attempt = "attempt-complete-empty"
	f.authorize(t, req)
	success := f.validFinish(t, req)
	require.NotNil(t, success.Groups)
	require.Equal(t, pluginsdk.AuthV2GroupSetStatusComplete, success.Groups.Status)
	require.Empty(t, success.Groups.Values)
	require.NotNil(t, success.Groups.Values)
}

func finishWithSelectedClaimMutation(t *testing.T, mutate func(map[string]any)) *pluginsdk.AuthV2FinishResponse {
	t.Helper()
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	f.updateClaims(mutate)
	resp := f.finish(t, f.finishRequest(req))
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.Zero(t, f.claimSourceCount.Load())
	return resp
}

func testAbsentGroups(t *testing.T) {
	resp := finishWithSelectedClaimMutation(t, func(c map[string]any) { delete(c, "groups") })
	requireFinishRejected(t, resp)
	resp = finishWithSelectedClaimMutation(t, func(c map[string]any) { c["groups"] = nil })
	requireFinishRejected(t, resp)
}

func testMalformedGroups(t *testing.T) {
	mutations := []func(map[string]any){
		func(c map[string]any) { c["groups"] = "team" },
		func(c map[string]any) { c["groups"] = map[string]any{"team": "yes"} },
		func(c map[string]any) { c["groups"] = 7 },
		func(c map[string]any) { c["groups"] = []any{"team", 7} },
		func(c map[string]any) { c["groups"] = []any{"team", nil} },
		func(c map[string]any) { c["groups"] = []any{""} },
		func(c map[string]any) { c["groups"] = []any{"   "} },
		func(c map[string]any) { c["groups"] = []any{"bad\x00id"} },
	}
	for _, mutate := range mutations {
		resp := finishWithSelectedClaimMutation(t, mutate)
		requireFinishRejected(t, resp)
	}
}

func testUncertainUnconfirmedCoverage(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.coverageConfirmed = false })
	resp := f.start(t, f.adapter, f.startRequest())
	requireStartError(t, resp, codeUnavailable)
	require.Zero(t, f.discoveryCount.Load())
	requireNoProviderExchange(t, f)
}

func testUncertainHasgroups(t *testing.T) {
	resp := finishWithSelectedClaimMutation(t, func(c map[string]any) {
		c["hasgroups"] = true
		c["groups"] = []any{"team"}
	})
	requireFinishRejected(t, resp)
}

func testUncertainDistributedClaim(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	f.updateClaims(func(c map[string]any) {
		c["groups"] = []any{"team"}
		c["_claim_names"] = map[string]any{"groups": "src1"}
		c["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": f.issuer + "/claim-source"}}
	})
	resp := f.finish(t, f.finishRequest(req))
	requireFinishRejected(t, resp)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.Zero(t, f.claimSourceCount.Load())
}

func testUncertainContinuation(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	f.updateClaims(func(c map[string]any) {
		c["groups"] = []any{"team"}
		c["@odata.nextLink"] = f.issuer + "/claim-source"
	})
	resp := f.finish(t, f.finishRequest(req))
	requireFinishRejected(t, resp)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.Zero(t, f.claimSourceCount.Load())
}

func testUncertainMalformedMetadata(t *testing.T) {
	mutations := []func(map[string]any){
		func(c map[string]any) { c["hasgroups"] = "true" },
		func(c map[string]any) { c["hasgroups"] = 1 },
		func(c map[string]any) { c["_claim_names"] = "bad" },
		func(c map[string]any) { c["_claim_names"] = []any{} },
		func(c map[string]any) { c["_claim_names"] = nil },
		func(c map[string]any) { c["@odata.nextLink"] = 12 },
		func(c map[string]any) { c["@odata.nextLink"] = nil },
	}
	for _, mutate := range mutations {
		resp := finishWithSelectedClaimMutation(t, func(c map[string]any) {
			c["groups"] = []any{"team"}
			mutate(c)
		})
		requireFinishRejected(t, resp)
	}
}

func testOverLimitGroupCount(t *testing.T) {
	entries := make([]any, 257)
	for i := range 256 {
		entries[i] = fmt.Sprintf("group-%03d", i)
	}
	entries[256] = "group-000"
	resp := finishWithSelectedClaimMutation(t, func(c map[string]any) { c["groups"] = entries })
	requireFinishError(t, resp, codeInvalidToken)
}

func testOverLimitGroupBytes(t *testing.T) {
	resp := finishWithSelectedClaimMutation(t, func(c map[string]any) {
		c["groups"] = []any{strings.Repeat("a", 257)}
	})
	requireFinishError(t, resp, codeInvalidToken)
}

func testOverLimitResponseBytes(t *testing.T) {
	resp := finishWithSelectedClaimMutation(t, func(c map[string]any) {
		c["name"] = strings.Repeat("x", (128<<10)+2048)
	})
	requireFinishError(t, resp, codeInvalidToken)
}

func testSourceMismatch(t *testing.T) {
	idTokenFixture := newOIDCExchangeFixture(t)
	idReq := idTokenFixture.startRequest()
	idTokenFixture.authorize(t, idReq)
	idTokenFixture.updateClaims(func(c map[string]any) {
		delete(c, "email")
		delete(c, "email_verified")
		delete(c, "groups")
	})
	idTokenFixture.updateUserinfo(func(u map[string]any) { u["groups"] = []any{"team"} })
	requireFinishRejected(t, idTokenFixture.finish(t, idTokenFixture.finishRequest(idReq)))
	require.EqualValues(t, 1, idTokenFixture.tokenCount.Load())
	require.EqualValues(t, 1, idTokenFixture.userinfoCount.Load())

	userinfoFixture := newOIDCExchangeFixture(t)
	userinfoFixture.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	uiReq := userinfoFixture.startRequest()
	userinfoFixture.authorize(t, uiReq)
	userinfoFixture.updateClaims(func(c map[string]any) { c["groups"] = []any{"team"} })
	userinfoFixture.updateUserinfo(func(u map[string]any) { delete(u, "groups") })
	requireFinishRejected(t, userinfoFixture.finish(t, userinfoFixture.finishRequest(uiReq)))
	require.EqualValues(t, 1, userinfoFixture.tokenCount.Load())
	require.EqualValues(t, 1, userinfoFixture.userinfoCount.Load())
}

func testUserinfoSubjectMismatch(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	req := f.startRequest()
	f.authorize(t, req)
	f.updateUserinfo(func(u map[string]any) { u["sub"] = "different-account" })
	requireFinishError(t, f.finish(t, f.finishRequest(req)), codeInvalidToken)
	require.EqualValues(t, 1, f.tokenCount.Load())
	require.EqualValues(t, 1, f.userinfoCount.Load())
}

func testUserinfoUnapprovedEndpoint(t *testing.T) {
	crossOrigin := newOIDCExchangeFixture(t)
	crossOrigin.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	crossOrigin.mu.Lock()
	crossOrigin.discoveryEdit = func(doc map[string]any) {
		doc["userinfo_endpoint"] = "https://evil.example/userinfo"
	}
	crossOrigin.mu.Unlock()
	resp := crossOrigin.start(t, crossOrigin.adapter, crossOrigin.startRequest())
	requireStartError(t, resp, codeUnavailable)
	require.EqualValues(t, 1, crossOrigin.discoveryCount.Load())
	requireNoProviderExchange(t, crossOrigin)

	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	}))
	t.Cleanup(other.Close)
	redirected := newOIDCExchangeFixture(t)
	redirected.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	redirected.mu.Lock()
	redirected.userinfoRedirect = other.URL + "/redirected"
	redirected.mu.Unlock()
	req := redirected.startRequest()
	redirected.authorize(t, req)
	requireFinishRejected(t, redirected.finish(t, redirected.finishRequest(req)))
	require.Zero(t, otherHits.Load())
	require.EqualValues(t, 1, redirected.userinfoCount.Load())
}

func testUserinfoIdentity(t *testing.T) {
	first := newOIDCExchangeFixture(t)
	firstReq := first.startRequest()
	first.authorize(t, firstReq)
	first.updateClaims(func(c map[string]any) {
		delete(c, "email")
		delete(c, "email_verified")
		c["name"] = "Token Name"
	})
	first.updateUserinfo(func(u map[string]any) {
		u["email"] = "userinfo@example.test"
		u["email_verified"] = true
		u["name"] = "UserInfo Name"
	})
	firstSuccess := first.validFinish(t, firstReq)
	require.Equal(t, "userinfo@example.test", firstSuccess.Email)
	require.True(t, firstSuccess.EmailVerified)
	require.Equal(t, "Token Name", firstSuccess.DisplayName)
	require.Equal(t, []string{"team"}, firstSuccess.Groups.Values)
	require.EqualValues(t, 1, first.userinfoCount.Load())

	second := newOIDCExchangeFixture(t)
	second.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	secondReq := second.startRequest()
	second.authorize(t, secondReq)
	second.updateClaims(func(c map[string]any) {
		delete(c, "email")
		delete(c, "email_verified")
		c["groups"] = []any{"ignored-token-group"}
	})
	second.updateUserinfo(func(u map[string]any) {
		u["email"] = "userinfo@example.test"
		u["email_verified"] = true
		u["groups"] = []any{"userinfo-team"}
	})
	secondSuccess := second.validFinish(t, secondReq)
	require.Equal(t, "userinfo@example.test", secondSuccess.Email)
	require.True(t, secondSuccess.EmailVerified)
	require.Equal(t, []string{"userinfo-team"}, secondSuccess.Groups.Values)
	require.EqualValues(t, 1, second.userinfoCount.Load())
}

func testUserinfoConflict(t *testing.T) {
	localPart := newOIDCExchangeFixture(t)
	localPart.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	localReq := localPart.startRequest()
	localPart.authorize(t, localReq)
	localPart.updateClaims(func(c map[string]any) {
		c["email"] = "User@Example.test"
		c["email_verified"] = true
	})
	localPart.updateUserinfo(func(u map[string]any) {
		u["email"] = "user@example.test"
		u["email_verified"] = true
	})
	requireFinishError(t, localPart.finish(t, localPart.finishRequest(localReq)), codeInvalidToken)
	require.EqualValues(t, 1, localPart.userinfoCount.Load())

	domain := newOIDCExchangeFixture(t)
	domain.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	domainReq := domain.startRequest()
	domain.authorize(t, domainReq)
	domain.updateClaims(func(c map[string]any) { c["email"] = "user@example.test" })
	domain.updateUserinfo(func(u map[string]any) { u["email"] = "user@other.test" })
	requireFinishError(t, domain.finish(t, domain.finishRequest(domainReq)), codeInvalidToken)
	require.EqualValues(t, 1, domain.userinfoCount.Load())
}

func testUserinfoDomainCase(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	f.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
	req := f.startRequest()
	f.authorize(t, req)
	f.updateClaims(func(c map[string]any) {
		c["email"] = "User@EXAMPLE.test"
		c["email_verified"] = true
		c["groups"] = []any{"ignored-token-group"}
	})
	f.updateUserinfo(func(u map[string]any) {
		u["email"] = "User@example.TEST"
		u["email_verified"] = true
		u["groups"] = []any{"team"}
	})
	success := f.validFinish(t, req)
	require.Equal(t, "User@EXAMPLE.test", success.Email)
	require.True(t, success.EmailVerified)
	require.Equal(t, []string{"team"}, success.Groups.Values)
	require.EqualValues(t, 1, f.userinfoCount.Load())
}

func testUserinfoPartialPair(t *testing.T) {
	mutations := []func(map[string]any){
		func(c map[string]any) {
			c["email"] = "person@example.test"
			delete(c, "email_verified")
		},
		func(c map[string]any) {
			c["email_verified"] = true
			delete(c, "email")
		},
		func(c map[string]any) {
			c["email"] = "person@example.test"
			c["email_verified"] = false
		},
	}
	for _, mutate := range mutations {
		f := newOIDCExchangeFixture(t)
		f.updateConfig(func(c *oidcConfig) { c.groupSource = groupSourceUserInfo })
		req := f.startRequest()
		f.authorize(t, req)
		f.updateClaims(mutate)
		requireFinishError(t, f.finish(t, f.finishRequest(req)), codeInvalidToken)
		require.EqualValues(t, 1, f.tokenCount.Load())
		require.Zero(t, f.userinfoCount.Load())
	}
}

func testReplay(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	first := f.finish(t, f.finishRequest(req))
	require.NotNil(t, first.Success)
	require.EqualValues(t, 1, f.tokenCount.Load())
	replay := f.finish(t, f.finishRequest(req))
	requireFinishError(t, replay, codeExpired)
	require.EqualValues(t, 1, f.tokenCount.Load())
}

func testRestart(t *testing.T) {
	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	restarted := f.newAdapter()
	requireFinishError(t, f.finishWith(t, restarted, f.finishRequest(req)), codeExpired)
	requireNoProviderExchange(t, f)

	freshReq := f.startRequest()
	freshReq.Attempt = "attempt-after-restart"
	f.authorizeWith(t, restarted, freshReq)
	success := f.finishWith(t, restarted, f.finishRequest(freshReq)).Success
	require.NotNil(t, success)
	require.EqualValues(t, 1, f.tokenCount.Load())
}

func testRedaction(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	f := newOIDCExchangeFixture(t)
	req := f.startRequest()
	f.authorize(t, req)
	f.updateClaims(func(c map[string]any) {
		c["private_claim"] = "private-claim-value"
		c["email_verified"] = false
	})
	failure := f.finish(t, f.finishRequest(req))
	requireFinishError(t, failure, codeInvalidToken)
	failureJSON, err := json.Marshal(failure)
	require.NoError(t, err)
	for _, secret := range []string{fixtureCode, fixtureAccessToken, fixtureClientSecret, "private-claim-value", "person@example.test", "team", "fixture-refresh"} {
		require.NotContains(t, string(failureJSON), secret)
		require.NotContains(t, failure.Error.Error, secret)
	}
	require.Empty(t, logs.String())

	successFixture := newOIDCExchangeFixture(t)
	successReq := successFixture.startRequest()
	successFixture.authorize(t, successReq)
	successFixture.updateClaims(func(c map[string]any) { c["private_claim"] = "private-claim-value" })
	success := successFixture.finish(t, successFixture.finishRequest(successReq))
	require.NotNil(t, success.Success)
	require.Nil(t, success.Error)
	successJSON, err := json.Marshal(success)
	require.NoError(t, err)
	for _, secret := range []string{fixtureCode, fixtureAccessToken, fixtureClientSecret, "private-claim-value", "fixture-refresh"} {
		require.NotContains(t, string(successJSON), secret)
	}
	require.Equal(t, "person@example.test", success.Success.Email)
	require.True(t, success.Success.EmailVerified)
	require.Equal(t, "account-1", success.Success.Subject)
	require.Equal(t, successFixture.issuer, success.Success.Issuer)
	require.Equal(t, []string{"team"}, success.Success.Groups.Values)
	require.Empty(t, logs.String())
}

func TestFinishSuccessProtoSize(t *testing.T) {
	success := &pluginsdk.AuthV2FinishSuccess{
		Version: pluginsdk.AuthV2Version, Attempt: "a", Issuer: "i", Subject: "s",
		Email: "e", EmailVerified: true,
		Groups: &pluginsdk.AuthV2GroupSet{Status: pluginsdk.AuthV2GroupSetStatusComplete},
	}
	require.Equal(t, 22, finishSuccessProtoSize(success))
}
