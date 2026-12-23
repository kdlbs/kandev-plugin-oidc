package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/kdlbs/kandev/pluginsdk"
	"golang.org/x/oauth2"
)

const (
	maxExtraScopeBytes      = 2 << 10
	maxExtraScopeTokens     = 16
	maxExtraScopeTokenBytes = 128
)

var allowedSigningAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"EdDSA": true,
}

type discovery struct {
	provider    *oidc.Provider
	issuer      string
	endpoint    oauth2.Endpoint
	userinfoURL string
	algorithms  []string
	until       time.Time
}

type discoveryMetadata struct {
	Issuer      string   `json:"issuer"`
	JWKSURI     string   `json:"jwks_uri"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	Algorithms  []string `json:"id_token_signing_alg_values_supported"`
	UserInfoURL string   `json:"userinfo_endpoint"`
}

func buildScopes(extra string) ([]string, error) {
	if len(extra) > maxExtraScopeBytes {
		return nil, errUnavailable
	}
	extras := make([]string, 0, maxExtraScopeTokens)
	if extra != "" {
		rawTokens := strings.Split(extra, " ")
		if len(rawTokens) > maxExtraScopeTokens {
			return nil, errUnavailable
		}
		for _, token := range rawTokens {
			if len(token) == 0 || len(token) > maxExtraScopeTokenBytes ||
				token == oidc.ScopeOfflineAccess || !validScopeToken(token) {
				return nil, errUnavailable
			}
			extras = append(extras, token)
		}
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	seen := map[string]bool{oidc.ScopeOpenID: true, "profile": true, "email": true}
	for _, token := range extras {
		if seen[token] {
			continue
		}
		seen[token] = true
		scopes = append(scopes, token)
	}
	return scopes, nil
}

func validScopeToken(token string) bool {
	if token == "" {
		return false
	}
	for index := 0; index < len(token); index++ {
		char := token[index]
		if char == 0x21 || (char >= 0x23 && char <= 0x5b) || (char >= 0x5d && char <= 0x7e) {
			continue
		}
		return false
	}
	return true
}

func parseApprovedEndpoint(raw, issuerRaw string) (*url.URL, url.Values, error) {
	issuer, err := parseSecureURL(issuerRaw, false)
	if err != nil {
		return nil, nil, errUnavailable
	}
	endpoint, err := parseSecureURL(raw, true)
	if err != nil || endpoint.Path == "" {
		return nil, nil, errUnavailable
	}
	if endpoint.Scheme != issuer.Scheme || !strings.EqualFold(endpoint.Host, issuer.Host) {
		return nil, nil, errUnavailable
	}
	fixed := url.Values{}
	if endpoint.RawQuery != "" {
		values, parseErr := url.ParseQuery(endpoint.RawQuery)
		if parseErr != nil {
			return nil, nil, errUnavailable
		}
		for key, entries := range values {
			if key == "" || len(entries) != 1 || entries[0] == "" {
				return nil, nil, errUnavailable
			}
		}
		fixed = values
	}
	return endpoint, fixed, nil
}

func buildAuthorizationURL(endpoint string, req *pluginsdk.AuthV2StartRequest, scopes []string, verifier string) (string, error) {
	parsed, fixed, err := parseApprovedEndpoint(endpoint, req.Issuer)
	if err != nil {
		return "", err
	}
	generated := url.Values{
		"response_type":         {"code"},
		"client_id":             {req.ClientID},
		"redirect_uri":          {req.RedirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {req.State},
		"nonce":                 {req.Nonce},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
	}
	merged := url.Values{}
	for key, values := range generated {
		merged[key] = append([]string(nil), values...)
	}
	for key, values := range fixed {
		if expected, exists := generated[key]; exists {
			if len(values) != 1 || values[0] != expected[0] {
				return "", errUnavailable
			}
			continue
		}
		merged[key] = append([]string(nil), values...)
	}
	parsed.RawQuery = merged.Encode()
	return parsed.String(), nil
}

func (p *oidcAdapter) discover(ctx context.Context, issuer string) (discovery, error) {
	now := p.currentTime()
	p.cacheMu.Lock()
	cached := p.cached
	p.cacheMu.Unlock()
	if cached.issuer == issuer && cached.until.After(now) {
		return cached, nil
	}
	ctx = oidc.ClientContext(ctx, p.client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return discovery{}, errUnavailable
	}
	var metadata discoveryMetadata
	if err := provider.Claims(&metadata); err != nil {
		return discovery{}, errUnavailable
	}
	approved, err := validateDiscovery(provider, metadata, issuer)
	if err != nil {
		return discovery{}, err
	}
	approved.until = now.Add(discoveryTTL)
	p.cacheMu.Lock()
	p.cached = approved
	p.cacheMu.Unlock()
	return approved, nil
}

func validateDiscovery(provider *oidc.Provider, metadata discoveryMetadata, issuer string) (discovery, error) {
	if metadata.Issuer != issuer {
		return discovery{}, errUnavailable
	}
	if _, err := parseSecureURL(issuer, false); err != nil {
		return discovery{}, errUnavailable
	}
	providerEndpoint := provider.Endpoint()
	if _, _, err := parseApprovedEndpoint(providerEndpoint.AuthURL, issuer); err != nil {
		return discovery{}, errUnavailable
	}
	if _, _, err := parseApprovedEndpoint(providerEndpoint.TokenURL, issuer); err != nil {
		return discovery{}, errUnavailable
	}
	if _, _, err := parseApprovedEndpoint(metadata.JWKSURI, issuer); err != nil {
		return discovery{}, errUnavailable
	}
	userinfoURL := provider.UserInfoEndpoint()
	if userinfoURL != "" {
		if _, _, err := parseApprovedEndpoint(userinfoURL, issuer); err != nil {
			return discovery{}, errUnavailable
		}
	}
	algorithms := make([]string, 0, len(metadata.Algorithms))
	if len(metadata.Algorithms) == 0 {
		algorithms = []string{"RS256"}
	} else {
		seen := map[string]bool{}
		for _, algorithm := range metadata.Algorithms {
			if allowedSigningAlgorithms[algorithm] && !seen[algorithm] {
				seen[algorithm] = true
				algorithms = append(algorithms, algorithm)
			}
		}
		if len(algorithms) == 0 {
			return discovery{}, errUnavailable
		}
	}
	authStyle := oauth2.AuthStyleAutoDetect
	switch {
	case len(metadata.AuthMethods) == 0 || slices.Contains(metadata.AuthMethods, "client_secret_basic"):
		authStyle = oauth2.AuthStyleInHeader
	case slices.Contains(metadata.AuthMethods, "client_secret_post"):
		authStyle = oauth2.AuthStyleInParams
	default:
		return discovery{}, errUnavailable
	}
	return discovery{
		provider: provider,
		issuer:   issuer,
		endpoint: oauth2.Endpoint{
			AuthURL:   providerEndpoint.AuthURL,
			TokenURL:  providerEndpoint.TokenURL,
			AuthStyle: authStyle,
		},
		userinfoURL: userinfoURL,
		algorithms:  algorithms,
	}, nil
}

func (p *oidcAdapter) exchange(
	ctx context.Context, approved discovery, cfg oidcConfig, attempt authAttempt, code string,
) (*pluginsdk.AuthV2FinishSuccess, string) {
	if !validGroupSource(attempt.groupSource) {
		return nil, codeUnavailable
	}
	ctx = oidc.ClientContext(ctx, p.client)
	oauthConfig := oauth2.Config{
		ClientID:     attempt.clientID,
		ClientSecret: cfg.clientSecret,
		RedirectURL:  attempt.redirectURI,
		Endpoint:     approved.endpoint,
	}
	tokens, err := oauthConfig.Exchange(ctx, code, oauth2.VerifierOption(attempt.verifier))
	if err != nil {
		if ctx.Err() != nil {
			return nil, codeUnavailable
		}
		return nil, tokenExchangeErrorCode(err)
	}
	rawIDToken, ok := tokens.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, codeInvalidToken
	}
	verifier := approved.provider.Verifier(&oidc.Config{
		ClientID:             attempt.clientID,
		SupportedSigningAlgs: approved.algorithms,
		Now:                  p.currentTime,
	})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		if ctx.Err() != nil {
			return nil, codeUnavailable
		}
		return nil, codeInvalidToken
	}
	if idToken.Issuer != attempt.issuer || !validSubject(idToken.Subject) || !sameNonce(idToken.Nonce, attempt.nonce) {
		return nil, codeInvalidToken
	}
	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(tokens.AccessToken) != nil {
		return nil, codeInvalidToken
	}
	var tokenClaims map[string]json.RawMessage
	if err := idToken.Claims(&tokenClaims); err != nil {
		return nil, codeInvalidToken
	}
	if !validAudience(idToken.Audience, attempt.clientID) ||
		!validAuthorizedParty(tokenClaims, idToken.Audience, attempt.clientID) {
		return nil, codeInvalidToken
	}
	if !validIssuedAt(tokenClaims, p.currentTime()) {
		return nil, codeInvalidToken
	}
	email, emailPresent, ok := parseEmailPair(tokenClaims)
	if !ok {
		return nil, codeInvalidToken
	}
	needUserinfo := attempt.groupSource == groupSourceUserInfo || !emailPresent
	var userinfoClaims map[string]json.RawMessage
	if needUserinfo {
		userinfoClaims, code = p.fetchUserinfo(ctx, approved, tokens, idToken.Subject)
		if code != "" {
			return nil, code
		}
		userinfoEmail, userinfoPresent, ok := parseEmailPair(userinfoClaims)
		if !ok {
			return nil, codeInvalidToken
		}
		if userinfoPresent {
			if emailPresent {
				if !emailsCompatible(email, userinfoEmail) {
					return nil, codeInvalidToken
				}
			} else {
				email = userinfoEmail
				emailPresent = true
			}
		}
	}
	if !emailPresent {
		return nil, codeInvalidToken
	}
	selectedClaims := tokenClaims
	if attempt.groupSource == groupSourceUserInfo {
		if userinfoClaims == nil {
			return nil, codeInvalidToken
		}
		selectedClaims = userinfoClaims
	}
	groups, ok := extractCompleteGroups(selectedClaims, attempt.groupClaim)
	if !ok {
		return nil, codeInvalidToken
	}
	displayName := extractName(tokenClaims)
	if displayName == "" && userinfoClaims != nil {
		displayName = extractName(userinfoClaims)
	}
	return &pluginsdk.AuthV2FinishSuccess{
		Version:       pluginsdk.AuthV2Version,
		Attempt:       attempt.attempt,
		Issuer:        attempt.issuer,
		Subject:       idToken.Subject,
		Email:         email,
		EmailVerified: true,
		DisplayName:   displayName,
		Groups: &pluginsdk.AuthV2GroupSet{
			Status: pluginsdk.AuthV2GroupSetStatusComplete,
			Values: groups,
		},
	}, ""
}

func tokenExchangeErrorCode(err error) string {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) && retrieve.Response != nil {
		status := retrieve.Response.StatusCode
		if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
			return codeInvalidToken
		}
		return codeUnavailable
	}
	return codeUnavailable
}

func (p *oidcAdapter) fetchUserinfo(
	ctx context.Context, approved discovery, tokens *oauth2.Token, subject string,
) (map[string]json.RawMessage, string) {
	if approved.userinfoURL == "" || approved.provider.UserInfoEndpoint() != approved.userinfoURL {
		return nil, codeUnavailable
	}
	if tokens.AccessToken == "" {
		return nil, codeInvalidToken
	}
	userinfo, err := approved.provider.UserInfo(ctx, oauth2.StaticTokenSource(tokens))
	if err != nil {
		return nil, codeUnavailable
	}
	var claims map[string]json.RawMessage
	if err := userinfo.Claims(&claims); err != nil {
		return nil, codeInvalidToken
	}
	rawSubject, ok := decodeJSONString(claims["sub"])
	if !ok || userinfo.Subject != subject || rawSubject != subject {
		return nil, codeInvalidToken
	}
	return claims, ""
}

func parseEmailPair(claims map[string]json.RawMessage) (string, bool, bool) {
	emailRaw, hasEmail := claims["email"]
	verifiedRaw, hasVerified := claims["email_verified"]
	if !hasEmail && !hasVerified {
		return "", false, true
	}
	if !hasEmail || !hasVerified {
		return "", false, false
	}
	email, ok := decodeJSONString(emailRaw)
	if !ok || !validEmail(email) {
		return "", false, false
	}
	verified, ok := decodeJSONBool(verifiedRaw)
	if !ok || !verified {
		return "", false, false
	}
	return email, true, true
}

func validEmail(email string) bool {
	if email == "" || !utf8.ValidString(email) || strings.TrimSpace(email) != email ||
		strings.ContainsAny(email, " \t\r\n<>") {
		return false
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || address.Name != "" {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 || strings.Contains(email[at+1:], "@") {
		return false
	}
	return validEmailPart(email[:at]) && validEmailPart(email[at+1:])
}

func validEmailPart(part string) bool {
	return part != "" && !strings.HasPrefix(part, ".") && !strings.HasSuffix(part, ".") && !strings.Contains(part, "..")
}

func emailsCompatible(first, second string) bool {
	firstAt := strings.LastIndexByte(first, '@')
	secondAt := strings.LastIndexByte(second, '@')
	if firstAt <= 0 || secondAt <= 0 {
		return false
	}
	if first[:firstAt] != second[:secondAt] {
		return false
	}
	return asciiFoldDomain(first[firstAt+1:]) == asciiFoldDomain(second[secondAt+1:])
}

func asciiFoldDomain(domain string) string {
	folded := []byte(domain)
	for index, char := range folded {
		if char >= 'A' && char <= 'Z' {
			folded[index] = char + ('a' - 'A')
		}
	}
	return string(folded)
}

func validSubject(subject string) bool {
	return subject != "" && len(subject) <= maxOpaqueBytes && utf8.ValidString(subject) &&
		strings.TrimSpace(subject) != ""
}

// validAudience enforces the binding's single approved audience independently
// of azp. OIDC Core 3.1.3.7 requires rejecting untrusted additional audiences.
func validAudience(audience []string, clientID string) bool {
	if clientID == "" || len(audience) == 0 {
		return false
	}
	for _, value := range audience {
		if value != clientID {
			return false
		}
	}
	return true
}

func validAuthorizedParty(claims map[string]json.RawMessage, audience []string, clientID string) bool {
	rawParty, present := claims["azp"]
	if present {
		party, ok := decodeJSONString(rawParty)
		return ok && party == clientID
	}
	return len(audience) == 1
}

func validIssuedAt(claims map[string]json.RawMessage, now time.Time) bool {
	raw, ok := claims["iat"]
	if !ok {
		return false
	}
	issuedAt, ok := decodeJSONNumber(raw)
	if !ok {
		return false
	}
	return issuedAt <= float64(now.Add(5*time.Minute).Unix())
}

func extractName(claims map[string]json.RawMessage) string {
	raw, present := claims["name"]
	if !present {
		return ""
	}
	name, ok := decodeJSONString(raw)
	if !ok {
		return ""
	}
	return name
}

func extractCompleteGroups(claims map[string]json.RawMessage, claim string) ([]string, bool) {
	if !completenessMetadataOK(claims, claim) {
		return nil, false
	}
	raw, present := claims[claim]
	if !present {
		return nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(trimmed, &entries); err != nil {
		return nil, false
	}
	if len(entries) > pluginsdk.AuthV2MaxGroups {
		return nil, false
	}
	values := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		value, ok := decodeJSONString(entry)
		if !ok || len(value) > pluginsdk.AuthV2MaxGroupBytes || !validGroupID(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	return values, true
}

func completenessMetadataOK(claims map[string]json.RawMessage, groupClaim string) bool {
	if raw, present := claims["hasgroups"]; present {
		flag, ok := decodeJSONBool(raw)
		if !ok || flag {
			return false
		}
	}
	if raw, present := claims["_claim_names"]; present {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return false
		}
		var names map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &names); err != nil || names == nil {
			return false
		}
		if _, referenced := names[groupClaim]; referenced {
			return false
		}
	}
	if _, present := claims["@odata.nextLink"]; present {
		return false
	}
	return true
}

func validGroupID(value string) bool {
	return value != "" && len(value) <= pluginsdk.AuthV2MaxGroupBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) != "" && !strings.ContainsRune(value, 0)
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

func decodeJSONBool(raw json.RawMessage) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("true")) {
		return true, true
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, true
	}
	return false, false
}

func decodeJSONNumber(raw json.RawMessage) (float64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !((trimmed[0] >= '0' && trimmed[0] <= '9') || trimmed[0] == '-') {
		return 0, false
	}
	var value float64
	if err := json.Unmarshal(trimmed, &value); err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}
