package governance

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
)

const ChallengeAge = 5 * time.Minute

type OIDCProvider struct {
	Tenant       string `json:"tenant_id"`
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	MFA          string `json:"mfa_acr"`
}

type oidcTenant struct {
	config   OIDCProvider
	mu       sync.Mutex
	provider *oidc.Provider
}

type OIDC struct {
	redis     redis.UniversalClient
	redirect  string
	providers map[string]*oidcTenant
}

type challenge struct {
	Tenant     string
	Nonce      string
	Verifier   string
	ReturnPath string
}

type IdentityClaims struct {
	Tenant, Issuer, Subject, ReturnPath string
	Groups                              []string
}

func LoadOIDC(path, origin string, cache redis.UniversalClient, development bool) (*OIDC, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(data) > 65536 {
		return nil, ErrInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var providers []OIDCProvider
	if err := decoder.Decode(&providers); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, ErrInput
	}
	return NewOIDC(providers, origin, cache, development)
}

func NewOIDC(providers []OIDCProvider, origin string, cache redis.UniversalClient, development bool) (*OIDC, error) {
	base, err := url.Parse(origin)
	if err != nil || !oidcURL(base, development) || base.Path != "" || len(providers) == 0 || len(providers) > 100 || cache == nil {
		return nil, ErrInput
	}
	service := &OIDC{redis: cache, redirect: origin + "/api/v1/auth/oidc/callback", providers: make(map[string]*oidcTenant)}
	for _, candidate := range providers {
		issuer, err := url.Parse(candidate.Issuer)
		if err != nil || !oidcURL(issuer, development) || !contract.ValidID(candidate.Tenant) ||
			!ValidText(candidate.ClientID, 128) || !ValidText(candidate.ClientSecret, 1024) || !ValidText(candidate.MFA, 128) ||
			strings.HasSuffix(candidate.Issuer, "/") || service.providers[candidate.Tenant] != nil {
			return nil, ErrInput
		}
		service.providers[candidate.Tenant] = &oidcTenant{config: candidate}
	}
	return service, nil
}

func oidcURL(u *url.URL, development bool) bool {
	return u != nil && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == "" &&
		(u.Scheme == "https" || development && u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))
}

func (s *OIDC) Issuer(tenant string) string {
	if s == nil || s.providers[tenant] == nil {
		return ""
	}
	return s.providers[tenant].config.Issuer
}

func (s *OIDC) endpoint(ctx context.Context, tenant string) (*oidcTenant, *oauth2.Config, *oidc.Provider, error) {
	configuration := s.providers[tenant]
	if configuration == nil {
		return nil, nil, nil, ErrDenied
	}
	configuration.mu.Lock()
	defer configuration.mu.Unlock()
	if configuration.provider == nil {
		provider, err := oidc.NewProvider(ctx, configuration.config.Issuer)
		if err != nil {
			return nil, nil, nil, err
		}
		origin, _ := url.Parse(configuration.config.Issuer)
		endpoint := provider.Endpoint()
		var metadata struct {
			KeysURL string `json:"jwks_uri"`
		}
		if err := provider.Claims(&metadata); err != nil {
			return nil, nil, nil, err
		}
		for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.KeysURL} {
			target, err := url.Parse(raw)
			if err != nil || !oidcURL(target, origin.Scheme == "http") || target.Scheme != origin.Scheme || target.Host != origin.Host {
				return nil, nil, nil, ErrInput
			}
		}
		configuration.provider = provider
	}
	endpoint := configuration.provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	oauth := &oauth2.Config{ClientID: configuration.config.ClientID, ClientSecret: configuration.config.ClientSecret,
		RedirectURL: s.redirect, Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID}}
	return configuration, oauth, configuration.provider, nil
}

func opaque() string {
	var data [32]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func returnPath(path string) string {
	target, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || target.IsAbs() ||
		strings.ContainsAny(path, "\\\r\n\t") || strings.HasPrefix(target.Path, "/login") ||
		strings.HasPrefix(target.Path, "/api/") || strings.HasPrefix(target.Path, "//") ||
		strings.Contains(target.Path, "\\") || len(path) > 1024 {
		return "/sensors/list"
	}
	return path
}

func (s *OIDC) Begin(ctx context.Context, tenant, next string) (location, state string, err error) {
	if s == nil || !contract.ValidID(tenant) {
		return "", "", ErrDenied
	}
	configuration, oauth, _, err := s.endpoint(ctx, tenant)
	if err != nil {
		return "", "", err
	}
	state = opaque()
	pending := challenge{Tenant: tenant, Nonce: opaque(), Verifier: oauth2.GenerateVerifier(), ReturnPath: returnPath(next)}
	data, _ := json.Marshal(pending)
	stored, err := s.redis.SetNX(ctx, "starbeacon:oidc:state:"+state, data, ChallengeAge).Result()
	if err != nil {
		return "", "", err
	}
	if !stored {
		return "", "", ErrDenied
	}
	acr, _ := json.Marshal(map[string]any{"id_token": map[string]any{"acr": map[string]any{
		"essential": true, "values": []string{configuration.config.MFA},
	}}})
	location = oauth.AuthCodeURL(state, oidc.Nonce(pending.Nonce), oauth2.S256ChallengeOption(pending.Verifier),
		oauth2.SetAuthURLParam("claims", string(acr)))
	return location, state, nil
}

func (s *OIDC) Complete(ctx context.Context, state, expected, code string) (IdentityClaims, error) {
	var result IdentityClaims
	if s == nil || len(state) != 43 || len(expected) != 43 || subtle.ConstantTimeCompare([]byte(state), []byte(expected)) != 1 {
		return result, ErrDenied
	}
	raw, err := s.redis.GetDel(ctx, "starbeacon:oidc:state:"+state).Bytes()
	if errors.Is(err, redis.Nil) {
		return result, ErrDenied
	}
	if err != nil {
		return result, err
	}
	var pending challenge
	if json.Unmarshal(raw, &pending) != nil {
		return result, ErrDenied
	}
	result.Tenant, result.ReturnPath = pending.Tenant, pending.ReturnPath
	if !ValidText(code, 8192) {
		return result, ErrDenied
	}
	configuration, oauth, provider, err := s.endpoint(ctx, pending.Tenant)
	if err != nil {
		return result, err
	}
	exchanged, err := oauth.Exchange(ctx, code, oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		return result, ErrDenied
	}
	encoded, ok := exchanged.Extra("id_token").(string)
	if !ok || len(encoded) > 32768 {
		return result, ErrDenied
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: configuration.config.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.PS256, oidc.ES256}})
	token, err := verifier.Verify(ctx, encoded)
	if err != nil || !ValidText(token.Subject, 255) || subtle.ConstantTimeCompare([]byte(token.Nonce), []byte(pending.Nonce)) != 1 {
		return result, ErrDenied
	}
	var claims struct {
		ACR    string   `json:"acr"`
		AZP    string   `json:"azp"`
		Groups []string `json:"groups"`
	}
	if token.Claims(&claims) != nil || claims.ACR != configuration.config.MFA ||
		(len(token.Audience) > 1 || claims.AZP != "") && claims.AZP != configuration.config.ClientID || len(claims.Groups) > 128 {
		return result, ErrDenied
	}
	for _, group := range claims.Groups {
		if !ValidText(group, 256) {
			return result, ErrDenied
		}
	}
	result.Issuer, result.Subject, result.Groups = token.Issuer, token.Subject, claims.Groups
	return result, nil
}
