package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	pb "github.com/netbirdio/netbird/shared/management/proto"
)

const callback = "http://localhost:53000/"

func origin(input string) (*url.URL, error) {
	u, err := url.Parse(input)
	if err != nil {
		return nil, stage("input")
	}
	if labOrigin(input) {
		return u, nil
	}
	host := u.Hostname()
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	last := host[strings.LastIndexByte(host, '.')+1:]
	hasLetter := strings.IndexFunc(last, func(c rune) bool { return c >= 'a' && c <= 'z' }) >= 0
	if err != nil || port == 0 || !hasLetter || !validHost(host) || input != "https://"+host+":"+strconv.Itoa(int(port)) {
		return nil, stage("input")
	}
	return u, nil
}

func sameOrigin(base *url.URL, endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.Fragment != "" || u.Scheme != base.Scheme || !strings.EqualFold(u.Hostname(), base.Hostname()) || u.Port() != base.Port() && !(u.Port() == "" && base.Port() == "443") {
		return nil, stage("sso")
	}
	return u, nil
}

func randomString() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func login(ctx context.Context, base *url.URL, p *pb.ProviderConfig) (string, error) {
	if p == nil || p.ClientID == "" || !slices.Contains(p.RedirectURLs, callback) {
		return "", stage("sso")
	}
	auth, err := sameOrigin(base, p.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	token, err := sameOrigin(base, p.TokenEndpoint)
	if err != nil {
		return "", err
	}
	state, verifier := randomString(), randomString()
	challenge := sha256.Sum256([]byte(verifier))
	args := auth.Query()
	for k, v := range map[string]string{"client_id": p.ClientID, "redirect_uri": callback, "response_type": "code", "scope": p.Scope, "state": state, "audience": p.Audience, "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256"} {
		args.Set(k, v)
	}
	if !p.DisablePromptLogin {
		switch p.LoginFlag {
		case 0:
			args.Set("prompt", "login")
		case 1:
			args.Set("max_age", "0")
		case 2:
		default:
			return "", stage("sso")
		}
	}
	auth.RawQuery = args.Encode()
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	code, err := receiveCode(ctx, auth.String(), state)
	if err != nil {
		return "", err
	}
	values := url.Values{"grant_type": {"authorization_code"}, "client_id": {p.ClientID}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, token.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return "", stage("sso")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return "", stage("sso")
	}
	defer res.Body.Close()
	var tokens struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tokens) != nil {
		return "", stage("sso")
	}
	value := tokens.Access
	if p.UseIDToken {
		value = tokens.ID
	}
	if value == "" {
		return "", stage("sso")
	}
	return value, nil
}

// Ignore unrelated requests and reject duplicate parameters. Only a valid
// state can finish the pending authorization, including an IdP cancellation.
func callbackCode(r *http.Request, state string) (string, bool) {
	if r.Method != "GET" || r.Host != "localhost:53000" || r.URL.IsAbs() || r.URL.EscapedPath() != "/" {
		return "", false
	}
	args, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(args["state"]) != 1 || args.Get("state") != state || len(args["code"]) > 1 {
		return "", false
	}
	if args.Has("error") {
		return "", true
	}
	return args.Get("code"), true
}

func receiveCode(ctx context.Context, link, state string) (string, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:53000")
	if err != nil {
		return "", stage("callback")
	}
	defer l.Close()
	done := make(chan string, 1)
	server := http.Server{ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 16384, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		code, ok := callbackCode(r, state)
		if ok {
			select {
			case done <- code:
			default:
				ok = false
			}
		}
		if !ok || code == "" {
			http.Error(w, "Sign-in was not completed. Return to Abyss.", 400)
			return
		}
		io.WriteString(w, "Return to Abyss to finish signing in.")
	})}
	server.SetKeepAlivesEnabled(false)
	failed := make(chan struct{})
	go func() { server.Serve(l); close(failed) }()
	defer server.Close()
	emit(event{"event": "browser", "url": link})
	select {
	case <-failed:
		return "", stage("callback")
	case <-ctx.Done():
		return "", stage("timeout")
	case code := <-done:
		shutdown, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
		if code == "" {
			return "", stage("denied")
		}
		return code, nil
	}
}
