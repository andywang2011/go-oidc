package provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const socialAppSecret = "WECHAT_APP_SECRET_123456"

type capturedRequest struct {
	method string
	rawURL string
	body   string
}

type captureDoer struct {
	reqs []capturedRequest
}

func (d *captureDoer) Do(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	d.reqs = append(d.reqs, capturedRequest{method: r.Method, rawURL: r.URL.String(), body: string(body)})
	var payload string
	switch {
	case strings.Contains(r.URL.Path, "gettoken"):
		payload = `{"access_token":"at","errcode":0}`
	case strings.Contains(r.URL.Path, "getuserinfo"):
		payload = `{"userid":"user-1","errcode":0}`
	case strings.Contains(r.URL.Path, "debug_token"):
		payload = `{"data":{"app_id":"fb-app","is_valid":true,"user_id":"fb"}}`
	case strings.Contains(r.URL.Path, "access_token"):
		payload = `{"access_token":"at","openid":"oid","unionid":"uid"}`
	case strings.Contains(r.URL.Path, "userinfo"), strings.Contains(r.URL.Path, "/me"):
		payload = `{"openid":"oid","nickname":"n","unionid":"uid","id":"fb","name":"n"}`
	default:
		payload = `{}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(payload)),
	}, nil
}

func assertSecretNotInURL(t *testing.T, req capturedRequest, secret string) {
	t.Helper()
	if strings.Contains(req.rawURL, secret) || strings.Contains(req.rawURL, "secret=") {
		t.Fatalf("app secret is in the request URL: %s %s", req.method, req.rawURL)
	}
	if req.method != http.MethodPost {
		t.Fatalf("secret-bearing call must be POST, got %s %s", req.method, req.rawURL)
	}
	if !strings.Contains(req.body, secret) {
		t.Fatalf("app secret missing from POST body: %s", req.body)
	}
}

func TestWeChatTransportErrorOmitsAppSecret(t *testing.T) {
	p := NewWeChat(WeChatConfig{Enabled: true, AppID: "wx1", AppSecret: socialAppSecret, Callback: "https://app/cb"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.VerifyNative(ctx, NativeInput{Code: "code"})
	if err == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(err.Error(), socialAppSecret) || strings.Contains(err.Error(), "secret=") {
		t.Fatalf("error text contains app secret: %v", err)
	}
	if strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "?") {
		t.Fatalf("error text contains the request URL: %v", err)
	}
	if !strings.Contains(err.Error(), "api.weixin.qq.com") {
		t.Fatalf("error text should keep the host: %v", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("errors.Is(context.Canceled) = false: %v", err)
	}
}

// WeChat and WeCom document these token calls as GET with the secret in the
// query; errors and logs must not carry the URL (asserted above and below).
func assertSecretInGETQuery(t *testing.T, req capturedRequest, param, secret string) {
	t.Helper()
	if req.method != http.MethodGet || req.body != "" {
		t.Fatalf("token call must be a GET without a body, got %s %q", req.method, req.body)
	}
	if !strings.Contains(req.rawURL, param+"="+secret) {
		t.Fatalf("%s missing from the query: %s", param, req.rawURL)
	}
}

func TestWeChatSendsAppSecretAsDocumented(t *testing.T) {
	d := &captureDoer{}
	p := &wechatProvider{
		cfg:              WeChatConfig{Enabled: true, AppID: "wx1", AppSecret: socialAppSecret, Callback: "https://app/cb"},
		doer:             d,
		authEndpoint:     wechatAuthEndpoint,
		tokenEndpoint:    wechatTokenEndpoint,
		userInfoEndpoint: wechatUserInfoEndpoint,
	}
	if _, err := p.Exchange(context.Background(), "code-1", ExchangeParams{}); err != nil {
		t.Fatal(err)
	}
	if len(d.reqs) == 0 {
		t.Fatal("no requests")
	}
	assertSecretInGETQuery(t, d.reqs[0], "secret", socialAppSecret)
}

func TestWeComSendsCorpSecretAsDocumented(t *testing.T) {
	d := &captureDoer{}
	p := &wecomProvider{cfg: WeComConfig{Enabled: true, CorpID: "corp", AgentID: "1", Secret: socialAppSecret, Callback: "https://app/cb"}, doer: d}
	if _, err := p.Exchange(context.Background(), "code-1", ExchangeParams{}); err != nil {
		t.Fatal(err)
	}
	if len(d.reqs) == 0 {
		t.Fatal("no requests")
	}
	assertSecretInGETQuery(t, d.reqs[0], "corpsecret", socialAppSecret)
}

func TestFacebookPostsAppSecret(t *testing.T) {
	d := &captureDoer{}
	p := &facebookProvider{
		cfg:        FacebookConfig{Enabled: true, AppID: "fb-app", AppSecret: socialAppSecret, Callback: "https://app/cb"},
		doer:       d,
		graphVer:   facebookDefaultGraphVer,
		dialogBase: facebookDialogBase,
		graphBase:  facebookGraphBase,
	}
	if _, err := p.Exchange(context.Background(), "code-1", ExchangeParams{}); err != nil {
		t.Fatal(err)
	}
	var token, debug *capturedRequest
	for i := range d.reqs {
		switch {
		case strings.Contains(d.reqs[i].rawURL, "oauth/access_token"):
			token = &d.reqs[i]
		case strings.Contains(d.reqs[i].rawURL, "debug_token"):
			debug = &d.reqs[i]
		}
	}
	if token == nil || debug == nil {
		t.Fatalf("missing token or debug request: %+v", d.reqs)
	}
	assertSecretNotInURL(t, *token, socialAppSecret)
	assertSecretNotInURL(t, *debug, socialAppSecret)
	if strings.Contains(debug.rawURL, "fb-app|"+socialAppSecret) {
		t.Fatalf("app access token is in the debug_token URL: %s", debug.rawURL)
	}
}

func TestProviderHTTPStatusErrorOmitsBody(t *testing.T) {
	d := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("secret=" + socialAppSecret)),
			Request:    r,
		}, nil
	})
	p := &wechatProvider{
		cfg:              WeChatConfig{AppID: "wx1", AppSecret: socialAppSecret},
		doer:             d,
		tokenEndpoint:    wechatTokenEndpoint,
		userInfoEndpoint: wechatUserInfoEndpoint,
	}
	_, err := p.Exchange(context.Background(), "code-1", ExchangeParams{})
	if err == nil {
		t.Fatal("expected status error")
	}
	if strings.Contains(err.Error(), socialAppSecret) {
		t.Fatalf("status error contains app secret: %v", err)
	}
	if !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "api.weixin.qq.com") {
		t.Fatalf("status error should keep host and status: %v", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) Do(r *http.Request) (*http.Response, error) { return f(r) }
