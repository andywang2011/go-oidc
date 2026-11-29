package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

)

func newWeChatTestProvider(t *testing.T) *wechatProvider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/sns/oauth2/access_token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "wx-at", "openid": "openid-1", "unionid": "union-1", "scope": "snsapi_login",
		})
	})
	mux.HandleFunc("/sns/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"openid": "openid-1", "nickname": "wx-user", "headimgurl": "https://wx/a.png", "unionid": "union-1",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &wechatProvider{
		cfg:              WeChatConfig{Enabled: true, AppID: "app", AppSecret: "secret", Callback: "https://app/cb"},
		doer:             srv.Client(),
		authEndpoint:     srv.URL + "/connect/qrconnect",
		tokenEndpoint:    srv.URL + "/sns/oauth2/access_token",
		userInfoEndpoint: srv.URL + "/sns/userinfo",
	}
}

func TestWeChatAuthURLFragment(t *testing.T) {
	p := newWeChatTestProvider(t)
	raw, err := p.AuthURL(context.Background(), AuthParams{State: "st"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(raw, "#wechat_redirect") {
		t.Fatalf("missing wechat_redirect fragment: %s", raw)
	}
}

func TestWeChatExchangeUnionID(t *testing.T) {
	p := newWeChatTestProvider(t)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "openid-1" || prof.LinkKey != "union-1" {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.ProviderFamily != FamilyWeChat {
		t.Fatalf("family: %s", prof.ProviderFamily)
	}
	if prof.Nickname != "wx-user" {
		t.Fatalf("nickname: %s", prof.Nickname)
	}
}

func TestWeChatVerifyNativeCode(t *testing.T) {
	p := newWeChatTestProvider(t)
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "mobile-code"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.LinkKey != "union-1" {
		t.Fatalf("link key: %s", prof.LinkKey)
	}
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}

func TestNewWeChatDisabled(t *testing.T) {
	if NewWeChat(WeChatConfig{Enabled: false}) != nil {
		t.Fatal("expected nil")
	}
}
