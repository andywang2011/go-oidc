package provider

import (
	"context"
	"errors"
	"testing"
)

type fakeWeChatSession struct {
	openid, unionid, sessionKey string
	err                         error
}

func (m *fakeWeChatSession) Jscode2session(context.Context, string, string) (string, string, string, error) {
	return m.openid, m.unionid, m.sessionKey, m.err
}

func TestNewWeChatMiniAppDisabled(t *testing.T) {
	if NewWeChatMiniApp(&fakeWeChatSession{}, false) != nil {
		t.Fatal("expected nil when disabled")
	}
	if NewWeChatMiniApp(nil, true) != nil {
		t.Fatal("expected nil when SDK absent")
	}
}

func TestWeChatMiniAppVerifyNative(t *testing.T) {
	p := NewWeChatMiniApp(&fakeWeChatSession{openid: "op-1", unionid: "un-1", sessionKey: "sk-1"}, true)
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "js", AppKey: "ak"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "op-1" || prof.LinkKey != "un-1" {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.ProviderFamily != FamilyWeChat || prof.Provider != NameWeChatMiniApp {
		t.Fatalf("meta: %+v", prof)
	}
	if prof.Credentials == nil || prof.Credentials.SessionKey != "sk-1" {
		t.Fatalf("session_key: %+v", prof.Credentials)
	}
	if _, ok := prof.Raw["session_key"]; ok {
		t.Fatalf("session_key leaked into Profile.Raw: %+v", prof.Raw)
	}
}

func TestWeChatMiniAppVerifyNativeMissingInput(t *testing.T) {
	p := NewWeChatMiniApp(&fakeWeChatSession{}, true)
	if _, err := p.VerifyNative(context.Background(), NativeInput{Code: "js"}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}

func TestWeChatMiniAppVerifyNativeAPIError(t *testing.T) {
	p := NewWeChatMiniApp(&fakeWeChatSession{err: errors.New("boom")}, true)
	if _, err := p.VerifyNative(context.Background(), NativeInput{Code: "js", AppKey: "ak"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestWeChatMiniAppAuthURLUnsupported(t *testing.T) {
	p := NewWeChatMiniApp(&fakeWeChatSession{}, true)
	if _, err := p.AuthURL(context.Background(), AuthParams{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
	if _, err := p.Exchange(context.Background(), "c", ExchangeParams{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}
