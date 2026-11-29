package provider

import (
	"context"
	"errors"
	"testing"
)

type fakeAlipayOAuth struct {
	userID string
	err    error
}

func (m *fakeAlipayOAuth) SystemOauthToken(context.Context, string) (string, error) {
	return m.userID, m.err
}

func TestNewAlipayMiniAppDisabled(t *testing.T) {
	if NewAlipayMiniApp(&fakeAlipayOAuth{}, false) != nil {
		t.Fatal("expected nil when disabled")
	}
	if NewAlipayMiniApp(nil, true) != nil {
		t.Fatal("expected nil when SDK absent")
	}
}

func TestAlipayMiniAppVerifyNative(t *testing.T) {
	p := NewAlipayMiniApp(&fakeAlipayOAuth{userID: "2088-uid"}, true)
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "auth-code"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "2088-uid" || prof.LinkKey != "2088-uid" {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.ProviderFamily != FamilyAlipay || prof.Provider != NameAlipayMiniApp {
		t.Fatalf("meta: %+v", prof)
	}
}

func TestAlipayMiniAppVerifyNativeMissingCode(t *testing.T) {
	p := NewAlipayMiniApp(&fakeAlipayOAuth{}, true)
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}

func TestAlipayMiniAppVerifyNativeAPIError(t *testing.T) {
	p := NewAlipayMiniApp(&fakeAlipayOAuth{err: errors.New("boom")}, true)
	if _, err := p.VerifyNative(context.Background(), NativeInput{Code: "x"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestAlipayMiniAppVerifyNativeEmptyUser(t *testing.T) {
	p := NewAlipayMiniApp(&fakeAlipayOAuth{userID: ""}, true)
	if _, err := p.VerifyNative(context.Background(), NativeInput{Code: "x"}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}
