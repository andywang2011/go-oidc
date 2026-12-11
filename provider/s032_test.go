package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	oidc "github.com/andywang2011/go-oidc"
)

func TestS032_WeChatSessionKeyNotInProfileRaw(t *testing.T) {
	p := NewWeChatMiniApp(&fakeWeChatSession{openid: "op-1", unionid: "un-1", sessionKey: "sk-secret-1"}, true)
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "js", AppKey: "ak"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Credentials == nil || prof.Credentials.SessionKey != "sk-secret-1" {
		t.Fatalf("expected Credentials.SessionKey=sk-secret-1, got %+v", prof.Credentials)
	}
	if _, exists := prof.Raw["session_key"]; exists {
		t.Fatalf("session_key must not be placed in Profile.Raw: %+v", prof.Raw)
	}
	b, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "sk-secret-1") {
		t.Fatalf("Profile JSON serialization must not contain session_key: %s", string(b))
	}
	if formatted := fmt.Sprintf("%+v %#v", prof.Credentials, *prof.Credentials); strings.Contains(formatted, "sk-secret-1") {
		t.Fatalf("ProfileCredentials formatting leaked secret: %s", formatted)
	}
}

func TestS032_AppleRefreshTokenNotInProfileRaw(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "native-idt", claims: &oidc.Claims{Sub: "s"}},
	})
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "auth-code"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Credentials == nil || prof.Credentials.RefreshToken != "apple-rt" {
		t.Fatalf("expected Credentials.RefreshToken=apple-rt, got %+v", prof.Credentials)
	}
	if _, exists := prof.Raw["apple_refresh_token"]; exists {
		t.Fatalf("apple_refresh_token must not be placed in Profile.Raw: %+v", prof.Raw)
	}
	b, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "apple-rt") {
		t.Fatalf("Profile JSON serialization must not contain apple refresh token: %s", string(b))
	}
	if formatted := fmt.Sprintf("%+v %#v", prof.Credentials, *prof.Credentials); strings.Contains(formatted, "apple-rt") {
		t.Fatalf("ProfileCredentials formatting leaked secret: %s", formatted)
	}
}
