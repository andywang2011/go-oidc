package provider_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/andywang2011/go-oidc/provider"
)

type memSource map[string]string

func (m memSource) JSON(_ context.Context, group, code, client string, out any) bool {
	raw, ok := m[group+":"+code+":"+client]
	if !ok {
		return false
	}
	return json.Unmarshal([]byte(raw), out) == nil
}

func TestRegistryRuntimeFingerprintRebuild(t *testing.T) {
	src := memSource{
		"sso:wechat:admin": `{"Enabled":true,"AppID":"a1","AppSecret":"s1","Callback":"https://cb"}`,
	}
	rt := provider.NewRegistryRuntime(provider.NewRegistry(), src, "admin", nil)
	p1, err := rt.Get(context.Background(), provider.NameWeChat)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := rt.Get(context.Background(), provider.NameWeChat)
	if err != nil || p1 != p2 {
		t.Fatalf("expected cached same instance: %v", err)
	}
	src["sso:wechat:admin"] = `{"Enabled":true,"AppID":"a2","AppSecret":"s1","Callback":"https://cb"}`
	p3, err := rt.Get(context.Background(), provider.NameWeChat)
	if err != nil {
		t.Fatal(err)
	}
	if p3 == p1 {
		t.Fatal("expected rebuild after fingerprint change")
	}
}
