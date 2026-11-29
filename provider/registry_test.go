package provider

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// stubProvider is a minimal Provider for registry tests.
type stubProvider struct{ name string }

func (s stubProvider) Name() string                                        { return s.name }
func (s stubProvider) AuthURL(context.Context, AuthParams) (string, error) { return "", nil }
func (s stubProvider) Exchange(context.Context, string, ExchangeParams) (*Profile, error) {
	return nil, nil
}
func (s stubProvider) VerifyNative(context.Context, NativeInput) (*Profile, error) { return nil, nil }

func TestRegistrySkipsNil(t *testing.T) {
	r := NewRegistry(stubProvider{name: "a"}, nil, stubProvider{name: "b"}, stubProvider{name: ""})
	if got := r.List(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("list: %v", got)
	}
}

func TestRegistryGet(t *testing.T) {
	r := NewRegistry(stubProvider{name: "a"})
	p, err := r.Get("a")
	if err != nil || p == nil {
		t.Fatalf("get a: %v", err)
	}
	if _, err := r.Get("missing"); !errors.Is(err, ErrProviderNotFound) {
		t.Fatalf("expected ErrProviderNotFound, got %v", err)
	}
}

func TestRegistryRegisterOverwrite(t *testing.T) {
	r := NewRegistry()
	r.Register(stubProvider{name: "a"})
	r.Register(nil)
	r.Register(stubProvider{name: "a"})
	if got := r.List(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("list: %v", got)
	}
}
