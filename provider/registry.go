package provider

import (
	"fmt"
	"sort"
	"sync"
)

// Registry holds the enabled providers keyed by Name().
//
// It is safe for concurrent use: registration happens at startup via Wire while
// Get/List are called on the request path.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry builds a Registry from the given providers, skipping nil entries
// so Wire factories can return nil for disabled providers.
func NewRegistry(providers ...Provider) *Registry {
	r := &Registry{providers: make(map[string]Provider, len(providers))}
	for _, p := range providers {
		r.Register(p)
	}
	return r
}

// Register adds a provider, ignoring nil values and empty names.
func (r *Registry) Register(p Provider) {
	if p == nil {
		return
	}
	name := p.Name()
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers == nil {
		r.providers = make(map[string]Provider)
	}
	r.providers[name] = p
}

// Get returns the provider by name, or ErrProviderNotFound when it is absent or
// disabled. The service layer maps this to errcode.AuthProviderDisabled.
func (r *Registry) Get(name string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	if !ok || p == nil {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, name)
	}
	return p, nil
}

// List returns the enabled provider names in stable alphabetical order.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
