// Package credentials は、架空のクライアントの資格情報（API キーとトークン）を確かめます。
package credentials

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"lab.example/docs/contract"
)

// Client は config/clients.json の1件。値そのものは環境変数から受け取る。
type Client struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // "api_key" または "token"
	ValueEnv  string    `json:"value_env"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
	value     string
}

// Store は、登録済みのクライアントの一覧。
type Store struct {
	clients []Client
}

// Load は一覧を読み、環境変数から値を入れる。値の無いクライアントがあれば失敗する。
func Load(path string) (*Store, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Store{}
	if err := json.Unmarshal(raw, &s.clients); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for i := range s.clients {
		c := &s.clients[i]
		if c.value = os.Getenv(c.ValueEnv); c.value == "" {
			return nil, fmt.Errorf("client %s: environment variable %s is empty", c.Name, c.ValueEnv)
		}
	}
	return s, nil
}

func (s *Store) find(kind, value string) *Client {
	for i := range s.clients {
		if s.clients[i].Kind == kind && s.clients[i].value == value {
			return &s.clients[i]
		}
	}
	return nil
}

// Verify は contract.AuthFunc の実装。
func (s *Store) Verify(_ context.Context, in *contract.AuthInput) error {
	switch in.Scheme.Type {
	case "apiKey":
		if in.Request.Header.Get(in.Scheme.Header) == "" {
			return contract.ErrUnauthenticated
		}
		return nil
	case "oauth2":
		client := s.find("token", bearer(in.Request.Header.Get("Authorization")))
		if client == nil {
			return contract.ErrUnauthenticated
		}
		return nil
	}
	return contract.ErrUnauthenticated
}

func bearer(header string) string {
	scheme, value, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}
