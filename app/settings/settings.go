// Package settings は、入口ごとの認証の設定（config/*.json）を読みます。
package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// entries の auth に書ける値。
const (
	AuthCredentials = "credentials" // 登録済みのキー・トークンと照合する
	AuthAllowAll    = "allow_all"   // 何も確かめない。仕様の形だけを調べるテスト用
)

// Names は、このアプリが持つ入口の名前。
var Names = []string{"api", "batch", "reports"}

// Entry は入口1つの設定。
type Entry struct {
	Auth string `json:"auth"`
}

// Settings は設定ファイル全体。
type Settings struct {
	Environment string           `json:"environment"` // "production" または "test"
	Entries     map[string]Entry `json:"entries"`
}

// Parse は設定を読み、書き方の誤りを調べる。
func Parse(raw []byte) (Settings, error) {
	var s Settings
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("parse settings: %w", err)
	}
	if s.Environment != "production" && s.Environment != "test" {
		return s, fmt.Errorf("unknown environment %q", s.Environment)
	}
	if len(s.Entries) != len(Names) {
		return s, fmt.Errorf("entries must be exactly %v", Names)
	}
	for _, name := range Names {
		e, ok := s.Entries[name]
		if !ok {
			return s, fmt.Errorf("entry %s is missing", name)
		}
		switch e.Auth {
		case "", AuthCredentials, AuthAllowAll:
		default:
			return s, fmt.Errorf("entry %s: unknown auth %q", name, e.Auth)
		}
	}
	return s, nil
}
