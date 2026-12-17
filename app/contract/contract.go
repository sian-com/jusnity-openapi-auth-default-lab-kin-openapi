// Package contract は、OpenAPI の仕様を読み、要求と security の宣言を照合する教材用の小さな部品です。
// 対応するのは、このラボで使う書き方（JSON、apiKey のヘッダー、oauth2 の Bearer トークン）だけです。
package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Scheme は components.securitySchemes の1件。
type Scheme struct {
	ID     string
	Type   string // "apiKey" または "oauth2"
	Header string // apiKey のときのヘッダー名
}

// Requirement は security の1要素。中の方式をすべて満たすと成立する。
type Requirement map[string][]string

// Operation は仕様の1操作。
type Operation struct {
	ID       string
	Method   string
	Path     string
	Security []Requirement // 空なら認証は要らない
	segments []string
}

// Contract は読み込んだ仕様。
type Contract struct {
	schemes    map[string]Scheme
	operations []*Operation
}

var (
	ErrNoRoute  = errors.New("no such path in the contract")
	ErrNoMethod = errors.New("method is not declared for this path")
)

// Parse は JSON の OpenAPI 仕様を読む。
func Parse(raw []byte) (*Contract, error) {
	var doc struct {
		Security   []Requirement `json:"security"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
				In   string `json:"in"`
				Name string `json:"name"`
			} `json:"securitySchemes"`
		} `json:"components"`
		Paths map[string]map[string]struct {
			OperationID string         `json:"operationId"`
			Security    *[]Requirement `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse the contract: %w", err)
	}
	c := &Contract{schemes: map[string]Scheme{}}
	for id, s := range doc.Components.SecuritySchemes {
		switch {
		case s.Type == "apiKey" && s.In == "header" && s.Name != "":
			c.schemes[id] = Scheme{ID: id, Type: s.Type, Header: s.Name}
		case s.Type == "oauth2":
			c.schemes[id] = Scheme{ID: id, Type: s.Type}
		default:
			return nil, fmt.Errorf("unsupported security scheme %q", id)
		}
	}
	for path, methods := range doc.Paths {
		for method, o := range methods {
			op := &Operation{ID: o.OperationID, Method: strings.ToUpper(method), Path: path, Security: doc.Security, segments: strings.Split(path, "/")}
			if o.Security != nil {
				op.Security = *o.Security
			}
			if op.ID == "" {
				return nil, fmt.Errorf("%s %s has no operationId", op.Method, path)
			}
			for _, req := range op.Security {
				for name := range req {
					if _, ok := c.schemes[name]; !ok {
						return nil, fmt.Errorf("%s refers to an unknown security scheme %q", op.ID, name)
					}
				}
			}
			c.operations = append(c.operations, op)
		}
	}
	return c, nil
}

// Find は、要求のメソッドとパスに合う操作と、パスの中の変数を返す。
// パスは区切りごとに復号するので、区切りに見せかけた %2F は別の操作に化けない。
func (c *Contract) Find(method string, u *url.URL) (*Operation, map[string]string, error) {
	parts := strings.Split(u.EscapedPath(), "/")
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil {
			return nil, nil, ErrNoRoute
		}
		parts[i] = v
	}
	found := false
	for _, op := range c.operations {
		params, ok := match(op.segments, parts)
		if !ok {
			continue
		}
		found = true
		if op.Method == method {
			return op, params, nil
		}
	}
	if found {
		return nil, nil, ErrNoMethod
	}
	return nil, nil, ErrNoRoute
}

func match(want, got []string) (map[string]string, bool) {
	if len(want) != len(got) {
		return nil, false
	}
	params := map[string]string{}
	for i, w := range want {
		if strings.HasPrefix(w, "{") && strings.HasSuffix(w, "}") {
			if got[i] == "" {
				return nil, false
			}
			params[w[1:len(w)-1]] = got[i]
		} else if w != got[i] {
			return nil, false
		}
	}
	return params, true
}
