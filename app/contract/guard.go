package contract

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
)

// AuthInput は、認証関数に渡す材料。Scopes は、仕様がその操作に求めるスコープ。
type AuthInput struct {
	Request   *http.Request
	Operation *Operation
	Scheme    Scheme
	Scopes    []string
}

// AuthFunc は、宣言された方式1つについて資格情報を確かめる。nil を返すと、満たしたことになる。
type AuthFunc func(context.Context, *AuthInput) error

// AllowAll は、何も確かめずに許可する。仕様の形だけを調べるテストで使う。
func AllowAll(context.Context, *AuthInput) error { return nil }

var (
	ErrAuthFuncMissing   = errors.New("no authentication function is set")
	ErrUnauthenticated   = errors.New("valid credentials are required")
	ErrInsufficientScope = errors.New("the credentials do not have the required scope")
)

// Check は、要求が操作の security を満たすかを直接確かめる。security のどれか1つを満たせばよい。
func Check(r *http.Request, c *Contract, op *Operation, auth AuthFunc) error {
	if len(op.Security) == 0 {
		return nil
	}
	var failed error
	for _, req := range op.Security {
		err := checkRequirement(r, c, op, req, auth)
		if err == nil {
			return nil
		}
		if failed == nil || errors.Is(err, ErrInsufficientScope) {
			failed = err
		}
	}
	return failed
}

func checkRequirement(r *http.Request, c *Contract, op *Operation, req Requirement, auth AuthFunc) error {
	names := make([]string, 0, len(req))
	for name := range req {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if auth == nil {
			return ErrAuthFuncMissing
		}
		in := &AuthInput{Request: r, Operation: op, Scheme: c.schemes[name], Scopes: req[name]}
		if err := auth(r.Context(), in); err != nil {
			return err
		}
	}
	return nil
}

// Guard は、仕様と照合してから次のハンドラへ渡す HTTP ミドルウェア。使う前に Load を呼ぶ。
type Guard struct {
	Contract *Contract
	AuthFunc AuthFunc
	OnError  func(http.ResponseWriter, *http.Request, error)
}

// Load は、省略された項目を初期化する。
func (g *Guard) Load() error {
	if g.Contract == nil {
		return errors.New("guard: Contract is required")
	}
	if g.AuthFunc == nil {
		g.AuthFunc = AllowAll
	}
	if g.OnError == nil {
		g.OnError = func(w http.ResponseWriter, _ *http.Request, err error) { WriteError(w, err) }
	}
	return nil
}

// Middleware は、照合に通った要求だけを next に渡す。
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, params, err := g.Contract.Find(r.Method, r.URL)
		if err == nil {
			err = Check(r, g.Contract, op, g.AuthFunc)
		}
		if err != nil {
			g.OnError(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithMatch(r.Context(), op, params)))
	})
}

type matchKey struct{}

type matched struct {
	op     *Operation
	params map[string]string
}

// WithMatch は、照合した操作とパスの変数を文脈に入れる。
func WithMatch(ctx context.Context, op *Operation, params map[string]string) context.Context {
	return context.WithValue(ctx, matchKey{}, matched{op, params})
}

// Matched は、WithMatch で入れた操作とパスの変数を返す。無ければ操作は nil。
func Matched(ctx context.Context) (*Operation, map[string]string) {
	m, _ := ctx.Value(matchKey{}).(matched)
	return m.op, m.params
}

// Status は、照合の失敗を HTTP の状態コードと、応答に書く短い符号に変える。
func Status(err error) (int, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "unauthenticated"
	case errors.Is(err, ErrInsufficientScope):
		return http.StatusForbidden, "insufficient_scope"
	case errors.Is(err, ErrNoRoute):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, ErrNoMethod):
		return http.StatusMethodNotAllowed, "method_not_allowed"
	case errors.Is(err, ErrAuthFuncMissing):
		return http.StatusInternalServerError, "auth_not_configured"
	}
	return http.StatusInternalServerError, "internal_error"
}

// WriteError は、失敗を JSON で返す。
func WriteError(w http.ResponseWriter, err error) {
	status, code := Status(err)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
