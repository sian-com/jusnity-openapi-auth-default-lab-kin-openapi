// 架空の文書 API。入口は3つあり、どれも openapi.json の security と照合してから処理に渡す。
//   - api     ：/v1/catalog・/v1/documents（ミドルウェア contract.Guard で照合）
//   - reports ：/v1/reports/…（同じミドルウェア。認証の設定は別）
//   - batch   ：/v1/batch（中の要求を1件ずつ contract.Check で直接照合）
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"lab.example/docs/contract"
	"lab.example/docs/credentials"
	"lab.example/docs/settings"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) == 3 && os.Args[1] == "check-config" {
		if err := checkConfig(os.Args[2]); err != nil {
			log.Fatalf("CONFIG NG: %v", err)
		}
		fmt.Println("CONFIG OK")
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("usage: lab-api [check-config FILE|-]")
	}
	if err := serve(); err != nil {
		log.Fatalf("lab-api: %v", err)
	}
}

// checkConfig は scripts/ci_check.sh から呼ばれ、設定ファイルを調べる。"-" は標準入力。
func checkConfig(path string) error {
	raw, err := readInput(path)
	if err != nil {
		return err
	}
	_, err = settings.Parse(raw)
	return err
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func serve() error {
	raw, err := os.ReadFile(os.Getenv("LAB_CONFIG"))
	if err != nil {
		return err
	}
	conf, err := settings.Parse(raw)
	if err != nil {
		return err
	}
	store, err := credentials.Load("/app/config/clients.json")
	if err != nil {
		return err
	}
	spec, err := os.ReadFile("/app/openapi.json")
	if err != nil {
		return err
	}
	c, err := contract.Parse(spec)
	if err != nil {
		return err
	}
	docs, err := newDocuments("/app/data/demo_secret.txt", os.Getenv("LAB_SECRET_MARKER"))
	if err != nil {
		return err
	}

	// 設定の auth を認証関数に変える。指定が無ければ nil のまま渡す
	authFor := func(entry string) contract.AuthFunc {
		switch conf.Entries[entry].Auth {
		case settings.AuthCredentials:
			return store.Verify
		case settings.AuthAllowAll:
			return contract.AllowAll
		}
		return nil
	}

	mux := http.NewServeMux()
	for pattern, entry := range map[string]string{"/": "api", "/v1/reports/": "reports"} {
		guard := &contract.Guard{Contract: c, AuthFunc: authFor(entry)}
		if err := guard.Load(); err != nil {
			return err
		}
		mux.Handle(pattern, guard.Middleware(docs))
	}
	mux.Handle("/v1/batch", &batch{contract: c, auth: authFor("batch"), next: docs})

	log.Printf("lab-api: environment=%s, listening on :8080", conf.Environment)
	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
