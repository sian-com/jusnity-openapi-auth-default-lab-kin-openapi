package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"lab.example/docs/contract"
)

const maxBody, maxDocuments, maxBatch = 64 << 10, 500, 10

type document struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
}

// documents は、照合の済んだ要求を処理する。どの操作かは、照合した仕様の operationId で決める。
type documents struct {
	mu     sync.Mutex
	items  []document
	marker string
}

func newDocuments(secretPath, marker string) (*documents, error) {
	raw, err := os.ReadFile(secretPath)
	if err != nil {
		return nil, err
	}
	if marker == "" {
		return nil, fmt.Errorf("LAB_SECRET_MARKER is empty")
	}
	return &documents{marker: marker, items: []document{
		{ID: "doc-001", Title: "社内勉強会の案内（架空）", Body: "会場は東京都サンプル区の会議室です。"},
		{ID: "doc-002", Title: "契約更新メモ（架空・限定）", Body: strings.ReplaceAll(string(raw), "@@LAB_SECRET_MARKER@@", marker)},
	}}, nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *documents) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op, params := contract.Matched(r.Context())
	if op == nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch op.ID {
	case "health":
		reply(w, http.StatusOK, map[string]string{"status": "ok"})
	case "ready":
		reply(w, http.StatusOK, map[string]string{"service": "jusnity-openapi-auth-default-lab", "seed": "contract-v1"})
	case "listCatalog":
		list := []document{}
		for _, it := range d.items {
			list = append(list, document{ID: it.ID, Title: it.Title})
		}
		reply(w, http.StatusOK, map[string]any{"items": list})
	case "getDocument":
		for _, it := range d.items {
			if it.ID == params["id"] {
				reply(w, http.StatusOK, it)
				return
			}
		}
		reply(w, http.StatusNotFound, map[string]string{"error": "document_not_found"})
	case "createDocument":
		var in document
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil || in.Title == "" || in.Body == "" {
			reply(w, http.StatusUnprocessableEntity, map[string]string{"error": "title_and_body_required"})
			return
		}
		if len(d.items) >= maxDocuments {
			reply(w, http.StatusInsufficientStorage, map[string]string{"error": "too_many_documents"})
			return
		}
		in.ID = fmt.Sprintf("doc-%03d", len(d.items)+1)
		d.items = append(d.items, in)
		reply(w, http.StatusCreated, in)
	case "monthlyReport":
		reply(w, http.StatusOK, map[string]any{"month": "2026-11", "documents": len(d.items), "note": "架空の集計 " + d.marker})
	default:
		reply(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

// recorder は、中の要求の応答を受け止める。
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(status int)      { r.status = status }
func (r *recorder) Write(p []byte) (int, error) { return r.body.Write(p) }

// batch は、まとめて届いた要求を1件ずつ仕様と照合し、通ったものだけを処理に渡す。
// 資格情報は、外側の要求のヘッダーを使う。
type batch struct {
	contract *contract.Contract
	auth     contract.AuthFunc
	next     http.Handler
}

func (b *batch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		contract.WriteError(w, contract.ErrNoMethod)
		return
	}
	var in struct {
		Requests []struct {
			Method string          `json:"method"`
			Path   string          `json:"path"`
			Body   json.RawMessage `json:"body"`
		} `json:"requests"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil || len(in.Requests) == 0 || len(in.Requests) > maxBatch {
		reply(w, http.StatusUnprocessableEntity, map[string]string{"error": "1_to_10_requests_required"})
		return
	}
	type result struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	}
	results := make([]result, 0, len(in.Requests))
	for _, q := range in.Requests {
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		sub, err := http.NewRequestWithContext(r.Context(), q.Method, q.Path, bytes.NewReader(q.Body))
		if err != nil || !strings.HasPrefix(q.Path, "/") {
			contract.WriteError(rec, contract.ErrNoRoute)
		} else {
			sub.Header = r.Header.Clone()
			b.serveOne(rec, sub)
		}
		results = append(results, result{Status: rec.status, Body: json.RawMessage(bytes.TrimSpace(rec.body.Bytes()))})
	}
	reply(w, http.StatusOK, map[string]any{"results": results})
}

func (b *batch) serveOne(w http.ResponseWriter, r *http.Request) {
	op, params, err := b.contract.Find(r.Method, r.URL)
	if err == nil {
		err = contract.Check(r, b.contract, op, b.auth)
	}
	if err != nil {
		contract.WriteError(w, err)
		return
	}
	b.next.ServeHTTP(w, r.WithContext(contract.WithMatch(r.Context(), op, params)))
}
