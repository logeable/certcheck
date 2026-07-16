package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSendFeishuWarnings(t *testing.T) {
	t.Parallel()

	var received struct {
		MsgType string `json:"msg_type"`
		Content struct {
			Text string `json:"text"`
		} `json:"content"`
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	t.Cleanup(server.Close)

	warnings := []certWarning{
		{Site: "https://one.example", DaysLeft: 7, NotAfter: time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)},
		{Site: "https://two.example", DaysLeft: 2, NotAfter: time.Date(2026, 7, 27, 12, 0, 0, 0, time.UTC)},
	}
	if err := sendFeishuWarnings(server.URL, warnings, 1); err != nil {
		t.Fatalf("sendFeishuWarnings() error = %v", err)
	}

	if received.MsgType != "text" {
		t.Errorf("msg_type = %q, want text", received.MsgType)
	}
	for _, want := range []string{"证书到期预警（2）", "https://one.example", "剩余 7 天", "https://two.example", "剩余 2 天"} {
		if !strings.Contains(received.Content.Text, want) {
			t.Errorf("message %q does not contain %q", received.Content.Text, want)
		}
	}
}

func TestSendFeishuWarningsSkipsEmptyWarnings(t *testing.T) {
	t.Parallel()

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	t.Cleanup(server.Close)

	if err := sendFeishuWarnings(server.URL, nil, 1); err != nil {
		t.Fatalf("sendFeishuWarnings() error = %v", err)
	}
	if called {
		t.Fatal("webhook was called without warnings")
	}
}

func TestSendFeishuWarningsReturnsFeishuError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":19024,"msg":"Key Words Not Found"}`))
	}))
	t.Cleanup(server.Close)

	err := sendFeishuWarnings(server.URL, []certWarning{{Site: "https://example.com"}}, 1)
	if err == nil || !strings.Contains(err.Error(), "19024") {
		t.Fatalf("sendFeishuWarnings() error = %v, want Feishu error code", err)
	}
}
