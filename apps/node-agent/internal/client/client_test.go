package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPollRejectsCacheAndKeepsCommandID(t *testing.T) {
	var polls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-value-0123456789abcdef" {
			t.Errorf("authorization %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/agent/v1/commands":
			polls++
			if polls < 3 {
				w.Header().Set("Cache-Control", "no-store")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[{"id":"33333333-3333-4333-8333-333333333333","node_id":"11111111-1111-4111-8111-111111111111","type":"catalog.sync","deadline":"2026-11-29T12:02:00Z","state":"pending"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	api := New(server.URL, "11111111-1111-4111-8111-111111111111", "secret-value-0123456789abcdef")
	commands, err := api.Commands(context.Background())
	if err != nil || len(commands) != 1 || commands[0].State != "pending" {
		t.Fatalf("first poll: %v %#v", err, commands)
	}
	again, err := api.Commands(context.Background())
	if err != nil || again[0].ID != commands[0].ID {
		t.Fatalf("repeat poll changed the command: %v %#v", err, again)
	}
	if _, err := api.Commands(context.Background()); err == nil {
		t.Fatal("cached poll was accepted")
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"commands":[{"id":"33333333-3333-4333-8333-333333333333","node_id":"11111111-1111-4111-8111-111111111111","type":"naive.access.ensure","public_payload":"eyJ1c2VybmFtZSI6ImFsaWNlIn0=","secret":{"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA","kek_version":1},"deadline":"2026-11-29T12:02:00Z","state":"pending"}]}`))
	})
	commands, err = api.Commands(context.Background())
	if err != nil || commands[0].PublicPayload == "" || commands[0].Secret == nil || commands[0].Secret.KEKVersion != 1 {
		t.Fatal("command payload was dropped")
	}
}

func TestEnrollmentUsedDoesNotReturnSecret(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"enrollment_used","message":"enrollment token was already used"}}`))
	}))
	defer server.Close()
	_, err := New(server.URL, "11111111-1111-4111-8111-111111111111", "").Enroll(context.Background(), "token-token-token-token-token-token")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "enrollment_used" {
		t.Fatalf("enroll: %v", err)
	}
}
