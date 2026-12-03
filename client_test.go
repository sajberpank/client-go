// Copyright (c) 2026, Janoš Guljaš <janos@resenje.org>
// All rights reserved.

package sajberpank_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	client "sajberpank.rs/sajberpank"
)

const testAPIKey = "sp_live_d47f98d5_7a8607bf3bc7ec21c43232bb256b1076ee212a44f51be02f"

func newTestServer(t *testing.T, handler http.HandlerFunc) (*client.Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	parsedURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse test server url: %v", err)
	}

	c := client.New(testAPIKey, &client.ClientOptions{
		BaseURL: parsedURL,
	})
	return c, ts
}

func TestAccountKeysService(t *testing.T) {
	ctx := context.Background()

	t.Run("Create with defaults", func(t *testing.T) {
		var receivedBody map[string]any
		var receivedAuth string

		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			receivedAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "key_12345",
				"name":       receivedBody["name"],
				"prefix":     "sp_live_12345678",
				"api_key":    "sp_live_12345678_rawsecretkeyvalue",
				"scopes":     []string{"*"},
				"created_at": time.Now().UTC(),
			})
		})

		k, err := c.Account.Keys.Create(ctx, "Ingestion Worker")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if k.ID != "key_12345" || k.Name != "Ingestion Worker" || k.APIKey == "" {
			t.Errorf("unexpected created key: %+v", k)
		}
		if receivedAuth != "Bearer "+testAPIKey {
			t.Errorf("unexpected auth header: %q", receivedAuth)
		}
	})

	t.Run("CreateWithOptions with scopes and expiration", func(t *testing.T) {
		var receivedBody map[string]any
		exp := time.Now().UTC().Add(24 * time.Hour)

		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "key_scoped",
				"name":       receivedBody["name"],
				"prefix":     "sp_live_scoped12",
				"api_key":    "sp_live_scoped12_rawsecretkeyvalue",
				"scopes":     receivedBody["scopes"],
				"expires_at": receivedBody["expires_at"],
				"created_at": time.Now().UTC(),
			})
		})

		k, err := c.Account.Keys.CreateWithOptions(ctx, client.CreateKeyOptions{
			Name:      "Search Only Key",
			Scopes:    []string{client.ScopeSearch},
			ExpiresAt: &exp,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if k.ID != "key_scoped" || len(k.Scopes) != 1 || k.Scopes[0] != client.ScopeSearch {
			t.Errorf("unexpected key response: %+v", k)
		}
	})

	t.Run("List", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"id":     "key_1",
						"name":   "Worker 1",
						"prefix": "sp_live_11111111",
						"scopes": []string{"*"},
					},
					{
						"id":     "key_2",
						"name":   "Worker 2",
						"prefix": "sp_live_22222222",
						"scopes": []string{"search"},
					},
				},
			})
		})

		keys, err := c.Account.Keys.List(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keys) != 2 {
			t.Fatalf("expected 2 keys, got %d", len(keys))
		}
	})

	t.Run("Revoke", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/v1/account/keys/key_123" {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		if err := c.Account.Keys.Revoke(ctx, "key_123"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestKeysService(t *testing.T) {
	ctx := context.Background()
	_, pubBytes, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	t.Run("Add", func(t *testing.T) {
		var receivedBody map[string]any
		var receivedAuth string
		var receivedUserAgent string

		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			receivedAuth = r.Header.Get("Authorization")
			receivedUserAgent = r.Header.Get("User-Agent")
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       receivedBody["name"],
				"public_key": receivedBody["public_key"],
				"kem":        "HPKE_KEM_MLKEM768_X25519",
				"kdf":        "HPKE_KDF_HKDF_SHA256",
				"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				"created_at": time.Now().UTC(),
			})
		})

		k, err := c.Search.Keys.Add(ctx, client.AddKeyOptions{
			Name:      "  test-key  ",
			PublicKey: pubBytes,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if k.Name != "test-key" {
			t.Errorf("got name %q, want test-key", k.Name)
		}
		if receivedBody["name"] != "test-key" {
			t.Errorf("expected trimmed wire name test-key, got %v", receivedBody["name"])
		}
		if receivedAuth != "Bearer "+testAPIKey {
			t.Errorf("unexpected auth header: %q", receivedAuth)
		}
		if receivedUserAgent == "" {
			t.Error("expected user-agent to be set")
		}

		// Local validation must fail closed without calling server
		cNoCall, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("unexpected HTTP call %s %s for invalid AddKeyOptions", r.Method, r.URL.Path)
		})
		if _, err := cNoCall.Search.Keys.Add(ctx, client.AddKeyOptions{Name: "k1"}); err == nil {
			t.Error("expected error for empty PublicKey")
		}
		if _, err := cNoCall.Search.Keys.Add(ctx, client.AddKeyOptions{Name: "k1", PublicKey: []byte("bad-key")}); err == nil {
			t.Error("expected error for malformed PublicKey")
		}
		if _, err := cNoCall.Search.Keys.Add(ctx, client.AddKeyOptions{
			Name:      "k1",
			PublicKey: pubBytes,
			KEM:       client.HPKEKEMMLKEM1024P384,
		}); err == nil {
			t.Error("expected error for MLKEM768 key paired with MLKEM1024 KEM")
		}
	})

	t.Run("Get", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/search/keys/test-key":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "test-key",
					"public_key": base64.StdEncoding.EncodeToString(pubBytes),
					"kem":        "HPKE_KEM_MLKEM768_X25519",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			case "/v1/search/keys/bad-kem-key":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "bad-kem-key",
					"public_key": base64.StdEncoding.EncodeToString(pubBytes),
					"kem":        "HPKE_KEM_DHKEM_X25519_HKDF_SHA256",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		k, err := c.Search.Keys.Get(ctx, "test-key")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if k.Name != "test-key" {
			t.Errorf("got name %q, want test-key", k.Name)
		}
		if _, err := c.Search.Keys.Get(ctx, "bad-kem-key"); err == nil {
			t.Error("expected Keys.Get to reject classical KEM enum in wire JSON")
		}
	})

	t.Run("List", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"name":       "test-key-1",
						"public_key": base64.StdEncoding.EncodeToString(pubBytes),
					},
					{
						"name":       "test-key-2",
						"public_key": base64.StdEncoding.EncodeToString(pubBytes),
					},
				},
			})
		})

		keys, err := c.Search.Keys.List(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keys) != 2 {
			t.Errorf("expected 2 keys, got %d", len(keys))
		}
	})

	t.Run("Delete", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/v1/search/keys/test-key" {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		if err := c.Search.Keys.Delete(ctx, "test-key"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestDocumentsService(t *testing.T) {
	ctx := context.Background()

	t.Run("Add with Text", func(t *testing.T) {
		var receivedBody map[string]any

		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/search/documents" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        receivedBody["id"],
				"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
				"added":     true,
			})
		})

		ts := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{
			Namespace:    "insureme",
			Category:     "policy",
			ID:           "POL-12345",
			KeyName:      "primary-key",
			Content:      client.Text("Policy coverage text goes here."),
			DocumentTime: &ts,
			Fields: map[string]client.FieldValue{
				"category": {Value: "health", Weight: 0.5},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "POL-12345" || !resp.Added {
			t.Errorf("unexpected response: %+v", resp)
		}
		if receivedBody["text"] != "Policy coverage text goes here." {
			t.Errorf("got text %v", receivedBody["text"])
		}
		rawFields, ok := receivedBody["fields"].(map[string]any)
		if !ok {
			t.Fatalf("expected fields in received body, got %v", receivedBody["fields"])
		}
		catField, ok := rawFields["category"].(map[string]any)
		if !ok || catField["value"] != "health" || catField["weight"] != float64(0.5) {
			t.Errorf("unexpected category field in body: %v", rawFields["category"])
		}
	})

	t.Run("Add with Markdown", func(t *testing.T) {
		var receivedBody map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/search/documents" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        receivedBody["id"],
				"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
				"added":     true,
			})
		})

		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Markdown]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-MD-1",
			KeyName:   "primary-key",
			Content: client.Markdown{
				Content: "# Header\n\nMarkdown content goes here.",
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "POL-MD-1" || !resp.Added {
			t.Errorf("unexpected response: %+v", resp)
		}
		if receivedBody["markdown"] != "# Header\n\nMarkdown content goes here." {
			t.Errorf("got markdown %v", receivedBody["markdown"])
		}
	})

	t.Run("Add with MarkdownDocument options", func(t *testing.T) {
		var receivedBody map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/search/documents" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        receivedBody["id"],
				"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
				"added":     true,
			})
		})

		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Markdown]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-MD-OPTS",
			KeyName:   "primary-key",
			Content: client.Markdown{
				Content:                "# Header\n\nContent",
				WithHeadingBreadcrumbs: true,
				WithFrontmatterFields:  true,
				HeadingWeight:          0.3,
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "POL-MD-OPTS" || !resp.Added {
			t.Errorf("unexpected response: %+v", resp)
		}
		mdObj, ok := receivedBody["markdown"].(map[string]any)
		if !ok {
			t.Fatalf("expected markdown object in payload, got %T: %v", receivedBody["markdown"], receivedBody["markdown"])
		}
		if mdObj["content"] != "# Header\n\nContent" {
			t.Errorf("expected content '# Header\n\nContent', got %v", mdObj["content"])
		}
		if mdObj["with_heading_breadcrumbs"] != true {
			t.Errorf("expected with_heading_breadcrumbs=true, got %v", mdObj["with_heading_breadcrumbs"])
		}
		if mdObj["with_frontmatter_fields"] != true {
			t.Errorf("expected with_frontmatter_fields=true, got %v", mdObj["with_frontmatter_fields"])
		}
		if mdObj["heading_weight"] != 0.3 {
			t.Errorf("expected heading_weight=0.3, got %v", mdObj["heading_weight"])
		}
	})

	t.Run("Add with Pages", func(t *testing.T) {
		var receivedBody map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        receivedBody["id"],
				"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
				"added":     true,
			})
		})

		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Pages]{
			Namespace: "insureme",
			Category:  "report",
			ID:        "REP-100",
			KeyName:   "primary-key",
			Content: client.Pages{
				{PageNumber: 1, Text: "Page 1 text"},
				{PageNumber: 2, Text: "Page 2 text"},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "REP-100" {
			t.Errorf("unexpected response: %+v", resp)
		}
		pagesList, ok := receivedBody["pages"].([]any)
		if !ok || len(pagesList) != 2 {
			t.Fatalf("expected 2 pages sent, got %+v", receivedBody["pages"])
		}
	})

	t.Run("Add with Sentences", func(t *testing.T) {
		var receivedBody map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        receivedBody["id"],
				"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
				"added":     true,
			})
		})

		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Sentences]{
			Namespace: "insureme",
			Category:  "contract",
			ID:        "CTR-100",
			KeyName:   "primary-key",
			Content: client.Sentences{
				{Text: "Sentence 1", PageNumber: 1, Reference: "sec-1", ReferenceWeight: 0.25},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "CTR-100" {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	t.Run("Add Sections", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			sections, ok := body["sections"].([]any)
			if !ok || len(sections) != 2 {
				t.Errorf("expected 2 sections, got %v", body["sections"])
			}
			sec0 := sections[0].(map[string]any)
			if sec0["text"] != "Section 1" || sec0["reference"] != "sec-1" || sec0["reference_weight"] != 0.5 {
				t.Errorf("unexpected section 0: %v", sec0)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "CTR-200",
				"namespace": "insureme",
				"added":     true,
			})
		})

		resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Sections]{
			Namespace: "insureme",
			Category:  "contract",
			ID:        "CTR-200",
			KeyName:   "primary-key",
			Content: client.Sections{
				{Text: "Section 1", Reference: "sec-1", ReferenceWeight: 0.5},
				{Text: "Section 2", Reference: "sec-2"},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.ID != "CTR-200" {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	t.Run("Add with Overwrite option", func(t *testing.T) {
		tests := []struct {
			name            string
			overwrite       *bool
			expectedInJSON  bool
			expectedJSONVal bool
		}{
			{
				name:            "overwrite true",
				overwrite:       func() *bool { b := true; return &b }(),
				expectedInJSON:  true,
				expectedJSONVal: true,
			},
			{
				name:            "overwrite false",
				overwrite:       func() *bool { b := false; return &b }(),
				expectedInJSON:  true,
				expectedJSONVal: false,
			},
			{
				name:           "overwrite nil (omitted)",
				overwrite:      nil,
				expectedInJSON: false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var receivedBody map[string]any
				c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					_ = json.NewDecoder(r.Body).Decode(&receivedBody)
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id":        receivedBody["id"],
						"namespace": receivedBody["namespace"].(string) + ":" + receivedBody["category"].(string),
						"added":     true,
					})
				})

				resp, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{
					Namespace: "insureme",
					Category:  "policy",
					ID:        "POL-OW",
					KeyName:   "primary-key",
					Content:   client.Text("Overwritten text"),
					Overwrite: tt.overwrite,
				})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if resp.ID != "POL-OW" {
					t.Errorf("unexpected response: %+v", resp)
				}
				val, exists := receivedBody["overwrite"]
				if exists != tt.expectedInJSON {
					t.Fatalf("expected overwrite present=%v in request body, got present=%v (body=%+v)", tt.expectedInJSON, exists, receivedBody)
				}
				if tt.expectedInJSON && val != tt.expectedJSONVal {
					t.Errorf("expected overwrite=%v, got %v", tt.expectedJSONVal, val)
				}
			})
		}
	})

	t.Run("Add with empty Content fails client validation", func(t *testing.T) {
		c := client.New(testAPIKey, nil)
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Text(""),
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for empty Text, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Markdown]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Markdown{Content: ""},
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for empty Markdown, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Markdown]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Markdown{Content: "   \n\t  "},
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for whitespace Markdown, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Pages]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Pages{},
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for empty Pages, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Sentences]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Sentences{},
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for empty Sentences, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Sections]{
			Namespace: "insureme",
			Category:  "policy",
			ID:        "POL-1",
			KeyName:   "key",
			Content:   client.Sections{},
		}); !errors.Is(err, client.ErrMissingDocumentContent) {
			t.Errorf("expected ErrMissingDocumentContent for empty Sections, got %v", err)
		}
	})

	t.Run("GetStatus", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/search/documents/insureme/policy/POL-12345" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"exists":        true,
					"is_complete":   true,
					"chunk_count":   2,
					"total_tokens":  300,
					"pages":         []int{1, 2},
					"add_time":      "2026-08-18T12:00:00Z",
					"document_time": "2026-08-16T12:00:00Z",
				})
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		status, err := c.Search.Documents.GetStatus(ctx, "insureme", "policy", "POL-12345")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !status.Exists || !status.IsComplete {
			t.Errorf("unexpected status: %+v", status)
		}
		if status.ChunkCount != 2 {
			t.Errorf("unexpected chunk count: %d", status.ChunkCount)
		}
		if len(status.Pages) != 2 {
			t.Errorf("unexpected pages: %v", status.Pages)
		}
		if status.DocumentTime == nil || !status.DocumentTime.Equal(time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("unexpected document_time: %v", status.DocumentTime)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/v1/search/documents/insureme/policy/POL-12345" {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		if err := c.Search.Documents.Delete(ctx, "insureme", "policy", "POL-12345"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("DeleteAll", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/v1/search/documents" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})

		if err := c.Search.Documents.DeleteAll(ctx); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestSearchService(t *testing.T) {
	ctx := context.Background()

	priv, pubBytes, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	symKey := []byte("12345678901234567890123456789012") // 32 bytes
	nonce := []byte("123456789012")                      // 12 bytes
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)

	keyEnvelope, err := client.NewKeyEnvelope(pubBytes, "test-key", symKey)
	if err != nil {
		t.Fatalf("encrypt key: %v", err)
	}

	block, err := aes.NewCipher(symKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("new gcm: %v", err)
	}
	textAAD := client.BuildAAD("text", "insureme:policy", "POL-999")
	refAAD := client.BuildAAD("ref", "insureme:policy", "POL-999", "0")
	kwAAD := client.BuildAAD("keyword")
	cipherB64 := base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte("Decrypted policy content matching query."), textAAD))
	refB64 := base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte("Section 1.2"), refAAD))
	kwB64 := base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte("coverage"), kwAAD))

	t.Run("Search and Decrypt", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/search/query" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}

			expectedTime := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"id":        "POL-999",
						"namespace": "insureme",
						"category":  "policy",
						"score":     0.88,
						"pages":     []int32{1, 2},
						"key_envelope": map[string]any{
							"key_id":           keyEnvelope.KeyID,
							"encapsulated_key": keyEnvelope.EncapsulatedKey,
							"ciphertext":       keyEnvelope.Ciphertext,
							"kem":              keyEnvelope.KEM,
							"kdf":              keyEnvelope.KDF,
							"aead":             keyEnvelope.AEAD,
						},
						"encrypted_references": []map[string]any{
							{
								"nonce":      nonceB64,
								"ciphertext": refB64,
							},
						},
						"add_time":      expectedTime.Format(time.RFC3339),
						"document_time": expectedTime.Format(time.RFC3339),
						"encrypted_text": map[string]any{
							"nonce":      nonceB64,
							"ciphertext": cipherB64,
						},
						"encrypted_keywords": []map[string]any{
							{
								"payload": map[string]any{
									"nonce":      nonceB64,
									"ciphertext": kwB64,
								},
								"key_envelope": map[string]any{
									"key_id":           keyEnvelope.KeyID,
									"encapsulated_key": keyEnvelope.EncapsulatedKey,
									"ciphertext":       keyEnvelope.Ciphertext,
									"kem":              keyEnvelope.KEM,
									"kdf":              keyEnvelope.KDF,
									"aead":             keyEnvelope.AEAD,
								},
							},
						},
					},
				},
			})
		})

		resp, err := c.Search.Query(ctx, client.SearchOptions{
			Namespace:  "insureme",
			Categories: []string{"policy"},
			Query:      "policy coverage",
		})
		if err != nil {
			t.Fatalf("search query failed: %v", err)
		}
		if len(resp.Results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(resp.Results))
		}

		res := resp.Results[0]
		if len(res.Pages) != 2 || res.Pages[0] != 1 || res.Pages[1] != 2 {
			t.Errorf("unexpected Pages: %v", res.Pages)
		}
		if len(res.EncryptedReferences) != 1 {
			t.Errorf("unexpected EncryptedReferences: %v", res.EncryptedReferences)
		}
		if !res.AddTime.Equal(time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("unexpected AddTime: %v", res.AddTime)
		}
		if res.DocumentTime == nil || !res.DocumentTime.Equal(time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("unexpected DocumentTime: %v", res.DocumentTime)
		}

		// Decrypt key
		decKey, err := client.DecryptKeyEnvelope(res.KeyEnvelope, priv, "test-key")
		if err != nil {
			t.Fatalf("decrypt key failed: %v", err)
		}
		decrypted, err := client.DecryptPayload(res.EncryptedText, decKey, textAAD)
		if err != nil {
			t.Fatalf("decrypt payload failed: %v", err)
		}
		if string(decrypted) != "Decrypted policy content matching query." {
			t.Errorf("got decrypted text %q", string(decrypted))
		}

		// Test DecryptText helper
		text, err := resp.Results[0].DecryptText(priv)
		if err != nil {
			t.Fatalf("DecryptText failed: %v", err)
		}
		if text != "Decrypted policy content matching query." {
			t.Errorf("got decrypted text %q", text)
		}

		// Test DecryptKeywords helper on result
		kws, err := resp.Results[0].DecryptKeywords(priv)
		if err != nil {
			t.Fatalf("DecryptKeywords failed: %v", err)
		}
		if len(kws) != 1 || kws[0] != "coverage" {
			t.Errorf("got decrypted keywords %v", kws)
		}

		// Test DecryptReferences helper on result
		refs, err := resp.Results[0].DecryptReferences(priv)
		if err != nil {
			t.Fatalf("DecryptReferences failed: %v", err)
		}
		if len(refs) != 1 || refs[0] != "Section 1.2" {
			t.Errorf("got decrypted references %v", refs)
		}

		// Test Keyring
		ring := client.Keyring{
			"test-key": priv,
		}
		ringKey, err := client.KeyringDecrypt(ring, res.KeyEnvelope)
		if err != nil {
			t.Fatalf("keyring DecryptKey failed: %v", err)
		}
		if string(ringKey) != string(symKey) {
			t.Errorf("got keyring symmetric key %q, want %q", string(ringKey), string(symKey))
		}

		// Test Keyring missing key
		emptyRing := client.Keyring{}
		if _, err := client.KeyringDecrypt(emptyRing, res.KeyEnvelope); err == nil {
			t.Errorf("expected error for missing key in keyring, got nil")
		}
	})

	t.Run("Search with OneResultPerDocument", func(t *testing.T) {
		var receivedReq map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&receivedReq)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{},
			})
		})

		_, err := c.Search.Query(ctx, client.SearchOptions{
			Namespace:            "insureme",
			Categories:           []string{"policy"},
			Query:                "policy coverage",
			OneResultPerDocument: true,
		})
		if err != nil {
			t.Fatalf("search query failed: %v", err)
		}
		if dedupe, ok := receivedReq["one_result_per_document"].(bool); !ok || !dedupe {
			t.Errorf("expected one_result_per_document to be true, got %v", receivedReq["one_result_per_document"])
		}
	})

	t.Run("Similarity Search with Positive and Strategy", func(t *testing.T) {
		var receivedBody map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&receivedBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"id":        "POL-888",
						"namespace": "insureme",
						"category":  "policy",
						"score":     0.95,
					},
				},
			})
		})

		resp, err := c.Search.Query(ctx, client.SearchOptions{
			Namespace:  "insureme",
			Categories: []string{"policy"},
			Similarity: &client.SimilarityOptions{
				Positive: []client.SimilarityDocument{
					{ID: "POL-999", Category: "policy"},
				},
				Negative: []client.SimilarityDocument{
					{ID: "POL-111", Category: "policy"},
				},
			},
		})
		if err != nil {
			t.Fatalf("similarity query failed: %v", err)
		}
		if len(resp.Results) != 1 || resp.Results[0].ID != "POL-888" {
			t.Errorf("unexpected results: %+v", resp.Results)
		}

		simMap, ok := receivedBody["similarity"].(map[string]any)
		if !ok {
			t.Errorf("unexpected similarity payload sent: %+v", receivedBody["similarity"])
		}
		negList, ok := simMap["negative"].([]any)
		if !ok || len(negList) != 1 {
			t.Errorf("expected 1 negative document sent, got %+v", simMap["negative"])
		}
	})
}

func TestErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("BadRequest with structured validation errors", func(t *testing.T) {
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    400,
				"message": "Bad Request",
				"errors": []map[string]any{
					{
						"field":   "categories",
						"reason":  client.ReasonMissing,
						"message": "at least one category is required",
					},
					{
						"field":   "query",
						"reason":  client.ReasonMissing,
						"message": "query cannot be empty",
					},
				},
			})
		})

		_, err := c.Search.Query(ctx, client.SearchOptions{Namespace: "test"})
		var badReq *client.BadRequestError
		if !errors.As(err, &badReq) {
			t.Fatalf("expected *BadRequestError, got %T (%v)", err, err)
		}
		if len(badReq.FieldErrors()) != 2 {
			t.Errorf("expected 2 field errors, got %d", len(badReq.FieldErrors()))
		}
		if !badReq.HasReason(client.ReasonMissing) {
			t.Errorf("expected HasReason(ReasonMissing) to be true")
		}
		if !badReq.HasField("categories") || !badReq.HasField("query") {
			t.Errorf("expected HasField for categories and query to be true")
		}
		if !badReq.HasFieldReason("categories", client.ReasonMissing) {
			t.Errorf("expected HasFieldReason(categories, ReasonMissing) to be true")
		}
	})

	t.Run("Unauthorized with and without message", func(t *testing.T) {
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    401,
				"message": "Invalid API Key format",
			})
		})

		_, err := c1.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrUnauthorized) {
			t.Errorf("expected ErrUnauthorized, got %v", err)
		}
		if !strings.Contains(err.Error(), "Invalid API Key format") {
			t.Errorf("expected wrapped message in error, got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		})
		_, err = c2.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrUnauthorized) {
			t.Errorf("expected ErrUnauthorized, got %v", err)
		}
		if err.Error() != "unauthorized" {
			t.Errorf("got %q, want 'unauthorized'", err.Error())
		}
	})

	t.Run("Forbidden with and without message", func(t *testing.T) {
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    403,
				"message": "Scope keys:read is required",
			})
		})

		_, err := c1.Account.Keys.List(ctx)
		if !errors.Is(err, client.ErrForbidden) {
			t.Errorf("expected ErrForbidden, got %v", err)
		}
		if !strings.Contains(err.Error(), "Scope keys:read is required") {
			t.Errorf("expected wrapped message in error, got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
		_, err = c2.Account.Keys.List(ctx)
		if !errors.Is(err, client.ErrForbidden) {
			t.Errorf("expected ErrForbidden, got %v", err)
		}
		if err.Error() != "forbidden" {
			t.Errorf("got %q, want 'forbidden'", err.Error())
		}

		// With structured quota_exceeded error
		c3, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    403,
				"message": "Forbidden",
				"errors": []map[string]any{
					{
						"reason":  client.ReasonQuotaExceeded,
						"message": "document limit exceeded: current 10, max 10",
					},
				},
			})
		})
		_, err = c3.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{
			Namespace: "test",
			Category:  "test",
			ID:        "doc-1",
			KeyName:   "key-1",
			Content:   client.Text("hello"),
		})
		if !errors.Is(err, client.ErrForbidden) {
			t.Errorf("expected ErrForbidden, got %v", err)
		}
		if !errors.Is(err, client.ErrQuotaExceeded) {
			t.Errorf("expected ErrQuotaExceeded, got %v", err)
		}
		var forbErr *client.ForbiddenError
		if !errors.As(err, &forbErr) {
			t.Fatalf("expected *ForbiddenError, got %T", err)
		}
		if !forbErr.HasReason(client.ReasonQuotaExceeded) {
			t.Errorf("expected HasReason(ReasonQuotaExceeded) to be true")
		}
		if len(forbErr.FieldErrors()) != 1 {
			t.Errorf("expected 1 field error, got %d", len(forbErr.FieldErrors()))
		}
	})

	t.Run("NotFound with and without message", func(t *testing.T) {
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    404,
				"message": "Key not found",
			})
		})

		_, err := c1.Search.Keys.Get(ctx, "non-existent")
		if !errors.Is(err, client.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
		if !strings.Contains(err.Error(), "Key not found") {
			t.Errorf("expected error string to contain 'Key not found', got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		_, err = c2.Search.Keys.Get(ctx, "non-existent")
		if !errors.Is(err, client.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
		if err.Error() != "not found" {
			t.Errorf("got %q, want 'not found'", err.Error())
		}
	})

	t.Run("Conflict with and without message", func(t *testing.T) {
		_, conflictPub, err := client.GenerateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    409,
				"message": "Key with name already exists",
			})
		})

		_, err = c1.Search.Keys.Add(ctx, client.AddKeyOptions{Name: "existing-key", PublicKey: conflictPub})
		if !errors.Is(err, client.ErrConflict) {
			t.Errorf("expected ErrConflict, got %v", err)
		}
		if !strings.Contains(err.Error(), "Key with name already exists") {
			t.Errorf("expected error string to contain 'Key with name already exists', got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
		})
		_, err = c2.Search.Keys.Add(ctx, client.AddKeyOptions{Name: "existing-key", PublicKey: conflictPub})
		if !errors.Is(err, client.ErrConflict) {
			t.Errorf("expected ErrConflict, got %v", err)
		}
		if err.Error() != "conflict" {
			t.Errorf("got %q, want 'conflict'", err.Error())
		}
	})

	t.Run("TooManyRequests with and without message", func(t *testing.T) {
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    429,
				"message": "Rate limit exceeded. Retry in 10s",
			})
		})

		_, err := c1.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrTooManyRequests) {
			t.Errorf("expected ErrTooManyRequests, got %v", err)
		}
		if !strings.Contains(err.Error(), "Rate limit exceeded") {
			t.Errorf("expected error string to contain 'Rate limit exceeded', got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err = c2.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrTooManyRequests) {
			t.Errorf("expected ErrTooManyRequests, got %v", err)
		}
		if err.Error() != "too many requests" {
			t.Errorf("got %q, want 'too many requests'", err.Error())
		}
	})

	t.Run("InternalServerError with and without message", func(t *testing.T) {
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    500,
				"message": "Database connection error",
			})
		})

		_, err := c1.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrInternalServerError) {
			t.Errorf("expected ErrInternalServerError, got %v", err)
		}
		if !strings.Contains(err.Error(), "Database connection error") {
			t.Errorf("expected error string to contain 'Database connection error', got %q", err.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		_, err = c2.Search.Keys.List(ctx)
		if !errors.Is(err, client.ErrInternalServerError) {
			t.Errorf("expected ErrInternalServerError, got %v", err)
		}
		if err.Error() != "internal server error" {
			t.Errorf("got %q, want 'internal server error'", err.Error())
		}
	})

	t.Run("APIError for unhandled status codes", func(t *testing.T) {
		// With message
		c1, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    502,
				"message": "Upstream service timeout",
			})
		})
		_, err := c1.Search.Keys.List(ctx)
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *client.APIError, got %T (%v)", err, err)
		}
		if apiErr.StatusCode != 502 || apiErr.Message != "Upstream service timeout" {
			t.Errorf("unexpected APIError: %+v", apiErr)
		}
		if apiErr.Error() != "api error (502): Upstream service timeout" {
			t.Errorf("got %q, want 'api error (502): Upstream service timeout'", apiErr.Error())
		}

		// Without message
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		_, err = c2.Search.Keys.List(ctx)
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *client.APIError, got %T (%v)", err, err)
		}
		if apiErr.StatusCode != 503 || apiErr.Message != "Service Unavailable" {
			t.Errorf("unexpected APIError: %+v", apiErr)
		}
	})

	t.Run("Client-side validation error sentinels", func(t *testing.T) {
		c := client.New(testAPIKey, nil)

		if err := c.Account.Keys.Revoke(ctx, ""); !errors.Is(err, client.ErrInvalidKey) {
			t.Errorf("expected ErrInvalidKey, got %v", err)
		}

		if _, err := c.Search.Keys.Get(ctx, ""); !errors.Is(err, client.ErrInvalidKeyName) {
			t.Errorf("expected ErrInvalidKeyName, got %v", err)
		}

		if _, err := c.Search.Documents.GetStatus(ctx, "", "policy", "DOC-1"); !errors.Is(err, client.ErrInvalidNamespace) {
			t.Errorf("expected ErrInvalidNamespace, got %v", err)
		}

		if _, err := c.Search.Documents.GetStatus(ctx, "ns", "", "DOC-1"); !errors.Is(err, client.ErrInvalidCategory) {
			t.Errorf("expected ErrInvalidCategory, got %v", err)
		}

		if _, err := c.Search.Documents.GetStatus(ctx, "ns", "policy", ""); !errors.Is(err, client.ErrInvalidDocumentID) {
			t.Errorf("expected ErrInvalidDocumentID, got %v", err)
		}

		// Documents.Add validation
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{Namespace: "", Category: "policy", ID: "1", KeyName: "k", Content: client.Text("hi")}); !errors.Is(err, client.ErrInvalidNamespace) {
			t.Errorf("expected ErrInvalidNamespace, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{Namespace: "ns", Category: "", ID: "1", KeyName: "k", Content: client.Text("hi")}); !errors.Is(err, client.ErrInvalidCategory) {
			t.Errorf("expected ErrInvalidCategory, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{Namespace: "ns", Category: "cat", ID: "", KeyName: "k", Content: client.Text("hi")}); !errors.Is(err, client.ErrInvalidDocumentID) {
			t.Errorf("expected ErrInvalidDocumentID, got %v", err)
		}
		if _, err := c.Search.Documents.Add(ctx, client.DocumentOptions[client.Text]{Namespace: "ns", Category: "cat", ID: "1", KeyName: "", Content: client.Text("hi")}); !errors.Is(err, client.ErrInvalidKeyName) {
			t.Errorf("expected ErrInvalidKeyName, got %v", err)
		}

		// Search.Query validation
		if _, err := c.Search.Query(ctx, client.SearchOptions{Namespace: ""}); !errors.Is(err, client.ErrInvalidNamespace) {
			t.Errorf("expected ErrInvalidNamespace, got %v", err)
		}
	})
}

func TestUserAgent(t *testing.T) {
	ctx := context.Background()

	t.Run("Default User-Agent", func(t *testing.T) {
		var receivedUserAgent string
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			receivedUserAgent = r.Header.Get("User-Agent")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
		})

		_, err := c.Search.Keys.List(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(receivedUserAgent, "sajberpank-client-go") {
			t.Errorf("expected default prefix, got %q", receivedUserAgent)
		}
	})

	t.Run("Appended User-Agent", func(t *testing.T) {
		var receivedUserAgent string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedUserAgent = r.Header.Get("User-Agent")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
		}))
		defer ts.Close()

		u, _ := url.Parse(ts.URL)
		c := client.New(testAPIKey, &client.ClientOptions{
			BaseURL:   u,
			UserAgent: "custom-app/2.5",
		})

		_, err := c.Search.Keys.List(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(receivedUserAgent, "sajberpank-client-go") || !strings.HasSuffix(receivedUserAgent, "custom-app/2.5") {
			t.Errorf("expected user agent to start with sajberpank-client-go and end with custom-app/2.5, got %q", receivedUserAgent)
		}
	})
}

func TestConvenienceCryptoFunctions(t *testing.T) {
	priv, pubBytes, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	symKey := []byte("12345678901234567890123456789012") // 32 bytes
	nonce := []byte("123456789012")                      // 12 bytes

	block, err := aes.NewCipher(symKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("new gcm: %v", err)
	}
	sealPayload := func(aad []byte) *client.EncryptedPayload {
		ct := gcm.Seal(nil, nonce, []byte("Secret text content"), aad)
		return &client.EncryptedPayload{
			Nonce:      base64.StdEncoding.EncodeToString(nonce),
			Ciphertext: base64.StdEncoding.EncodeToString(ct),
		}
	}

	sampleAAD := client.BuildAAD("text", "", "DOC-1")
	payload := sealPayload(sampleAAD)

	keyEnvelope, err := client.NewKeyEnvelope(pubBytes, "key-1", symKey)
	if err != nil {
		t.Fatalf("encrypt key: %v", err)
	}

	t.Run("EncryptedPayload.decrypt success", func(t *testing.T) {
		pt, err := client.DecryptPayload(payload, symKey, sampleAAD)
		if err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}
		if string(pt) != "Secret text content" {
			t.Errorf("got %q, want %q", string(pt), "Secret text content")
		}
	})

	t.Run("EncryptedPayload.decrypt nil payload", func(t *testing.T) {
		var nilPayload *client.EncryptedPayload
		if _, err := client.DecryptPayload(nilPayload, symKey, sampleAAD); err == nil {
			t.Error("expected error for nil payload, got nil")
		}
	})

	t.Run("EncryptedPayload.decrypt invalid key length", func(t *testing.T) {
		if _, err := client.DecryptPayload(payload, []byte("short"), sampleAAD); err == nil {
			t.Error("expected error for short key, got nil")
		}
	})

	t.Run("KeyEnvelope.decryptKey success and expectedKeyID check", func(t *testing.T) {
		decSymKey, err := client.DecryptKeyEnvelope(keyEnvelope, priv, "key-1")
		if err != nil {
			t.Fatalf("decryptKey failed: %v", err)
		}
		if string(decSymKey) != string(symKey) {
			t.Errorf("got %q, want %q", string(decSymKey), string(symKey))
		}
		if _, err := client.DecryptKeyEnvelope(keyEnvelope, priv, "wrong-key"); err == nil {
			t.Error("expected error for mismatched expectedKeyID, got nil")
		}
	})

	t.Run("SearchResult.DecryptText success", func(t *testing.T) {
		res := client.SearchResult{
			ID:            "DOC-1",
			KeyEnvelope:   keyEnvelope,
			EncryptedText: payload,
		}
		text, err := res.DecryptText(priv)
		if err != nil {
			t.Fatalf("DecryptText failed: %v", err)
		}
		if text != "Secret text content" {
			t.Errorf("got %q, want %q", text, "Secret text content")
		}
	})

	t.Run("SearchResult.DecryptText nil EncryptedText", func(t *testing.T) {
		res := client.SearchResult{
			ID:            "DOC-2",
			KeyEnvelope:   keyEnvelope,
			EncryptedText: nil,
		}
		text, err := res.DecryptText(priv)
		if err != nil {
			t.Fatalf("unexpected error for nil EncryptedText: %v", err)
		}
		if text != "" {
			t.Errorf("expected empty string for nil EncryptedText, got %q", text)
		}
	})

	t.Run("SearchResult.DecryptText missing KeyEnvelope", func(t *testing.T) {
		res := client.SearchResult{
			ID:            "DOC-2b",
			EncryptedText: payload,
		}
		if _, err := res.DecryptText(priv); err == nil {
			t.Error("expected error for missing key envelope, got nil")
		}
	})

	t.Run("SearchResult.DecryptKeywords success and nil", func(t *testing.T) {
		resNil := &client.SearchResult{ID: "DOC-K1"}
		kws, err := resNil.DecryptKeywords(priv)
		if err != nil {
			t.Fatalf("unexpected error on nil EncryptedKeywords: %v", err)
		}
		if len(kws) != 0 {
			t.Errorf("expected 0 keywords, got %d", len(kws))
		}

		resWithKeywords := &client.SearchResult{
			ID: "DOC-K2",
			EncryptedKeywords: []client.EncryptedKeyword{
				{
					Payload:     *sealPayload(client.BuildAAD("keyword")),
					KeyEnvelope: *keyEnvelope,
				},
			},
		}
		kws, err = resWithKeywords.DecryptKeywords(priv)
		if err != nil {
			t.Fatalf("DecryptKeywords failed: %v", err)
		}
		if len(kws) != 1 || kws[0] != "Secret text content" {
			t.Errorf("unexpected keywords: %v", kws)
		}

		// Simulated key rotation: keyword encrypted under old-key, KeyEnvelope rotated to new-key
		newPriv, newPub, err := client.GenerateKey()
		if err != nil {
			t.Fatalf("generate new key: %v", err)
		}
		rotatedEnv, err := client.NewKeyEnvelope(newPub, "new-key", symKey)
		if err != nil {
			t.Fatalf("rotate key envelope: %v", err)
		}
		rotatedKw := client.EncryptedKeyword{
			Payload:     *sealPayload(client.BuildAAD("keyword")),
			KeyEnvelope: *rotatedEnv,
		}
		kwPlain, err := rotatedKw.Decrypt(newPriv)
		if err != nil {
			t.Fatalf("decrypt rotated keyword: %v", err)
		}
		if kwPlain != "Secret text content" {
			t.Errorf("got rotated keyword %q, want %q", kwPlain, "Secret text content")
		}
	})

	t.Run("SearchResult.DecryptFields success and nil", func(t *testing.T) {
		resNil := client.SearchResult{ID: "DOC-F1"}
		fields, err := resNil.DecryptFields(priv)
		if err != nil {
			t.Fatalf("unexpected error on nil EncryptedFields: %v", err)
		}
		if len(fields) != 0 {
			t.Errorf("expected 0 fields, got %d", len(fields))
		}

		resWithFields := client.SearchResult{
			ID:          "DOC-F2",
			KeyEnvelope: keyEnvelope,
			EncryptedFields: map[string]client.EncryptedPayload{
				"region": *sealPayload(client.BuildAAD("field", "", "DOC-F2", "region")),
			},
		}
		fields, err = resWithFields.DecryptFields(priv)
		if err != nil {
			t.Fatalf("DecryptFields failed: %v", err)
		}
		if len(fields) != 1 || fields["region"] != "Secret text content" {
			t.Errorf("unexpected fields map: %v", fields)
		}
	})

	t.Run("SearchResult decryption with DecryptOption custom suites", func(t *testing.T) {
		mlkem1024Priv, mlkem1024Pub, err := client.GenerateMLKEM1024P384Key()
		if err != nil {
			t.Fatalf("generate mlkem1024 key: %v", err)
		}
		mlkem1024Env, err := client.NewKeyEnvelopeWithSuite(mlkem1024Pub, "mlkem1024-key", symKey, hpke.MLKEM1024P384(), hpke.HKDFSHA384(), hpke.AES256GCM(), []byte("custom-info"))
		if err != nil {
			t.Fatalf("new key envelope: %v", err)
		}
		res := client.SearchResult{
			ID:                  "DOC-SUITE-1",
			KeyEnvelope:         mlkem1024Env,
			EncryptedText:       sealPayload(client.BuildAAD("text", "", "DOC-SUITE-1")),
			EncryptedReferences: []client.EncryptedPayload{*sealPayload(client.BuildAAD("ref", "", "DOC-SUITE-1", "0"))},
			EncryptedFields: map[string]client.EncryptedPayload{
				"tag": *sealPayload(client.BuildAAD("field", "", "DOC-SUITE-1", "tag")),
			},
			EncryptedKeywords: []client.EncryptedKeyword{
				{
					Payload:     *sealPayload(client.BuildAAD("keyword")),
					KeyEnvelope: *mlkem1024Env,
				},
			},
		}

		// Fails with default info because envelope used custom info:
		if _, err := res.DecryptText(mlkem1024Priv); err == nil {
			t.Errorf("expected DecryptText to fail with mismatched info, got nil")
		}

		customSuite := client.WithSuite(hpke.HKDFSHA384(), hpke.AES256GCM())
		customInfo := client.WithInfo([]byte("custom-info"))

		// Succeeds with DecryptText and custom DecryptOptions:
		text, err := res.DecryptText(mlkem1024Priv, customSuite, customInfo)
		if err != nil {
			t.Fatalf("DecryptText failed: %v", err)
		}
		if text != "Secret text content" {
			t.Errorf("got %q, want %q", text, "Secret text content")
		}

		// Succeeds with DecryptFields:
		fields, err := res.DecryptFields(mlkem1024Priv, customSuite, customInfo)
		if err != nil {
			t.Fatalf("DecryptFields failed: %v", err)
		}
		if fields["tag"] != "Secret text content" {
			t.Errorf("got %q, want %q", fields["tag"], "Secret text content")
		}

		// Succeeds with DecryptReferences:
		refs, err := res.DecryptReferences(mlkem1024Priv, customSuite, customInfo)
		if err != nil {
			t.Fatalf("DecryptReferences failed: %v", err)
		}
		if len(refs) != 1 || refs[0] != "Secret text content" {
			t.Errorf("got %v, want [Secret text content]", refs)
		}

		// Succeeds with DecryptKeywords:
		kws, err := res.DecryptKeywords(mlkem1024Priv, customSuite, customInfo)
		if err != nil {
			t.Fatalf("DecryptKeywords failed: %v", err)
		}
		if len(kws) != 1 || kws[0] != "Secret text content" {
			t.Errorf("got %v, want [Secret text content]", kws)
		}

		// Succeeds with Keyring.decrypt and custom DecryptOptions:
		ring := client.Keyring{"mlkem1024-key": mlkem1024Priv}
		ringKey, err := client.KeyringDecrypt(ring, mlkem1024Env, customSuite, customInfo)
		if err != nil {
			t.Fatalf("KeyringDecrypt failed: %v", err)
		}
		if string(ringKey) != string(symKey) {
			t.Errorf("got %q, want %q", string(ringKey), string(symKey))
		}
	})

	t.Run("Keyring.decrypt success and missing key", func(t *testing.T) {
		ring := client.Keyring{
			"key-1": priv,
		}

		pt, err := client.KeyringDecrypt(ring, keyEnvelope)
		if err != nil {
			t.Fatalf("keyring decrypt failed: %v", err)
		}
		if string(pt) != string(symKey) {
			t.Errorf("got %q, want %q", string(pt), string(symKey))
		}

		// Missing key in keyring
		missingKey := &client.KeyEnvelope{
			KeyID:           "unknown-key",
			EncapsulatedKey: keyEnvelope.EncapsulatedKey,
			Ciphertext:      keyEnvelope.Ciphertext,
		}
		if _, err := client.KeyringDecrypt(ring, missingKey); err == nil {
			t.Error("expected error for missing key in keyring, got nil")
		}

		// Nil payload in keyring
		if _, err := client.KeyringDecrypt(ring, nil); err == nil {
			t.Error("expected error for nil key, got nil")
		}
	})

	t.Run("decryptKey fail-closed suite and KEM policy checks", func(t *testing.T) {
		// Reject classical X25519 private key
		x25519Raw, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate x25519 key: %v", err)
		}
		x25519KEM := hpke.DHKEM(ecdh.X25519())
		classicalPriv, err := x25519KEM.NewPrivateKey(x25519Raw.Bytes())
		if err != nil {
			t.Fatalf("new classical hpke private key: %v", err)
		}
		if _, err := client.DecryptKeyEnvelope(keyEnvelope, classicalPriv, "key-1"); err == nil {
			t.Error("expected decryptKey to reject classical X25519 private key")
		}
		if _, err := client.NewKeyEnvelopeWithSuite(x25519Raw.PublicKey().Bytes(), "k", symKey, x25519KEM, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), client.DefaultPayloadInfo()); err == nil {
			t.Error("expected NewKeyEnvelopeWithSuite to reject classical KEM")
		}
		if _, err := client.NewKeyEnvelopeWithSuite(pubBytes, "k", symKey, hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES128GCM(), client.DefaultPayloadInfo()); err == nil {
			t.Error("expected NewKeyEnvelopeWithSuite to reject sub-256-bit AEAD")
		}

		// Reject disallowed WithSuite AEAD (AES128GCM)
		if _, err := client.DecryptKeyEnvelope(keyEnvelope, priv, "key-1", client.WithSuite(hpke.HKDFSHA256(), hpke.AES128GCM())); err == nil {
			t.Error("expected decryptKey to reject sub-256-bit AEAD in WithSuite")
		}

		// Reject WithSuite disagreeing with envelope KDF/AEAD
		if _, err := client.DecryptKeyEnvelope(keyEnvelope, priv, "key-1", client.WithSuite(hpke.HKDFSHA512(), hpke.ChaCha20Poly1305())); err == nil {
			t.Error("expected decryptKey to reject WithSuite KDF mismatch against envelope")
		}
		if _, err := client.DecryptKeyEnvelope(keyEnvelope, priv, "key-1", client.WithSuite(hpke.HKDFSHA256(), hpke.AES256GCM())); err == nil {
			t.Error("expected decryptKey to reject WithSuite AEAD mismatch against envelope")
		}

		// Reject envelope KEM disagreeing with private key KEM
		mismatchEnv := *keyEnvelope
		mismatchEnv.KEM = client.HPKEKEMMLKEM1024P384
		if _, err := client.DecryptKeyEnvelope(&mismatchEnv, priv, "key-1"); err == nil {
			t.Error("expected decryptKey to reject envelope KEM mismatch against private key")
		}

		// Reject omitted/empty KEM, KDF, or AEAD on KeyEnvelope
		for _, tc := range []struct {
			name string
			mod  func(*client.KeyEnvelope)
		}{
			{"empty kem", func(e *client.KeyEnvelope) { e.KEM = client.HPKEKEM{} }},
			{"empty kdf", func(e *client.KeyEnvelope) { e.KDF = client.HPKEKDF{} }},
			{"empty aead", func(e *client.KeyEnvelope) { e.AEAD = client.HPKEAEAD{} }},
		} {
			omitted := *keyEnvelope
			tc.mod(&omitted)
			if _, err := client.DecryptKeyEnvelope(&omitted, priv, "key-1"); err == nil {
				t.Errorf("expected decryptKey to fail closed for %s", tc.name)
			}
		}

		// Pin expected key ID via WithExpectedKeyID on single-key SearchResult and EncryptedKeyword helpers
		pinnedRes := client.SearchResult{
			ID:            "DOC-PIN",
			KeyEnvelope:   keyEnvelope,
			EncryptedText: sealPayload(client.BuildAAD("text", "", "DOC-PIN")),
			EncryptedKeywords: []client.EncryptedKeyword{
				{
					Payload:     *sealPayload(client.BuildAAD("keyword")),
					KeyEnvelope: *keyEnvelope,
				},
			},
		}
		if _, err := pinnedRes.DecryptText(priv, client.WithExpectedKeyID("key-1")); err != nil {
			t.Errorf("WithExpectedKeyID matching key failed: %v", err)
		}
		if _, err := pinnedRes.DecryptText(priv, client.WithExpectedKeyID("other-key")); err == nil {
			t.Error("expected SearchResult.DecryptText with mismatched WithExpectedKeyID to fail")
		}
		if _, err := pinnedRes.EncryptedKeywords[0].Decrypt(priv, client.WithExpectedKeyID("other-key")); err == nil {
			t.Error("expected EncryptedKeyword.Decrypt with mismatched WithExpectedKeyID to fail")
		}

		// Reject unrecognized/unspecified suite enum strings at wire JSON decode time
		for _, tc := range []struct {
			field string
			val   string
		}{
			{"kem", "HPKE_KEM_UNSPECIFIED"},
			{"kem", "HPKE_KEM_DHKEM_X25519_HKDF_SHA256"},
			{"kdf", "HPKE_KDF_UNSPECIFIED"},
			{"kdf", "HPKE_KDF_UNKNOWN"},
			{"aead", "HPKE_AEAD_AES_128_GCM"},
			{"aead", "HPKE_AEAD_UNSPECIFIED"},
		} {
			raw := `{"key_id":"key-1","encapsulated_key":"` + keyEnvelope.EncapsulatedKey + `","ciphertext":"` + keyEnvelope.Ciphertext + `","kem":"HPKE_KEM_MLKEM768_X25519","kdf":"HPKE_KDF_HKDF_SHA256","aead":"HPKE_AEAD_CHACHA20_POLY1305"}`
			var m map[string]string
			_ = json.Unmarshal([]byte(raw), &m)
			m[tc.field] = tc.val
			b, _ := json.Marshal(m)
			srv, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"results":[{"id":"d","namespace":"ns","category":"c","key_envelope":` + string(b) + `}]}`))
			})
			if _, err := srv.Search.Query(context.Background(), client.SearchOptions{
				Namespace:  "ns",
				Categories: []string{"c"},
				Query:      "q",
			}); err == nil {
				t.Errorf("expected Search.Query to reject wire enum %s=%q at JSON unmarshal time", tc.field, tc.val)
			}
		}
	})

	t.Run("Keyring high-level SearchResult decryption including mixed keys", func(t *testing.T) {
		newPriv, newPub, err := client.GenerateMLKEM1024P384Key()
		if err != nil {
			t.Fatalf("generate second key: %v", err)
		}
		kwKey := []byte("abcdefghijklmnopqrstuvwxyz012345")
		kwBlock, _ := aes.NewCipher(kwKey)
		kwGCM, _ := cipher.NewGCM(kwBlock)
		sealKw := func(text string) client.EncryptedPayload {
			ct := kwGCM.Seal(nil, nonce, []byte(text), client.BuildAAD("keyword"))
			return client.EncryptedPayload{
				Nonce:      base64.StdEncoding.EncodeToString(nonce),
				Ciphertext: base64.StdEncoding.EncodeToString(ct),
			}
		}
		oldKwEnv, err := client.NewKeyEnvelope(pubBytes, "key-1", kwKey)
		if err != nil {
			t.Fatalf("old kw envelope: %v", err)
		}
		newKwEnv, err := client.NewKeyEnvelopeWithSuite(newPub, "key-2", kwKey, hpke.MLKEM1024P384(), hpke.HKDFSHA384(), hpke.AES256GCM(), client.DefaultPayloadInfo())
		if err != nil {
			t.Fatalf("new kw envelope: %v", err)
		}

		res := &client.SearchResult{
			ID:                  "DOC-MIXED",
			Namespace:           "corp",
			Category:            "contracts",
			KeyEnvelope:         keyEnvelope,
			EncryptedText:       sealPayload(client.BuildAAD("text", "corp:contracts", "DOC-MIXED")),
			EncryptedFields:     map[string]client.EncryptedPayload{"title": *sealPayload(client.BuildAAD("field", "corp:contracts", "DOC-MIXED", "title"))},
			EncryptedReferences: []client.EncryptedPayload{*sealPayload(client.BuildAAD("ref", "corp:contracts", "DOC-MIXED", "0"))},
			EncryptedKeywords: []client.EncryptedKeyword{
				{Payload: sealKw("alpha"), KeyEnvelope: *oldKwEnv},
				{Payload: sealKw("beta"), KeyEnvelope: *newKwEnv},
			},
		}

		ring := client.Keyring{
			"key-1": priv,
			"key-2": newPriv,
		}

		txt, err := ring.DecryptText(res)
		if err != nil || txt != "Secret text content" {
			t.Fatalf("Keyring.DecryptText = (%q, %v)", txt, err)
		}
		fields, err := ring.DecryptFields(res)
		if err != nil || fields["title"] != "Secret text content" {
			t.Fatalf("Keyring.DecryptFields = (%v, %v)", fields, err)
		}
		refs, err := ring.DecryptReferences(res)
		if err != nil || len(refs) != 1 || refs[0] != "Secret text content" {
			t.Fatalf("Keyring.DecryptReferences = (%v, %v)", refs, err)
		}
		kws, err := ring.DecryptKeywords(res)
		if err != nil || len(kws) != 2 || kws[0] != "alpha" || kws[1] != "beta" {
			t.Fatalf("Keyring.DecryptKeywords = (%v, %v)", kws, err)
		}
		kw0, err := ring.DecryptKeyword(&res.EncryptedKeywords[0])
		if err != nil || kw0 != "alpha" {
			t.Fatalf("Keyring.DecryptKeyword = (%q, %v)", kw0, err)
		}
		if _, err := ring.DecryptKeyword(nil); err == nil {
			t.Error("expected error for nil EncryptedKeyword")
		}
	})

	t.Run("Sealed enum UnmarshalText validation", func(t *testing.T) {
		var kem client.HPKEKEM
		if err := kem.UnmarshalText([]byte("HPKE_KEM_MLKEM1024_P384")); err != nil || kem != client.HPKEKEMMLKEM1024P384 {
			t.Fatalf("valid KEM unmarshal failed: %v %v", kem, err)
		}
		if err := kem.UnmarshalText(nil); err != nil || !kem.IsZero() {
			t.Fatalf("empty KEM unmarshal failed: %v %v", kem, err)
		}
		if err := kem.UnmarshalText([]byte("HPKE_KEM_DHKEM_X25519_HKDF_SHA256")); err == nil {
			t.Error("expected error for unsupported KEM string")
		}

		var kdf client.HPKEKDF
		if err := kdf.UnmarshalText([]byte("HPKE_KDF_HKDF_SHA512")); err != nil || kdf != client.HPKEKDFHKDFSHA512 {
			t.Fatalf("valid KDF unmarshal failed: %v %v", kdf, err)
		}
		if err := kdf.UnmarshalText([]byte("")); err != nil || !kdf.IsZero() {
			t.Fatalf("empty KDF unmarshal failed: %v %v", kdf, err)
		}
		if err := kdf.UnmarshalText([]byte("SHA1")); err == nil {
			t.Error("expected error for unsupported KDF string")
		}

		var aead client.HPKEAEAD
		if err := aead.UnmarshalText([]byte("HPKE_AEAD_AES_256_GCM")); err != nil || aead != client.HPKEAEADAES256GCM {
			t.Fatalf("valid AEAD unmarshal failed: %v %v", aead, err)
		}
		if err := aead.UnmarshalText([]byte("")); err != nil || !aead.IsZero() {
			t.Fatalf("empty AEAD unmarshal failed: %v %v", aead, err)
		}
		if err := aead.UnmarshalText([]byte("HPKE_AEAD_AES_128_GCM")); err == nil {
			t.Error("expected error for unsupported AEAD string")
		}

		var dt client.DecayType
		if err := dt.UnmarshalText([]byte("gaussian")); err != nil || dt != client.DecayTypeGaussian {
			t.Fatalf("valid DecayType unmarshal failed: %v %v", dt, err)
		}
		if err := dt.UnmarshalText([]byte("")); err != nil || !dt.IsZero() {
			t.Fatalf("empty DecayType unmarshal failed: %v %v", dt, err)
		}
		if err := dt.UnmarshalText([]byte("quadratic")); err == nil {
			t.Error("expected error for unsupported DecayType string")
		}
	})
}

func TestKeysService_Rotate(t *testing.T) {
	ctx := context.Background()
	oldPriv, _, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate old key: %v", err)
	}
	_, newPub, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate new key: %v", err)
	}

	symKey := []byte("secret-symmetric-key-32-bytes!!!")
	oldKeyEnvelope, err := client.NewKeyEnvelope(oldPriv.PublicKey().Bytes(), "old-key", symKey)
	if err != nil {
		t.Fatalf("encrypt key: %v", err)
	}

	var batchCount int
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/search/keys/new-key" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "new-key",
				"public_key": base64.StdEncoding.EncodeToString(newPub),
				"kem":        "HPKE_KEM_MLKEM768_X25519",
				"kdf":        "HPKE_KDF_HKDF_SHA256",
				"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
			})
			return
		}
		if r.URL.Path != "/v1/search/keys/rotate" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)

		if batchCount == 0 {
			// First call (start rotation)
			batchCount++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sess-123",
				"entries": []map[string]any{
					{
						"id": "item-1",
						"key_envelope": map[string]any{
							"key_id":           oldKeyEnvelope.KeyID,
							"encapsulated_key": oldKeyEnvelope.EncapsulatedKey,
							"ciphertext":       oldKeyEnvelope.Ciphertext,
							"kem":              oldKeyEnvelope.KEM,
							"kdf":              oldKeyEnvelope.KDF,
							"aead":             oldKeyEnvelope.AEAD,
						},
					},
				},
				"done":          false,
				"updated_count": 0,
			})
			return
		}

		// Second call (receive re-encrypted batch and finish)
		entries, _ := req["entries"].([]any)
		if len(entries) != 1 {
			t.Errorf("expected 1 entry, got %d", len(entries))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id":    "sess-123",
			"entries":       []any{},
			"done":          true,
			"updated_count": 1,
		})
	})

	var progressNotified int
	res, err := c.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "new-key",
		OldPrivateKey: oldPriv,
		NewPublicKey:  newPub,
		ProgressCallback: func(count int) {
			progressNotified = count
		},
	})
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if res.UpdatedCount != 1 {
		t.Errorf("expected UpdatedCount 1, got %d", res.UpdatedCount)
	}
	if progressNotified != 1 {
		t.Errorf("expected progressNotified 1, got %d", progressNotified)
	}

	// Test that missing NewPublicKey, same key name, missing new key fail early
	if _, err := c.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "new-key",
		OldPrivateKey: oldPriv,
	}); err == nil {
		t.Fatalf("expected error when NewPublicKey is omitted")
	}
	if _, err := c.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "old-key",
		OldPrivateKey: oldPriv,
		NewPublicKey:  newPub,
	}); err == nil {
		t.Fatalf("expected error when OldKeyName == NewKeyName")
	}
	_, err = c.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "nonexistent-key",
		OldPrivateKey: oldPriv,
		NewPublicKey:  newPub,
	})
	if err == nil {
		t.Fatalf("expected error for nonexistent new key, got nil")
	}

	// Verify server substituting a rogue NewPublicKey is rejected cleanly before rotation starts
	_, roguePub, err := client.GenerateKey()
	if err != nil {
		t.Fatalf("generate rogue key: %v", err)
	}
	cRogue, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/search/keys/new-key" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "new-key",
				"public_key": base64.StdEncoding.EncodeToString(roguePub),
				"kem":        "HPKE_KEM_MLKEM768_X25519",
				"kdf":        "HPKE_KDF_HKDF_SHA256",
				"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
			})
			return
		}
		t.Fatalf("Rotate must not start stream when server public key mismatches NewPublicKey")
	})
	if _, err := cRogue.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "new-key",
		OldPrivateKey: oldPriv,
		NewPublicKey:  newPub,
	}); err == nil {
		t.Fatalf("expected Rotate to fail when server returns substituted public key")
	}

	// Test rotation to a ML-KEM-1024/P-384 key with auto-suite resolution
	mlkem1024Priv, mlkem1024Pub, err := client.GenerateMLKEM1024P384Key()
	if err != nil {
		t.Fatalf("generate mlkem1024 key: %v", err)
	}

	var mlkem1024BatchCount int
	var receivedMLKEM1024Envelope client.KeyEnvelope
	c1024, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/search/keys/mlkem1024-key" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "mlkem1024-key",
				"public_key": base64.StdEncoding.EncodeToString(mlkem1024Pub),
				"kem":        "HPKE_KEM_MLKEM1024_P384",
				"kdf":        "HPKE_KDF_HKDF_SHA384",
				"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
			})
			return
		}
		if r.URL.Path != "/v1/search/keys/rotate" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)

		if mlkem1024BatchCount == 0 {
			mlkem1024BatchCount++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sess-mlkem1024",
				"entries": []map[string]any{
					{
						"id": "item-mlkem1024",
						"key_envelope": map[string]any{
							"key_id":           oldKeyEnvelope.KeyID,
							"encapsulated_key": oldKeyEnvelope.EncapsulatedKey,
							"ciphertext":       oldKeyEnvelope.Ciphertext,
							"kem":              oldKeyEnvelope.KEM,
							"kdf":              oldKeyEnvelope.KDF,
							"aead":             oldKeyEnvelope.AEAD,
						},
					},
				},
				"done":          false,
				"updated_count": 0,
			})
			return
		}

		entries, _ := req["entries"].([]any)
		if len(entries) == 1 {
			kMap := entries[0].(map[string]any)
			ekMap := kMap["key_envelope"].(map[string]any)
			if ekMap["kem"] != client.HPKEKEMMLKEM1024P384.String() {
				t.Errorf("got rotated kem %v, want %v", ekMap["kem"], client.HPKEKEMMLKEM1024P384)
			}
			if ekMap["kdf"] != client.HPKEKDFHKDFSHA384.String() {
				t.Errorf("got rotated kdf %v, want %v", ekMap["kdf"], client.HPKEKDFHKDFSHA384)
			}
			if ekMap["aead"] != client.HPKEAEADChaCha20Poly1305.String() {
				t.Errorf("got rotated aead %v, want %v", ekMap["aead"], client.HPKEAEADChaCha20Poly1305)
			}
			receivedMLKEM1024Envelope = client.KeyEnvelope{
				KeyID:           ekMap["key_id"].(string),
				EncapsulatedKey: ekMap["encapsulated_key"].(string),
				Ciphertext:      ekMap["ciphertext"].(string),
				KEM:             client.HPKEKEMMLKEM1024P384,
				KDF:             client.HPKEKDFHKDFSHA384,
				AEAD:            client.HPKEAEADChaCha20Poly1305,
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id":    "sess-mlkem1024",
			"entries":       []any{},
			"done":          true,
			"updated_count": 1,
		})
	})

	res1024, err := c1024.Search.Keys.Rotate(ctx, client.RotateOptions{
		OldKeyName:    "old-key",
		NewKeyName:    "mlkem1024-key",
		OldPrivateKey: oldPriv,
		NewPublicKey:  mlkem1024Pub,
	})
	if err != nil {
		t.Fatalf("Rotate to ML-KEM-1024 key failed: %v", err)
	}
	if res1024.UpdatedCount != 1 {
		t.Errorf("expected UpdatedCount 1, got %d", res1024.UpdatedCount)
	}

	// Verify the re-encrypted envelope can be decrypted using the new ML-KEM-1024 private key!
	decryptedSymKey, err := client.DecryptKeyEnvelope(&receivedMLKEM1024Envelope, mlkem1024Priv, "mlkem1024-key")
	if err != nil {
		t.Fatalf("decrypt re-encrypted ML-KEM-1024 envelope: %v", err)
	}
	if string(decryptedSymKey) != string(symKey) {
		t.Errorf("decrypted symmetric key mismatch: got %q, want %q", decryptedSymKey, symKey)
	}

	t.Run("trims whitespace-padded key names", func(t *testing.T) {
		var step int
		cTrim, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/search/keys/new-key" && r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "new-key",
					"public_key": base64.StdEncoding.EncodeToString(newPub),
					"kem":        "HPKE_KEM_MLKEM768_X25519",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			}
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if step == 0 {
				step++
				if req["old_key_name"] != "old-key" || req["new_key_name"] != "new-key" {
					t.Errorf("expected trimmed key names, got old=%v new=%v", req["old_key_name"], req["new_key_name"])
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"session_id": "sess-trim",
					"entries": []map[string]any{
						{
							"id": "item-1",
							"key_envelope": map[string]any{
								"key_id":           oldKeyEnvelope.KeyID,
								"encapsulated_key": oldKeyEnvelope.EncapsulatedKey,
								"ciphertext":       oldKeyEnvelope.Ciphertext,
								"kem":              oldKeyEnvelope.KEM,
								"kdf":              oldKeyEnvelope.KDF,
								"aead":             oldKeyEnvelope.AEAD,
							},
						},
					},
					"done": false,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":    "sess-trim",
				"done":          true,
				"updated_count": 1,
			})
		})
		resTrim, err := cTrim.Search.Keys.Rotate(ctx, client.RotateOptions{
			OldKeyName:    "  old-key  ",
			NewKeyName:    " new-key\t",
			OldPrivateKey: oldPriv,
			NewPublicKey:  newPub,
		})
		if err != nil {
			t.Fatalf("Rotate with padded key names failed: %v", err)
		}
		if resTrim.UpdatedCount != 1 {
			t.Errorf("got UpdatedCount=%d, want 1", resTrim.UpdatedCount)
		}
	})

	t.Run("fails closed on empty batch or replayed item ID with done false", func(t *testing.T) {
		cEmpty, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/search/keys/new-key" && r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "new-key",
					"public_key": base64.StdEncoding.EncodeToString(newPub),
					"kem":        "HPKE_KEM_MLKEM768_X25519",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sess-empty",
				"entries":    []any{},
				"done":       false,
			})
		})
		_, err := cEmpty.Search.Keys.Rotate(ctx, client.RotateOptions{
			OldKeyName:    "old-key",
			NewKeyName:    "new-key",
			OldPrivateKey: oldPriv,
			NewPublicKey:  newPub,
		})
		if err == nil {
			t.Fatal("expected error when server returns done=false with empty entries")
		}

		cReplay, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/search/keys/new-key" && r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "new-key",
					"public_key": base64.StdEncoding.EncodeToString(newPub),
					"kem":        "HPKE_KEM_MLKEM768_X25519",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sess-replay",
				"entries": []map[string]any{
					{
						"id": "item-1",
						"key_envelope": map[string]any{
							"key_id":           oldKeyEnvelope.KeyID,
							"encapsulated_key": oldKeyEnvelope.EncapsulatedKey,
							"ciphertext":       oldKeyEnvelope.Ciphertext,
							"kem":              oldKeyEnvelope.KEM,
							"kdf":              oldKeyEnvelope.KDF,
							"aead":             oldKeyEnvelope.AEAD,
						},
					},
				},
				"done": false,
			})
		})
		_, err = cReplay.Search.Keys.Rotate(ctx, client.RotateOptions{
			OldKeyName:    "old-key",
			NewKeyName:    "new-key",
			OldPrivateKey: oldPriv,
			NewPublicKey:  newPub,
		})
		if err == nil {
			t.Fatal("expected error when server replays identical item ID across batches")
		}
	})
}

func newExampleEncryptedTextServer(pubBytes []byte) *httptest.Server {
	symKey := []byte("12345678901234567890123456789012")
	nonce := []byte("123456789012")
	keyEnvelope, _ := client.NewKeyEnvelope(pubBytes, "primary-pqc-key", symKey)
	block, _ := aes.NewCipher(symKey)
	gcm, _ := cipher.NewGCM(block)
	ciphertext := gcm.Seal(nil, nonce, []byte("Decrypted legal clause text."), client.BuildAAD("text", "legal-corp:contracts", "CTR-2026-001"))

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"results": [{
				"id": "CTR-2026-001",
				"namespace": "legal-corp",
				"category": "contracts",
				"score": 0.9421,
				"key_envelope": {
					"key_id": "primary-pqc-key",
					"encapsulated_key": %q,
					"ciphertext": %q,
					"kem": %q,
					"kdf": %q,
					"aead": %q
				},
				"encrypted_text": {
					"nonce": %q,
					"ciphertext": %q
				}
			}]
		}`, keyEnvelope.EncapsulatedKey, keyEnvelope.Ciphertext, keyEnvelope.KEM.String(), keyEnvelope.KDF.String(), keyEnvelope.AEAD.String(), base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ciphertext))
	}))
}

func newExampleEncryptedFieldsServer(pubBytes []byte) *httptest.Server {
	symKey := []byte("12345678901234567890123456789012")
	nonceField := []byte("123456789012")
	nonceKw := []byte("123456789013")
	keyEnvelope, _ := client.NewKeyEnvelope(pubBytes, "primary-pqc-key", symKey)
	block, _ := aes.NewCipher(symKey)
	gcm, _ := cipher.NewGCM(block)
	cipherField := gcm.Seal(nil, nonceField, []byte("EMEA"), client.BuildAAD("field", "legal-corp:contracts", "CTR-2026-001", "region"))
	cipherKw := gcm.Seal(nil, nonceKw, []byte("liability"), client.BuildAAD("keyword"))

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"results": [{
				"id": "CTR-2026-001",
				"namespace": "legal-corp",
				"category": "contracts",
				"score": 0.95,
				"key_envelope": {
					"key_id": "primary-pqc-key",
					"encapsulated_key": %q,
					"ciphertext": %q,
					"kem": %q,
					"kdf": %q,
					"aead": %q
				},
				"encrypted_fields": {
					"region": {
						"nonce": %q,
						"ciphertext": %q
					}
				},
				"encrypted_keywords": [{
					"payload": {
						"nonce": %q,
						"ciphertext": %q
					},
					"key_envelope": {
						"key_id": "primary-pqc-key",
						"encapsulated_key": %q,
						"ciphertext": %q,
						"kem": %q,
						"kdf": %q,
						"aead": %q
					}
				}]
			}]
		}`,
			keyEnvelope.EncapsulatedKey, keyEnvelope.Ciphertext, keyEnvelope.KEM.String(), keyEnvelope.KDF.String(), keyEnvelope.AEAD.String(),
			base64.StdEncoding.EncodeToString(nonceField),
			base64.StdEncoding.EncodeToString(cipherField),
			base64.StdEncoding.EncodeToString(nonceKw),
			base64.StdEncoding.EncodeToString(cipherKw),
			keyEnvelope.EncapsulatedKey, keyEnvelope.Ciphertext, keyEnvelope.KEM.String(), keyEnvelope.KDF.String(), keyEnvelope.AEAD.String(),
		)
	}))
}

func TestFieldErrorFormatting(t *testing.T) {
	t.Run("With field, value, message, and reason", func(t *testing.T) {
		fe := client.FieldError{
			Field:   "namespace",
			Value:   "bad_ns!",
			Message: "invalid characters",
			Reason:  client.ReasonInvalidCharacter,
		}
		expected := `namespace ("bad_ns!"): invalid characters [invalid_character]`
		if fe.String() != expected {
			t.Errorf("got %q, want %q", fe.String(), expected)
		}
	})

	t.Run("With field, message, and reason without value", func(t *testing.T) {
		fe := client.FieldError{
			Field:   "query",
			Message: "missing query string",
			Reason:  client.ReasonMissing,
		}
		expected := `query: missing query string [missing]`
		if fe.String() != expected {
			t.Errorf("got %q, want %q", fe.String(), expected)
		}
	})

	t.Run("Sensitive field value redaction", func(t *testing.T) {
		fe := client.FieldError{
			Field:   "api_key",
			Value:   "sp_live_secret_12345",
			Message: "invalid key format",
			Reason:  client.ReasonInvalidFormat,
		}
		expected := `api_key ("[REDACTED]"): invalid key format [invalid_format]`
		if fe.String() != expected {
			t.Errorf("got %q, want %q", fe.String(), expected)
		}
	})

	t.Run("Without field", func(t *testing.T) {
		fe := client.FieldError{
			Message: "unsupported request",
			Reason:  client.ReasonUnsupported,
		}
		expected := `unsupported request [unsupported]`
		if fe.String() != expected {
			t.Errorf("got %q, want %q", fe.String(), expected)
		}
	})
}

func TestBadRequestErrorHelpers(t *testing.T) {
	t.Run("Formatting with message and fields", func(t *testing.T) {
		err := &client.BadRequestError{}
		if err.Error() != "bad request" {
			t.Errorf("got %q, want 'bad request'", err.Error())
		}
		if err.Message() != "" {
			t.Errorf("got message %q, want empty", err.Message())
		}

		// Test via simulated HTTP response with message only
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    400,
				"message": "Malformed JSON body",
			})
		})
		_, reqErr := c.Search.Keys.List(context.Background())
		var badReq *client.BadRequestError
		if !errors.As(reqErr, &badReq) {
			t.Fatalf("expected *BadRequestError, got %T (%v)", reqErr, reqErr)
		}
		if badReq.Message() != "Malformed JSON body" {
			t.Errorf("got %q, want 'Malformed JSON body'", badReq.Message())
		}
		if badReq.Error() != "bad request: Malformed JSON body" {
			t.Errorf("got %q, want 'bad request: Malformed JSON body'", badReq.Error())
		}

		errWithMsg := client.NewBadRequestError(
			client.FieldError{Field: "category", Reason: client.ReasonMissing, Message: "required"},
		)
		if !errWithMsg.HasField("category") {
			t.Error("expected HasField(category) to be true")
		}
		if !errWithMsg.HasReason(client.ReasonMissing) {
			t.Error("expected HasReason(missing) to be true")
		}
		if !errWithMsg.HasFieldReason("category", client.ReasonMissing) {
			t.Error("expected HasFieldReason(category, missing) to be true")
		}
		if len(errWithMsg.FieldErrors()) != 1 {
			t.Errorf("expected 1 field error, got %d", len(errWithMsg.FieldErrors()))
		}
		if len(errWithMsg.FindByField("category")) != 1 {
			t.Errorf("expected 1 match for category, got %d", len(errWithMsg.FindByField("category")))
		}
		if len(errWithMsg.FindByField("unknown")) != 0 {
			t.Errorf("expected 0 matches for unknown, got %d", len(errWithMsg.FindByField("unknown")))
		}
	})

	t.Run("APIError direct construction", func(t *testing.T) {
		apiErr := &client.APIError{
			StatusCode: 504,
			Message:    "Gateway Timeout",
		}
		if apiErr.Error() != "api error (504): Gateway Timeout" {
			t.Errorf("got %q, want 'api error (504): Gateway Timeout'", apiErr.Error())
		}
	})
}

func TestHardeningRegressions(t *testing.T) {
	t.Run("WithExpectedKeyID empty string fails closed", func(t *testing.T) {
		priv, pubBytes, err := client.GenerateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		symKey := make([]byte, 32)
		if _, err := rand.Read(symKey); err != nil {
			t.Fatalf("rand: %v", err)
		}
		env, err := client.NewKeyEnvelope(pubBytes, "key-1", symKey)
		if err != nil {
			t.Fatalf("new envelope: %v", err)
		}
		seal := func(aad []byte, pt string) client.EncryptedPayload {
			block, _ := aes.NewCipher(symKey)
			gcm, _ := cipher.NewGCM(block)
			nonce := make([]byte, gcm.NonceSize())
			_, _ = rand.Read(nonce)
			ct := gcm.Seal(nil, nonce, []byte(pt), aad)
			return client.EncryptedPayload{
				Nonce:      base64.StdEncoding.EncodeToString(nonce),
				Ciphertext: base64.StdEncoding.EncodeToString(ct),
			}
		}
		textPayload := seal(client.BuildAAD("text", "", "DOC-1"), "hello")
		kwPayload := seal(client.BuildAAD("keyword"), "secret")
		res := client.SearchResult{
			ID:            "DOC-1",
			KeyEnvelope:   env,
			EncryptedText: &textPayload,
			EncryptedKeywords: []client.EncryptedKeyword{
				{Payload: kwPayload, KeyEnvelope: *env},
			},
		}

		if _, err := res.DecryptText(priv, client.WithExpectedKeyID("")); err == nil {
			t.Fatal("expected DecryptText with empty WithExpectedKeyID to fail closed")
		}
		if _, err := res.EncryptedKeywords[0].Decrypt(priv, client.WithExpectedKeyID("")); err == nil {
			t.Fatal("expected EncryptedKeyword.Decrypt with empty WithExpectedKeyID to fail closed")
		}
	})

	t.Run("BaseURL prefix preserved without trailing slash and caller URL copy isolated", func(t *testing.T) {
		var gotPath string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
		}))
		defer ts.Close()

		u, _ := url.Parse(ts.URL + "/sajberpank")
		c := client.New(testAPIKey, &client.ClientOptions{BaseURL: u})
		u.Path = "/mutated" // Must not affect client

		if _, err := c.Search.Keys.List(context.Background()); err != nil {
			t.Fatalf("List: %v", err)
		}
		if gotPath != "/sajberpank/v1/search/keys" {
			t.Fatalf("request path = %q, want %q", gotPath, "/sajberpank/v1/search/keys")
		}
	})

	t.Run("Markdown.UnmarshalJSON resets prior fields on string input", func(t *testing.T) {
		m := client.Markdown{
			Content:                "old",
			WithHeadingBreadcrumbs: true,
			WithFrontmatterFields:  true,
			HeadingWeight:          0.75,
		}
		if err := json.Unmarshal([]byte(`"fresh markdown"`), &m); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if m != (client.Markdown{Content: "fresh markdown"}) {
			t.Fatalf("got %+v, expected only Content set", m)
		}
	})

	t.Run("nil receivers return safely across SearchResult, Keyring, and Key", func(t *testing.T) {
		priv, _, err := client.GenerateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		var nilRes *client.SearchResult
		if got, err := nilRes.DecryptText(priv); err != nil || got != "" {
			t.Fatalf("nil DecryptText = (%q, %v)", got, err)
		}
		if got, err := nilRes.DecryptFields(priv); err != nil || got != nil {
			t.Fatalf("nil DecryptFields = (%v, %v)", got, err)
		}
		if got, err := nilRes.DecryptReferences(priv); err != nil || got != nil {
			t.Fatalf("nil DecryptReferences = (%v, %v)", got, err)
		}
		if got, err := nilRes.DecryptKeywords(priv); err != nil || got != nil {
			t.Fatalf("nil DecryptKeywords = (%v, %v)", got, err)
		}
		if got, err := nilRes.DecryptAll(priv); err != nil || got != nil {
			t.Fatalf("nil SearchResult.DecryptAll = (%v, %v)", got, err)
		}
		ring := client.Keyring{"k": priv}
		if got, err := ring.DecryptAll(nil); err != nil || got != nil {
			t.Fatalf("nil Keyring.DecryptAll = (%v, %v)", got, err)
		}
		var nilKey *client.Key
		if _, err := nilKey.PublicKeyBytes(); err == nil {
			t.Fatal("expected nil Key.PublicKeyBytes to return error")
		}
	})

	t.Run("SearchResult.DecryptAll and Keyring.DecryptAll decrypt all payloads", func(t *testing.T) {
		priv1, pub1, err := client.GenerateKey()
		if err != nil {
			t.Fatalf("generate key 1: %v", err)
		}
		priv2, pub2, err := client.GenerateMLKEM1024P384Key()
		if err != nil {
			t.Fatalf("generate key 2: %v", err)
		}
		docKey := make([]byte, 32)
		kwKey := make([]byte, 32)
		_, _ = rand.Read(docKey)
		_, _ = rand.Read(kwKey)

		docEnv, _ := client.NewKeyEnvelope(pub1, "key-1", docKey)
		kwEnv, _ := client.NewKeyEnvelopeWithSuite(pub2, "key-2", kwKey, hpke.MLKEM1024P384(), hpke.HKDFSHA384(), hpke.AES256GCM(), client.DefaultPayloadInfo())

		sealWith := func(key, aad []byte, pt string) client.EncryptedPayload {
			block, _ := aes.NewCipher(key)
			gcm, _ := cipher.NewGCM(block)
			nonce := make([]byte, gcm.NonceSize())
			_, _ = rand.Read(nonce)
			ct := gcm.Seal(nil, nonce, []byte(pt), aad)
			return client.EncryptedPayload{
				Nonce:      base64.StdEncoding.EncodeToString(nonce),
				Ciphertext: base64.StdEncoding.EncodeToString(ct),
			}
		}

		textP := sealWith(docKey, client.BuildAAD("text", "ns:cat", "doc-1"), "body text")
		fieldP := sealWith(docKey, client.BuildAAD("field", "ns:cat", "doc-1", "author"), "alice")
		refP := sealWith(docKey, client.BuildAAD("ref", "ns:cat", "doc-1", "0"), "Section 1")
		kwP := sealWith(kwKey, client.BuildAAD("keyword"), "alpha")

		res := &client.SearchResult{
			ID:                  "doc-1",
			Namespace:           "ns",
			Category:            "cat",
			KeyEnvelope:         docEnv,
			EncryptedText:       &textP,
			EncryptedFields:     map[string]client.EncryptedPayload{"author": fieldP},
			EncryptedReferences: []client.EncryptedPayload{refP},
			EncryptedKeywords: []client.EncryptedKeyword{
				{Payload: kwP, KeyEnvelope: *kwEnv},
			},
		}

		ring := client.Keyring{"key-1": priv1, "key-2": priv2}
		all, err := ring.DecryptAll(res)
		if err != nil {
			t.Fatalf("Keyring.DecryptAll: %v", err)
		}
		if all.Text != "body text" || all.Fields["author"] != "alice" ||
			len(all.References) != 1 || all.References[0] != "Section 1" ||
			len(all.Keywords) != 1 || all.Keywords[0] != "alpha" {
			t.Fatalf("unexpected DecryptAll result: %+v", all)
		}

		// Single-key SearchResult.DecryptAll when all envelopes use key-1
		kw1Env, _ := client.NewKeyEnvelope(pub1, "key-1", kwKey)
		resSingle := *res
		resSingle.EncryptedKeywords = []client.EncryptedKeyword{{Payload: kwP, KeyEnvelope: *kw1Env}}
		allSingle, err := resSingle.DecryptAll(priv1, client.WithExpectedKeyID("key-1"))
		if err != nil {
			t.Fatalf("SearchResult.DecryptAll: %v", err)
		}
		if allSingle.Text != "body text" || len(allSingle.Keywords) != 1 || allSingle.Keywords[0] != "alpha" {
			t.Fatalf("unexpected single-key DecryptAll result: %+v", allSingle)
		}
	})

	t.Run("Documents.Add and Search.Query trim whitespace from identifiers", func(t *testing.T) {
		var addReq, searchReq map[string]any
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/search/documents":
				_ = json.NewDecoder(r.Body).Decode(&addReq)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "doc-1", "namespace": "ns-1", "added": true})
			case "/v1/search/query":
				_ = json.NewDecoder(r.Body).Decode(&searchReq)
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			}
		})

		if _, err := c.Search.Documents.Add(context.Background(), client.DocumentOptions[client.Text]{
			Namespace: "  ns-1 ",
			Category:  " cat-1 ",
			ID:        " doc-1 ",
			KeyName:   " key-1 ",
			Content:   client.Text("hello"),
		}); err != nil {
			t.Fatalf("Add: %v", err)
		}
		if addReq["namespace"] != "ns-1" || addReq["category"] != "cat-1" || addReq["id"] != "doc-1" || addReq["key_name"] != "key-1" {
			t.Fatalf("expected trimmed Add fields, got %v", addReq)
		}

		if _, err := c.Search.Query(context.Background(), client.SearchOptions{
			Namespace:  " ns-1 ",
			Categories: []string{"cat-1"},
			Query:      "hello",
		}); err != nil {
			t.Fatalf("Query: %v", err)
		}
		if searchReq["namespace"] != "ns-1" {
			t.Fatalf("expected trimmed Search namespace, got %v", searchReq["namespace"])
		}
	})

	t.Run("Keys.Rotate rejects invalid OldPrivateKey KEM upfront and empty SessionID", func(t *testing.T) {
		x25519Raw, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ecdh: %v", err)
		}
		classicalPriv, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(x25519Raw.Bytes())
		if err != nil {
			t.Fatalf("NewPrivateKey: %v", err)
		}

		serverCalled := false
		c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCalled = true
			w.WriteHeader(http.StatusInternalServerError)
		})
		if _, err := c.Search.Keys.Rotate(context.Background(), client.RotateOptions{
			OldKeyName:    "old",
			NewKeyName:    "new",
			OldPrivateKey: classicalPriv,
			NewPublicKey:  []byte{1, 2, 3},
		}); err == nil {
			t.Fatal("expected Rotate to reject classical OldPrivateKey KEM upfront")
		}
		if serverCalled {
			t.Fatal("expected invalid OldPrivateKey KEM check to run before network call")
		}

		oldPriv, _, _ := client.GenerateKey()
		_, newPub, _ := client.GenerateKey()
		c2, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.HasPrefix(r.URL.Path, "/v1/search/keys/new") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":       "new",
					"public_key": base64.StdEncoding.EncodeToString(newPub),
					"kem":        "HPKE_KEM_MLKEM768_X25519",
					"kdf":        "HPKE_KDF_HKDF_SHA256",
					"aead":       "HPKE_AEAD_CHACHA20_POLY1305",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"done":       false,
				"session_id": "",
				"entries":    []any{map[string]any{"id": "1"}},
			})
		})
		if _, err := c2.Search.Keys.Rotate(context.Background(), client.RotateOptions{
			OldKeyName:    "old",
			NewKeyName:    "new",
			OldPrivateKey: oldPriv,
			NewPublicKey:  newPub,
		}); err == nil {
			t.Fatal("expected Rotate to fail closed on empty SessionID when done is false")
		}
	})
}
