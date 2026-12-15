// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testKey    = "test-key"
	testSecret = "test-secret"
)

// recorded is what the fake API saw for the last request.
type recorded struct {
	Method      string
	Path        string
	ContentType string
	UserAgent   string
	Body        string
}

// newTestClient starts a fake OPNsense API that answers every request with
// status and body, and returns a client pointed at it.
func newTestClient(t *testing.T, status int, body string) (*Client, *recorded) {
	t.Helper()

	rec := &recorded{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != testKey || pass != testSecret {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		data, _ := io.ReadAll(r.Body)
		*rec = recorded{
			Method:      r.Method,
			Path:        r.URL.EscapedPath(),
			ContentType: r.Header.Get("Content-Type"),
			UserAgent:   r.Header.Get("User-Agent"),
			Body:        string(data),
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{URI: srv.URL + "/", APIKey: testKey, APISecret: testSecret, UserAgent: "test-agent"})
	if err != nil {
		t.Fatalf("New: %s", err)
	}

	return c, rec
}

func TestNewValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  Config
		want string // Expected base URL, empty when New must fail.
	}{
		{"https", Config{URI: "https://fw.example.com", APIKey: "k", APISecret: "s"}, "https://fw.example.com"},
		{"api suffix and port", Config{URI: "https://fw:8443/api/", APIKey: "k", APISecret: "s"}, "https://fw:8443"},
		{"sub path", Config{URI: "http://proxy/opnsense", APIKey: "k", APISecret: "s"}, "http://proxy/opnsense"},
		{"no scheme", Config{URI: "fw.example.com", APIKey: "k", APISecret: "s"}, ""},
		{"bad scheme", Config{URI: "ftp://fw", APIKey: "k", APISecret: "s"}, ""},
		{"credentials in URI", Config{URI: "https://u:p@fw", APIKey: "k", APISecret: "s"}, ""},
		{"missing secret", Config{URI: "https://fw", APIKey: "k"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := New(tc.cfg)
			if tc.want == "" {
				if err == nil {
					t.Fatal("expected an error")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}

			if got := c.baseURL.String(); got != tc.want {
				t.Errorf("base URL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRequests(t *testing.T) {
	t.Parallel()

	c, rec := newTestClient(t, http.StatusOK, `{"status":"ok"}`)

	var out map[string]string
	if err := c.Get(t.Context(), "/core/firmware/status/", &out); err != nil {
		t.Fatalf("Get: %s", err)
	}

	if rec.Method != http.MethodGet || rec.Path != "/api/core/firmware/status" || rec.ContentType != "" {
		t.Errorf("unexpected GET request: %+v", rec)
	}

	if rec.UserAgent != "test-agent" || out["status"] != "ok" {
		t.Errorf("unexpected user agent %q or output %v", rec.UserAgent, out)
	}

	if err := c.Post(t.Context(), "firewall/alias/addItem", map[string]any{"a": 1}, nil); err != nil {
		t.Fatalf("Post: %s", err)
	}

	if rec.Method != http.MethodPost || rec.ContentType != "application/json" || rec.Body != `{"a":1}` {
		t.Errorf("unexpected POST request: %+v", rec)
	}

	if err := c.Post(t.Context(), "firewall/alias/reconfigure", nil, nil); err != nil {
		t.Fatalf("Post without body: %s", err)
	}

	if rec.Body != "" || rec.ContentType != "" {
		t.Errorf("POST without payload must not send a body: %+v", rec)
	}
}

func TestAPIErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   []string
	}{
		{"not found", http.StatusNotFound, `{"errorMessage":"Endpoint not found"}`, []string{"HTTP 404", "Endpoint not found"}},
		{"forbidden", http.StatusForbidden, `{"message":"Forbidden"}`, []string{"HTTP 403", "privilege"}},
		{"plain text", http.StatusInternalServerError, "boom", []string{"HTTP 500", "boom"}},
		{"invalid JSON", http.StatusOK, "<html>", []string{"invalid JSON"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, _ := newTestClient(t, tc.status, tc.body)

			var out map[string]any

			err := c.Get(t.Context(), "core/x/y", &out)

			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *APIError, got %v", err)
			}

			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

func TestUnauthorized(t *testing.T) {
	t.Parallel()

	c, _ := newTestClient(t, http.StatusOK, `{}`)
	c.apiSecret = "wrong"

	err := c.Get(t.Context(), "core/x/y", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected an HTTP 401 error, got %v", err)
	}

	if strings.Contains(err.Error(), "wrong") {
		t.Errorf("error leaks the secret: %s", err)
	}
}

func TestTLSVerification(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)

	strict, err := New(Config{URI: srv.URL, APIKey: "k", APISecret: "s"})
	if err != nil {
		t.Fatal(err)
	}

	if err := strict.Get(t.Context(), "core/x/y", nil); err == nil {
		t.Error("expected a certificate error with insecure = false")
	}

	insecure, err := New(Config{URI: srv.URL, APIKey: "k", APISecret: "s", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}

	if err := insecure.Get(t.Context(), "core/x/y", nil); err != nil {
		t.Errorf("unexpected error with insecure = true: %s", err)
	}
}

func TestSearchItems(t *testing.T) {
	t.Parallel()

	c, rec := newTestClient(t, http.StatusOK, `{"rows":[{"uuid":"a"},{"uuid":"b"}],"rowCount":2,"total":2,"current":1}`)

	rows, err := c.SearchItems(t.Context(), "firewall/alias/searchItem")
	if err != nil {
		t.Fatalf("SearchItems: %s", err)
	}

	if len(rows) != 2 || rec.Body != `{"current":1,"rowCount":-1}` {
		t.Errorf("unexpected rows %s or request body %q", rows, rec.Body)
	}
}

func TestGetItem(t *testing.T) {
	t.Parallel()

	c, rec := newTestClient(t, http.StatusOK, `{"alias":{"name":"web","enabled":"1"}}`)

	item, err := c.GetItem(t.Context(), "firewall/alias/getItem", "a/b")
	if err != nil {
		t.Fatalf("GetItem: %s", err)
	}

	if rec.Path != "/api/firewall/alias/getItem/a%2Fb" {
		t.Errorf("UUID not escaped: %s", rec.Path)
	}

	var got map[string]string
	if err := json.Unmarshal(item, &got); err != nil || got["name"] != "web" {
		t.Errorf("unexpected item %s (%v)", item, err)
	}

	for _, body := range []string{`[]`, `{}`, `{"alias":[]}`} {
		c, _ := newTestClient(t, http.StatusOK, body)
		if _, err := c.GetItem(t.Context(), "firewall/alias/getItem", "x"); !errors.Is(err, ErrNotFound) {
			t.Errorf("body %s: expected ErrNotFound, got %v", body, err)
		}
	}

	for _, uuid := range []string{"", ".", ".."} {
		if _, err := c.GetItem(t.Context(), "firewall/alias/getItem", uuid); err == nil {
			t.Errorf("expected an error for UUID %q", uuid)
		}
	}

	c, _ = newTestClient(t, http.StatusOK, `{"a":{},"b":{}}`)
	if _, err := c.GetItem(t.Context(), "firewall/alias/getItem", "x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("expected an unexpected-shape error, got %v", err)
	}
}

func TestAddAndSetItem(t *testing.T) {
	t.Parallel()

	c, rec := newTestClient(t, http.StatusOK, `{"result":"saved","uuid":"1234"}`)

	uuid, err := c.AddItem(t.Context(), "firewall/alias/addItem", "alias", map[string]string{"name": "web"})
	if err != nil || uuid != "1234" {
		t.Fatalf("AddItem = %q, %v", uuid, err)
	}

	if rec.Body != `{"alias":{"name":"web"}}` {
		t.Errorf("unexpected body %s", rec.Body)
	}

	if err := c.SetItem(t.Context(), "firewall/alias/setItem", "alias", "1234", map[string]string{}); err != nil {
		t.Fatalf("SetItem: %s", err)
	}

	if rec.Path != "/api/firewall/alias/setItem/1234" {
		t.Errorf("unexpected path %s", rec.Path)
	}

	c, _ = newTestClient(t, http.StatusOK,
		`{"result":"failed","validations":{"alias.name":"Name exists.","alias.type":["Bad","Type"]}}`)

	_, err = c.AddItem(t.Context(), "firewall/alias/addItem", "alias", map[string]string{})

	var vErr *ValidationError
	if !errors.As(err, &vErr) {
		t.Fatalf("expected *ValidationError, got %v", err)
	}

	want := map[string]string{"alias.name": "Name exists.", "alias.type": "Bad; Type"}
	if !reflect.DeepEqual(vErr.Fields, want) {
		t.Errorf("fields = %v, want %v", vErr.Fields, want)
	}

	if !strings.Contains(err.Error(), "alias.name: Name exists.; alias.type: Bad; Type") {
		t.Errorf("unexpected message: %s", err)
	}
}

func TestDelItem(t *testing.T) {
	t.Parallel()

	c, rec := newTestClient(t, http.StatusOK, `{"result":"deleted"}`)
	if err := c.DelItem(t.Context(), "firewall/alias/delItem", "1234"); err != nil {
		t.Fatalf("DelItem: %s", err)
	}

	if rec.Method != http.MethodPost || rec.Path != "/api/firewall/alias/delItem/1234" {
		t.Errorf("unexpected request %+v", rec)
	}

	c, _ = newTestClient(t, http.StatusOK, `{"result":"not found"}`)
	if err := c.DelItem(t.Context(), "firewall/alias/delItem", "1234"); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}

	c, _ = newTestClient(t, http.StatusOK, `{"result":"failed"}`)
	if err := c.DelItem(t.Context(), "firewall/alias/delItem", "1234"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("expected an API error, got %v", err)
	}
}

func TestReconfigure(t *testing.T) {
	t.Parallel()

	c, _ := newTestClient(t, http.StatusOK, `{"status":"ok\n"}`)
	if err := c.Reconfigure(t.Context(), "firewall/alias/reconfigure"); err != nil {
		t.Errorf("Reconfigure: %s", err)
	}

	c, _ = newTestClient(t, http.StatusOK, `{"status":"failed"}`)
	if err := c.Reconfigure(t.Context(), "firewall/alias/reconfigure"); err == nil {
		t.Error("expected an error")
	}
}

func TestReconfigureService(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, status string
		enabled      bool
		wantErr      bool
	}{
		{name: "ok", status: "ok", enabled: true},
		{name: "failed while disabled", status: "failed", enabled: false},
		{name: "failed while enabled", status: "failed", enabled: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				switch r.URL.Path {
				case "/api/ipsec/service/reconfigure":
					_, _ = fmt.Fprintf(w, `{"status":%q,"status_msg":"Service \"ipsec\" failed to stop."}`, tc.status)
				case "/api/ipsec/connections/isEnabled":
					_, _ = fmt.Fprintf(w, `{"enabled":%t}`, tc.enabled)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			c, err := New(Config{URI: srv.URL, APIKey: "key", APISecret: "secret"})
			if err != nil {
				t.Fatal(err)
			}

			err = c.ReconfigureService(t.Context(), "ipsec/service/reconfigure", "ipsec/connections/isEnabled")
			if (err != nil) != tc.wantErr {
				t.Fatalf("ReconfigureService error = %v, want error %t", err, tc.wantErr)
			}

			if err != nil && !strings.Contains(err.Error(), "failed to stop") {
				t.Errorf("the error should carry status_msg: %s", err)
			}
		})
	}
}

// TestReconfigureSerialized checks that concurrent apply calls of one path do
// not overlap: OPNsense fails to start a service restarted twice at once.
func TestReconfigureSerialized(t *testing.T) {
	t.Parallel()

	var running, overlaps atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if running.Add(1) > 1 {
			overlaps.Add(1)
		}

		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"ok"}`)
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{URI: srv.URL, APIKey: "key", APISecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if err := c.Reconfigure(t.Context(), "netsnmp/service/reconfigure"); err != nil {
				t.Error(err)
			}
		})
	}

	wg.Wait()

	if n := overlaps.Load(); n != 0 {
		t.Errorf("%d reconfigure call(s) overlapped", n)
	}
}

func TestReconfigureServiceStatus(t *testing.T) {
	t.Parallel()

	for status, wantErr := range map[string]bool{"disabled": false, "stopped": true, "running": true} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				if r.URL.Path == "/api/netsnmp/service/status" {
					_, _ = fmt.Fprintf(w, `{"status":%q,"widget":{}}`, status)

					return
				}

				_, _ = fmt.Fprint(w, `{"status":"failed"}`)
			}))
			t.Cleanup(srv.Close)

			c, err := New(Config{URI: srv.URL, APIKey: "key", APISecret: "secret"})
			if err != nil {
				t.Fatal(err)
			}

			err = c.ReconfigureService(t.Context(), "netsnmp/service/reconfigure", "netsnmp/service/status")
			if (err != nil) != wantErr {
				t.Errorf("ReconfigureService error = %v, want error %t", err, wantErr)
			}
		})
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()

	c, _ := newTestClient(t, http.StatusOK, `{"general":{"enabled":"1","syslocation":"a &amp; b"}}`)

	raw, err := c.GetSettings(t.Context(), "netsnmp/general/get")
	if err != nil {
		t.Fatal(err)
	}

	if want := `{"enabled":"1","syslocation":"a & b"}`; string(raw) != want {
		t.Errorf("GetSettings = %s, want %s", raw, want)
	}

	c, rec := newTestClient(t, http.StatusOK, `{"result":"saved"}`)
	if err := c.SetSettings(t.Context(), "netsnmp/general/set", "general", map[string]string{"syslocation": "x"}); err != nil {
		t.Fatal(err)
	}

	if want := `{"general":{"syslocation":"x"}}`; rec.Body != want {
		t.Errorf("SetSettings body = %s, want %s", rec.Body, want)
	}

	c, _ = newTestClient(t, http.StatusOK, `{"result":"failed","validations":{"general.listen":"Invalid"}}`)

	var verr *ValidationError
	if err := c.SetSettings(t.Context(), "netsnmp/general/set", "general", map[string]string{}); !errors.As(err, &verr) {
		t.Errorf("expected a ValidationError, got %v", err)
	}
}

func TestSelectedKeys(t *testing.T) {
	t.Parallel()

	raw := json.RawMessage(`{
		"host":    {"value": "Host(s)",    "selected": 1},
		"network": {"value": "Network(s)", "selected": 0},
		"port":    {"value": "Port(s)",    "selected": "1"},
		"url":     {"value": "URL",        "selected": true}
	}`)

	got, err := SelectedKeys(raw)
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"host", "port", "url"}; !reflect.DeepEqual(got, want) {
		t.Errorf("SelectedKeys = %v, want %v", got, want)
	}

	if got, err := SelectedKeys(json.RawMessage(`[]`)); err != nil || len(got) != 0 {
		t.Errorf("empty list: %v, %v", got, err)
	}

	// PHP encodes keys "0", "1", "2" as a JSON array.
	got, err = SelectedKeys(json.RawMessage(`[{"value":"IKEv1+IKEv2","selected":0},{"value":"IKEv1","selected":0},{"value":"IKEv2","selected":1}]`))
	if err != nil || !reflect.DeepEqual(got, []string{"2"}) {
		t.Errorf("array list: %v, %v", got, err)
	}

	if _, err := SelectedKeys(json.RawMessage(`"x"`)); err == nil {
		t.Error("expected an error for a non-object")
	}
}

func TestHTMLEntities(t *testing.T) {
	t.Parallel()

	// OPNsense encodes its JSON output with htmlspecialchars(ENT_NOQUOTES).
	c, _ := newTestClient(t, http.StatusOK, `{"description":"a &amp; b &lt;c&gt; &amp;lt;"}`)

	var out map[string]string
	if err := c.Get(t.Context(), "core/x/y", &out); err != nil {
		t.Fatal(err)
	}

	if want := "a & b <c> &lt;"; out["description"] != want {
		t.Errorf("description = %q, want %q", out["description"], want)
	}

	c, _ = newTestClient(t, http.StatusBadRequest, `{"errorMessage":"Cannot delete alias a &amp; b"}`)
	if err := c.Get(t.Context(), "core/x/y", nil); err == nil || !strings.Contains(err.Error(), "alias a & b") {
		t.Errorf("unexpected error: %v", err)
	}
}
