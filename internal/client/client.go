// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

// Package client is a small OPNsense REST API client. It has no dependency on
// Terraform types: resources translate between their models and this package.
//
// API paths are given without the "/api/" prefix, as "<module>/<controller>/<command>",
// for example "firewall/alias/searchItem".
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout is the HTTP timeout used when Config.Timeout is zero.
const DefaultTimeout = 60 * time.Second

// maxResponseSize caps the size of a response body read from the API.
const maxResponseSize = 32 << 20

// htmlUnescaper reverts the htmlspecialchars(ENT_NOQUOTES) encoding OPNsense
// applies to its whole JSON output, so "a & b" is not read back as
// "a &amp; b". It works in a single pass, which keeps it exact ("&amp;lt;"
// becomes "&lt;").
var htmlUnescaper = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&")

// Config holds the settings used to build a Client.
type Config struct {
	// URI is the base URL of the OPNsense instance, for example
	// "https://opnsense.example.com". A trailing "/api" is accepted.
	URI string
	// APIKey and APISecret are the credentials of an OPNsense API key.
	APIKey    string
	APISecret string
	// Insecure disables TLS certificate verification.
	Insecure bool
	// Timeout is the HTTP timeout of each request; DefaultTimeout when zero.
	Timeout time.Duration
	// UserAgent is sent with each request when not empty.
	UserAgent string
	// HTTPClient replaces the default HTTP client (Insecure and Timeout are
	// then ignored). Mostly useful in tests.
	HTTPClient *http.Client
}

// Client calls the OPNsense REST API. It is safe for concurrent use.
type Client struct {
	baseURL   *url.URL
	apiKey    string
	apiSecret string
	userAgent string
	http      *http.Client
	// applyLocks serializes the apply calls of each path (see Reconfigure).
	applyLocks sync.Map // Path -> *sync.Mutex.
}

// New validates cfg and returns a Client. It does not contact the API.
func New(cfg Config) (*Client, error) {
	base, err := parseBaseURL(cfg.URI)
	if err != nil {
		return nil, err
	}

	if cfg.APIKey == "" || cfg.APISecret == "" {
		return nil, errors.New("the OPNsense API key and secret must not be empty")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.Timeout
		if timeout == 0 {
			timeout = DefaultTimeout
		}

		transport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, errors.New("unexpected type for http.DefaultTransport")
		}

		transport = transport.Clone()
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.Insecure, //nolint:gosec // Explicit user choice (insecure = true).
		}

		httpClient = &http.Client{Timeout: timeout, Transport: transport}
	}

	return &Client{
		baseURL:   base,
		apiKey:    cfg.APIKey,
		apiSecret: cfg.APISecret,
		userAgent: cfg.UserAgent,
		http:      httpClient,
	}, nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid OPNsense URI %q: %w", raw, err)
	}

	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid OPNsense URI %q: expected http(s)://host[:port]", raw)
	}

	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid OPNsense URI %q: credentials, query and fragment are not allowed", raw)
	}

	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api")
	u.RawPath = ""

	return u, nil
}

// Get sends a GET request to path and decodes the JSON response into out
// (ignored when nil).
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// Post sends a POST request to path with in encoded as JSON (no body when in
// is nil) and decodes the JSON response into out (ignored when nil).
func (c *Client) Post(ctx context.Context, path string, in, out any) error {
	return c.do(ctx, http.MethodPost, path, in, out)
}

// endpoint returns the URL of an API path. path is already escaped: helpers
// escape the UUIDs they append with url.PathEscape.
func (c *Client) endpoint(path string) (string, error) {
	u := *c.baseURL
	u.RawPath = c.baseURL.EscapedPath() + "/api/" + strings.Trim(path, "/")

	unescaped, err := url.PathUnescape(u.RawPath)
	if err != nil {
		return "", fmt.Errorf("invalid API path %q: %w", path, err)
	}

	u.Path = unescaped

	return u.String(), nil
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader

	if in != nil {
		payload, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encoding request for %s %s: %w", method, path, err)
		}

		body = bytes.NewReader(payload)
	}

	endpoint, err := c.endpoint(path)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return fmt.Errorf("building request for %s %s: %w", method, path, err)
	}

	req.SetBasicAuth(c.apiKey, c.apiSecret)
	req.Header.Set("Accept", "application/json")

	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("calling OPNsense API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("reading OPNsense API response for %s %s: %w", method, path, err)
	}

	data = []byte(htmlUnescaper.Replace(string(data)))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return newAPIError(method, path, resp.StatusCode, data)
	}

	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	if err := json.Unmarshal(data, out); err != nil {
		return &APIError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Message:    "invalid JSON response: " + truncate(string(data)),
		}
	}

	return nil
}
