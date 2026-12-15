// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Helpers for the CRUD endpoints that most OPNsense controllers share
// (ApiMutableModelControllerBase): searchItem, getItem, addItem, setItem,
// delItem, plus the service "reconfigure" call. Each helper takes the full
// command path, so controllers with other command names work as well, for
// example SearchItems(ctx, "firewall/alias/searchItem").

type saveResponse struct {
	Result      string         `json:"result"`
	UUID        string         `json:"uuid"`
	Validations map[string]any `json:"validations"`
}

type searchResponse struct {
	Rows []json.RawMessage `json:"rows"`
}

// withUUID appends an escaped UUID to path. It rejects values that would
// silently target another endpoint.
func withUUID(path, uuid string) (string, error) {
	if uuid == "" || uuid == "." || uuid == ".." {
		return "", fmt.Errorf("%s: invalid object UUID %q", path, uuid)
	}

	return strings.TrimRight(path, "/") + "/" + url.PathEscape(uuid), nil
}

// SearchItems returns every row of a search endpoint (no paging).
func (c *Client) SearchItems(ctx context.Context, path string) ([]json.RawMessage, error) {
	var resp searchResponse

	req := map[string]any{"current": 1, "rowCount": -1}
	if err := c.Post(ctx, path, req, &resp); err != nil {
		return nil, err
	}

	return resp.Rows, nil
}

// GetItem returns the object with the given UUID, unwrapped from the
// single-key envelope OPNsense puts around it (for example {"alias": {...}}).
// It returns an error wrapping ErrNotFound when the object does not exist.
func (c *Client) GetItem(ctx context.Context, path, uuid string) (json.RawMessage, error) {
	full, err := withUUID(path, uuid)
	if err != nil {
		return nil, err
	}

	var raw json.RawMessage
	if err := c.Get(ctx, full, &raw); err != nil {
		return nil, err
	}

	if isEmptyJSON(raw) {
		return nil, fmt.Errorf("%s: %w", full, ErrNotFound)
	}

	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil || len(envelope) != 1 {
		return nil, &APIError{
			Method:     http.MethodGet,
			Path:       full,
			StatusCode: http.StatusOK,
			Message:    "expected a single-key object, got: " + truncate(string(raw)),
		}
	}

	for _, item := range envelope {
		if isEmptyJSON(item) {
			return nil, fmt.Errorf("%s: %w", full, ErrNotFound)
		}

		return item, nil
	}

	return nil, fmt.Errorf("%s: %w", full, ErrNotFound) // Unreachable.
}

// AddItem creates an object sent as {key: item} and returns its UUID.
func (c *Client) AddItem(ctx context.Context, path, key string, item any) (string, error) {
	resp, err := c.save(ctx, path, key, item)
	if err != nil {
		return "", err
	}

	if resp.UUID == "" {
		return "", &APIError{
			Method:     http.MethodPost,
			Path:       path,
			StatusCode: http.StatusOK,
			Message:    "the object was saved but no UUID was returned",
		}
	}

	return resp.UUID, nil
}

// SetItem updates the object with the given UUID, sent as {key: item}.
func (c *Client) SetItem(ctx context.Context, path, key, uuid string, item any) error {
	full, err := withUUID(path, uuid)
	if err != nil {
		return err
	}

	_, err = c.save(ctx, full, key, item)

	return err
}

func (c *Client) save(ctx context.Context, path, key string, item any) (*saveResponse, error) {
	var resp saveResponse
	if err := c.Post(ctx, path, map[string]any{key: item}, &resp); err != nil {
		return nil, err
	}

	if !strings.EqualFold(resp.Result, "saved") {
		return nil, &ValidationError{Path: path, Fields: validationFields(resp.Validations)}
	}

	return &resp, nil
}

// DelItem deletes the object with the given UUID. It returns an error
// wrapping ErrNotFound when the object does not exist.
func (c *Client) DelItem(ctx context.Context, path, uuid string) error {
	full, err := withUUID(path, uuid)
	if err != nil {
		return err
	}

	var resp saveResponse
	if err := c.Post(ctx, full, nil, &resp); err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(resp.Result)) {
	case "deleted":
		return nil
	case "not found":
		return fmt.Errorf("%s: %w", full, ErrNotFound)
	default:
		return &APIError{
			Method:     http.MethodPost,
			Path:       full,
			StatusCode: http.StatusOK,
			Message:    "unexpected delete result " + fmt.Sprintf("%q", resp.Result),
		}
	}
}

// applyLock returns the mutex serializing the apply calls of path.
func (c *Client) applyLock(path string) *sync.Mutex {
	lock, _ := c.applyLocks.LoadOrStore(path, &sync.Mutex{})
	mu, _ := lock.(*sync.Mutex) // Only *sync.Mutex values are stored.

	return mu
}

// Reconfigure applies the saved configuration of a service, for example
// Reconfigure(ctx, "firewall/alias/reconfigure").
//
// Terraform creates independent resources in parallel; two concurrent
// reconfigure calls of a service that restarts (stop, then start) make one
// of the starts fail. The calls of each path are therefore serialized.
func (c *Client) Reconfigure(ctx context.Context, path string) error {
	c.applyLock(path).Lock()
	defer c.applyLock(path).Unlock()

	var resp struct {
		Status    string `json:"status"`
		StatusMsg string `json:"status_msg"`
	}

	if err := c.Post(ctx, path, nil, &resp); err != nil {
		return err
	}

	if !strings.EqualFold(strings.TrimSpace(resp.Status), "ok") {
		msg := "reconfigure returned status " + fmt.Sprintf("%q", resp.Status)
		if resp.StatusMsg != "" {
			msg += " (" + resp.StatusMsg + ")"
		}

		return &ReconfigureError{APIError{
			Method:     http.MethodPost,
			Path:       path,
			StatusCode: http.StatusOK,
			Message:    msg,
		}}
	}

	return nil
}

// ReconfigureService applies the saved configuration of a service that can be
// disabled, such as IPsec: when it is disabled, OPNsense still generates its
// configuration but reports "failed" because stopping the stopped service
// fails. enabledPath tells whether the service is enabled: it returns
// {"enabled": true|false} (ipsec/connections/isEnabled) or the
// {"status": "disabled"|"running"|...} of a service controller
// (netsnmp/service/status). A failed reconfigure of a disabled service is
// therefore not an error.
func (c *Client) ReconfigureService(ctx context.Context, path, enabledPath string) error {
	err := c.Reconfigure(ctx, path)

	var failed *ReconfigureError
	if !errors.As(err, &failed) {
		return err
	}

	var state struct {
		Enabled *bool  `json:"enabled"`
		Status  string `json:"status"`
	}

	if getErr := c.Get(ctx, enabledPath, &state); getErr != nil {
		return err
	}

	if (state.Enabled != nil && !*state.Enabled) || state.Status == "disabled" {
		return nil
	}

	return err
}

// GetSettings returns the settings object of a controller without items, for
// example GetSettings(ctx, "netsnmp/general/get"), unwrapped from its
// single-key envelope ({"general": {...}}).
func (c *Client) GetSettings(ctx context.Context, path string) (json.RawMessage, error) {
	var envelope map[string]json.RawMessage
	if err := c.Get(ctx, path, &envelope); err != nil {
		return nil, err
	}

	if len(envelope) != 1 {
		return nil, &APIError{
			Method:     http.MethodGet,
			Path:       path,
			StatusCode: http.StatusOK,
			Message:    "expected a single-key object",
		}
	}

	for _, settings := range envelope {
		return settings, nil
	}

	return nil, nil // Unreachable.
}

// SetSettings saves the settings object of a controller, sent as
// {key: settings}, for example SetSettings(ctx, "netsnmp/general/set",
// "general", ...). Fields left out of settings keep their value.
func (c *Client) SetSettings(ctx context.Context, path, key string, settings any) error {
	_, err := c.save(ctx, path, key, settings)

	return err
}

// SelectedKeys returns, in API order, the keys of an OPNsense option list
// ({"key": {"value": "Label", "selected": 1}, ...}) that are selected.
func SelectedKeys(raw json.RawMessage) ([]string, error) {
	if isEmptyJSON(raw) {
		return []string{}, nil
	}

	// PHP encodes an option list whose keys are "0", "1"... as a JSON array:
	// the keys are then the indexes.
	var list []struct {
		Selected any `json:"selected"`
	}
	if err := json.Unmarshal(raw, &list); err == nil {
		keys := []string{}

		for i, opt := range list {
			if isSelected(opt.Selected) {
				keys = append(keys, strconv.Itoa(i))
			}
		}

		return keys, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))

	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("option list: expected a JSON object or array, got %s", truncate(string(raw)))
	}

	keys := []string{}

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("option list: %w", err)
		}

		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("option list: unexpected token %v", tok)
		}

		var opt struct {
			Selected any `json:"selected"`
		}
		if err := dec.Decode(&opt); err != nil {
			return nil, fmt.Errorf("option list %q: %w", key, err)
		}

		if isSelected(opt.Selected) {
			keys = append(keys, key)
		}
	}

	return keys, nil
}

func isSelected(v any) bool {
	switch s := v.(type) {
	case bool:
		return s
	case float64:
		return s != 0
	case string:
		return s != "" && s != "0"
	default:
		return false
	}
}

func isEmptyJSON(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "", "null", "[]", "{}":
		return true
	default:
		return false
	}
}
