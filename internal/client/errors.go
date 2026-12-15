// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ErrNotFound is returned (wrapped) when the requested object does not exist.
var ErrNotFound = errors.New("object not found")

// APIError is returned when the API answers with an HTTP error or an
// unexpected response.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("OPNsense API %s %s: HTTP %d", e.Method, e.Path, e.StatusCode)

	switch e.StatusCode {
	case http.StatusUnauthorized:
		msg += " (check the API key and secret)"
	case http.StatusForbidden:
		msg += " (the API key's user lacks the privilege for this endpoint)"
	}

	if e.Message != "" {
		msg += ": " + e.Message
	}

	return msg
}

// ReconfigureError is returned when a service reconfigure call answers with
// a status other than "ok".
type ReconfigureError struct {
	APIError
}

// ValidationError is returned when OPNsense rejects an object. Fields maps
// the field path (for example "alias.name") to its validation message.
type ValidationError struct {
	Path   string
	Fields map[string]string
}

func (e *ValidationError) Error() string {
	if len(e.Fields) == 0 {
		return fmt.Sprintf("OPNsense API %s: the object was not saved", e.Path)
	}

	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+e.Fields[k])
	}

	return fmt.Sprintf("OPNsense API %s: validation failed: %s", e.Path, strings.Join(parts, "; "))
}

func newAPIError(method, path string, status int, body []byte) *APIError {
	e := &APIError{Method: method, Path: path, StatusCode: status}

	var payload map[string]any
	if json.Unmarshal(body, &payload) == nil {
		for _, key := range []string{"message", "errorMessage", "error"} {
			if s, ok := payload[key].(string); ok && s != "" {
				e.Message = s

				return e
			}
		}
	}

	e.Message = truncate(strings.TrimSpace(string(body)))

	return e
}

func truncate(s string) string {
	const limit = 200
	if len(s) <= limit {
		return s
	}

	return s[:limit] + "..."
}

// validationFields flattens the "validations" object of a save response.
// Values are strings, or lists of strings on some endpoints.
func validationFields(raw map[string]any) map[string]string {
	fields := make(map[string]string, len(raw))

	for k, v := range raw {
		switch msg := v.(type) {
		case string:
			fields[k] = msg
		case []any:
			parts := make([]string, 0, len(msg))
			for _, p := range msg {
				parts = append(parts, fmt.Sprint(p))
			}

			fields[k] = strings.Join(parts, "; ")
		default:
			fields[k] = fmt.Sprint(msg)
		}
	}

	return fields
}
