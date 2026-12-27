// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package regtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// RPCError is a JSON-RPC error object returned by the node.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// RPCClient is a minimal Core-style JSON-RPC 1.0 client with HTTP Basic auth.
type RPCClient struct {
	URL      string
	User     string
	Password string
	HTTP     *http.Client
}

// NewRPCClient returns a client for http://addr/ (addr is host:port).
func NewRPCClient(addr, user, password string) *RPCClient {
	return &RPCClient{
		URL:      "http://" + addr + "/",
		User:     user,
		Password: password,
		HTTP:     &http.Client{Timeout: 120 * time.Second},
	}
}

// CallRaw invokes method and returns the raw "result" JSON.
func (c *RPCClient) CallRaw(method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": "regtest", "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("%s: HTTP %d: %s", method, res.StatusCode, truncate(string(raw), 300))
	}
	if wrap.Error != nil {
		return nil, wrap.Error
	}
	return wrap.Result, nil
}

// Call invokes method and decodes the result into out (out may be nil).
func (c *RPCClient) Call(out any, method string, params ...any) error {
	raw, err := c.CallRaw(method, params...)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: decode %s: %w", method, truncate(string(raw), 200), err)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
