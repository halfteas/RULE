package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrAmbiguousApply marks a PUT /configs transport failure after request send (outcome unknown).
var ErrAmbiguousApply = errors.New("ambiguous apply")

type ambiguousError struct{ msg string }

func (e ambiguousError) Error() string { return e.msg }
func (e ambiguousError) Unwrap() error { return ErrAmbiguousApply }

type controllerClient struct {
	baseURL string
	secret  string
	http    *http.Client
}

func newControllerClient(baseURL, secret string) *controllerClient {
	return &controllerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy: nil,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *controllerClient) requestJSON(method, path string, body any, out any) (int, error) {
	var reader io.Reader
	hasBody := false
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(b)
		hasBody = true
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return 0, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		msg := string(raw)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return resp.StatusCode, fmt.Errorf("%s %s rejected with HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// putConfigs sends PUT /configs ONCE, distinguishing clean HTTP errors from ambiguous drops.
func (c *controllerClient) putConfigs(yamlPath string, force bool) error {
	payload, err := json.Marshal(map[string]string{"path": yamlPath})
	if err != nil {
		return err
	}
	q := "false"
	if force {
		q = "true"
	}
	req, err := http.NewRequest(http.MethodPut, c.baseURL+"/configs?force="+q, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return ambiguousError{msg: fmt.Sprintf("PUT /configs transport error (outcome unknown): %v", err)}
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if readErr != nil {
		return ambiguousError{msg: fmt.Sprintf("PUT /configs body read error (outcome unknown): %v", readErr)}
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	msg := string(raw)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return fmt.Errorf("PUT /configs rejected with HTTP %d: %s", resp.StatusCode, msg)
}

func (c *controllerClient) putRuleProvider(name string) error {
	enc := url.PathEscape(name)
	st, err := c.requestJSON(http.MethodPut, "/providers/rules/"+enc, nil, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK && st != http.StatusNoContent {
		return fmt.Errorf("PUT /providers/rules/%s returned HTTP %d", name, st)
	}
	return nil
}

func (c *controllerClient) selectProxy(group, member string) error {
	enc := url.PathEscape(group)
	st, err := c.requestJSON(http.MethodPut, "/proxies/"+enc, map[string]string{"name": member}, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK && st != http.StatusNoContent {
		return fmt.Errorf("PUT /proxies/%s -> %s returned HTTP %d", group, member, st)
	}
	return nil
}
