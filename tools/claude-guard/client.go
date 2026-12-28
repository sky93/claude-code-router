package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultTimeoutMS = 5000
	maxTimeoutMS     = 60000
	maxConfigFile    = 64 << 10
	maxReviewReply   = 64 << 10
	reviewPath       = "/v1/guardrail/review"
)

type config struct {
	CCRURL    string `json:"ccr_url"`
	APIKey    string `json:"api_key"`
	TimeoutMS *int   `json:"timeout_ms"`
	endpoint  *url.URL
}

type reviewRequest struct {
	Event    string `json:"event"`
	ToolName string `json:"tool_name"`
	CWD      string `json:"cwd"`
	Summary  string `json:"summary"`
}

type reviewResponse struct {
	Verdict    string `json:"verdict"`
	Risk       string `json:"risk"`
	Reason     string `json:"reason"`
	ModelUsed  string `json:"model_used"`
	LatencyMS  int64  `json:"latency_ms"`
	ToolAction string `json:"tool_action,omitempty"`
}

func openPrivateRegular(path string, appendMode bool) (*os.File, error) {
	// Avoid symlink traversal at the file itself and opening a blocking FIFO.
	flags := syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if appendMode {
		flags |= os.O_WRONLY | os.O_CREATE | os.O_APPEND
	}
	file, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode() != 0600 {
		file.Close()
		return nil, errors.New("expected a regular file with mode 0600")
	}
	return file, nil
}

func readJSON(reader io.Reader, limit int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit || !utf8.Valid(data) {
		return errors.New("invalid or oversized JSON input")
	}
	data = bytes.Trim(data, " \t\r\n")
	if len(data) == 0 || data[0] != '{' || json.Unmarshal(data, dst) != nil {
		return errors.New("invalid JSON object")
	}
	return nil
}

func loadConfig(path string) (config, error) {
	var result config
	file, err := openPrivateRegular(path, false)
	if err != nil {
		return result, err
	}
	defer file.Close()
	if err := readJSON(file, maxConfigFile, &result); err != nil {
		return result, err
	}
	if result.APIKey == "" || len(result.APIKey) > 4096 || strings.IndexFunc(result.APIKey, func(r rune) bool {
		return r > unicode.MaxASCII || unicode.IsControl(r) || unicode.IsSpace(r)
	}) >= 0 {
		return result, errors.New("invalid classifier API key")
	}
	if result.TimeoutMS == nil {
		timeout := defaultTimeoutMS
		result.TimeoutMS = &timeout
	}
	if *result.TimeoutMS < 1 || *result.TimeoutMS > maxTimeoutMS {
		return result, errors.New("invalid classifier timeout")
	}
	result.endpoint, err = classifierURL(result.CCRURL)
	return result, err
}

func classifierURL(base string) (*url.URL, error) {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(base, "#") ||
		(parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopbackHost(parsed.Hostname()))) {
		return nil, errors.New("expected an HTTPS classifier URL or a loopback HTTP URL")
	}
	// The CCR guardrail route is always rooted at /v1/guardrail/review.
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, errors.New("classifier URL must not specify a path")
	}
	parsed.Path = reviewPath
	parsed.RawPath = ""
	return parsed, nil
}

func loopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

func review(cfg config, payload reviewRequest) (reviewResponse, error) {
	var result reviewResponse
	data, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	req.Header.Set("X-Claude-Guard", "1")

	dialer := &net.Dialer{}
	transport := &http.Transport{
		// Do not hand the dedicated key to an environment proxy.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Never trust an overridden localhost mapping for cleartext.
			if cfg.endpoint.Scheme == "http" {
				host, port, err := net.SplitHostPort(addr)
				if err != nil || !loopbackHost(host) {
					return nil, errors.New("expected a loopback classifier address")
				}
				if strings.EqualFold(host, "localhost") {
					conn, err := dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
					if err == nil {
						return conn, nil
					}
					addr = net.JoinHostPort("::1", port)
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(*cfg.TimeoutMS) * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, errors.New("classifier returned a non-success status")
	}
	var wire struct {
		reviewResponse
		LatencyMS  *int64          `json:"latency_ms"`
		ToolAction json.RawMessage `json:"tool_action"`
	}
	if err := readJSON(resp.Body, maxReviewReply, &wire); err != nil {
		return result, err
	}
	result = wire.reviewResponse
	if !oneOf(result.Verdict, "OK", "SUSPICIOUS", "UNSURE") || !oneOf(result.Risk, "low", "medium", "high") ||
		strings.TrimSpace(result.Reason) == "" || strings.TrimSpace(result.ModelUsed) == "" || wire.LatencyMS == nil || *wire.LatencyMS < 0 {
		return result, errors.New("classifier returned a malformed verdict")
	}
	// Old gateways omit tool_action. If present, it must match the event and
	// verdict; never let malformed policy metadata turn even OK into a pass.
	if wire.ToolAction != nil && (json.Unmarshal(wire.ToolAction, &result.ToolAction) != nil ||
		payload.Event != preToolUse ||
		!(result.Verdict == "SUSPICIOUS" && oneOf(result.ToolAction, "ask", "deny") ||
			result.Verdict == "UNSURE" && result.ToolAction == "ask")) {
		return result, errors.New("classifier returned an invalid tool action")
	}
	result.LatencyMS = *wire.LatencyMS
	return result, nil
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}
