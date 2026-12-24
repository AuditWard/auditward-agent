package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	DefaultBaseURL        = "https://platform-api.auditward.com"
	EnrollPath            = "/api/agent/v1/enroll/"
	CheckinPath           = "/api/agent/v1/checkin/"
	InventoryPath         = "/api/agent/v1/inventory/"
	RequestTimeout        = 60 * time.Second
	responseHeaderTimeout = 30 * time.Second
	answerBytes           = 64 << 10
	secretBytes           = 512
	detailBytes           = 200
	maxRetryAfter         = 24 * time.Hour
	jsonType              = "application/json"
	gzipEncoding          = "gzip"
)

var (
	ErrUnauthorized = errors.New("the server did not accept the bearer secret")
	ErrBadAnswer    = errors.New("the server's answer could not be read")
	errBadProxy     = errors.New("HTTPS_PROXY is not a valid URL")
)

var proxySchemes = map[string]bool{"http": true, "https": true, "socks5": true, "socks5h": true}

// StopError is the server's 403 answer telling the agent to stop sending until the workspace, project or host is
// back in order.
type StopError struct {
	Reason string
	Detail string
}

func (e *StopError) Error() string {
	return "the server asked the agent to stop sending: " + e.Reason
}

// WaitError is a 429 answer; After is its Retry-After, or zero when it named none.
type WaitError struct {
	After time.Duration
}

func (e *WaitError) Error() string {
	return fmt.Sprintf("the server asked the agent to wait %s", e.After)
}

type StatusError struct {
	Code   int
	Detail string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.Code, e.Detail)
}

type Features = sensor.Features

type Facts struct {
	Hostname     string              `json:"hostname"`
	Distribution string              `json:"distribution"`
	Release      string              `json:"release"`
	Kernel       string              `json:"kernel"`
	Architecture string              `json:"architecture"`
	AgentVersion string              `json:"agent_version"`
	Features     Features            `json:"features"`
	Identity     *inventory.Identity `json:"identity,omitempty"`
}

type Checkin struct {
	AgentVersion string              `json:"agent_version"`
	Features     Features            `json:"features"`
	Runtime      map[string]any      `json:"runtime"`
	Identity     *inventory.Identity `json:"identity,omitempty"`
}

type Enrollment struct {
	HostID     string
	Credential string
	Config     Config
}

type enrollAnswer struct {
	HostID     string     `json:"host_id"`
	Credential string     `json:"credential"`
	Config     wireConfig `json:"config"`
}

type checkinAnswer struct {
	Config wireConfig `json:"config"`
}

type refusal struct {
	Stop   bool            `json:"stop"`
	Reason string          `json:"reason"`
	Detail json.RawMessage `json:"detail"`
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

type Client struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
}

// validProxy accepts what Go would use as a proxy: a URL with a known scheme and a host, or a bare host[:port].
func validProxy(raw string) bool {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	return err == nil && proxySchemes[parsed.Scheme] && parsed.Host != "" && parsed.Hostname() != ""
}

// environmentProxy refuses a malformed proxy setting instead of going around it, and its error never repeats the
// value, which can hold a password. Go would otherwise ignore the setting and connect directly.
func environmentProxy(request *http.Request) (*url.URL, error) {
	setting := os.Getenv("HTTPS_PROXY")
	if setting == "" {
		setting = os.Getenv("https_proxy")
	}
	if setting != "" && !validProxy(setting) {
		return nil, errBadProxy
	}
	proxy, err := http.ProxyFromEnvironment(request)
	if err != nil {
		return nil, errBadProxy
	}
	return proxy, nil
}

// New builds a client that takes its proxy from HTTPS_PROXY, trusts the system roots with no pinning (so a
// TLS-inspecting proxy the customer runs keeps working), never follows a redirect and gives up on a slow call.
func New(baseURL string, userAgent string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = environmentProxy
	transport.ResponseHeaderTimeout = responseHeaderTimeout
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP: &http.Client{
			Timeout:       RequestTimeout,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		UserAgent: userAgent,
	}
}

// CheckBaseURL accepts only an https address without a user name, query or fragment. Its error never repeats the
// address, which could hold a password.
func CheckBaseURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("the API address must be an https URL without a user name, query or fragment")
	}
	return nil
}

func (c *Client) post(ctx context.Context, path string, bearer string, body []byte, encoding string) (*answer, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Content-Type", jsonType)
	request.Header.Set("Accept", jsonType)
	request.Header.Set("User-Agent", c.UserAgent)
	if encoding != "" {
		request.Header.Set("Content-Encoding", encoding)
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, answerBytes))
	if err != nil {
		return nil, err
	}
	return &answer{status: response.StatusCode, header: response.Header, body: data}, nil
}

func retryAfter(header http.Header) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(header.Get("Retry-After")))
	if err != nil || seconds <= 0 {
		return 0
	}
	return min(time.Duration(seconds)*time.Second, maxRetryAfter)
}

func detailText(raw json.RawMessage) string {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		text = string(raw)
	}
	return inventory.Clean(text, detailBytes)
}

func refusalError(got *answer) error {
	switch got.status {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusTooManyRequests:
		return &WaitError{After: retryAfter(got.header)}
	}
	var decoded refusal
	_ = json.Unmarshal(got.body, &decoded)
	if got.status == http.StatusForbidden && decoded.Stop {
		return &StopError{Reason: inventory.Clean(decoded.Reason, detailBytes), Detail: detailText(decoded.Detail)}
	}
	return &StatusError{Code: got.status, Detail: detailText(decoded.Detail)}
}

// A credential travels in a header and lives in a file, so it must be one short run of visible ASCII.
func validSecret(secret string) bool {
	if secret == "" || len(secret) > secretBytes {
		return false
	}
	for i := range len(secret) {
		if secret[i] <= ' ' || secret[i] > '~' {
			return false
		}
	}
	return true
}

func (c *Client) Enroll(ctx context.Context, token string, facts Facts) (Enrollment, error) {
	body, err := json.Marshal(facts)
	if err != nil {
		return Enrollment{}, err
	}
	got, err := c.post(ctx, EnrollPath, token, body, "")
	if err != nil {
		return Enrollment{}, err
	}
	if got.status != http.StatusCreated {
		return Enrollment{}, refusalError(got)
	}
	var decoded enrollAnswer
	if err := json.Unmarshal(got.body, &decoded); err != nil || !validSecret(decoded.Credential) {
		return Enrollment{}, ErrBadAnswer
	}
	return Enrollment{HostID: inventory.Clean(decoded.HostID, detailBytes), Credential: decoded.Credential, Config: decoded.Config.config()}, nil
}

func (c *Client) Checkin(ctx context.Context, credential string, checkin Checkin) (Config, error) {
	if checkin.Runtime == nil {
		checkin.Runtime = map[string]any{}
	}
	body, err := json.Marshal(checkin)
	if err != nil {
		return Config{}, err
	}
	got, err := c.post(ctx, CheckinPath, credential, body, "")
	if err != nil {
		return Config{}, err
	}
	if got.status != http.StatusOK {
		return Config{}, refusalError(got)
	}
	var decoded checkinAnswer
	if err := json.Unmarshal(got.body, &decoded); err != nil {
		return Config{}, ErrBadAnswer
	}
	return decoded.Config.config(), nil
}

func (c *Client) Inventory(ctx context.Context, credential string, snapshot inventory.Snapshot) error {
	body, err := EncodeInventory(snapshot)
	if err != nil {
		return err
	}
	got, err := c.post(ctx, InventoryPath, credential, body, gzipEncoding)
	if err != nil {
		return err
	}
	if got.status != http.StatusCreated {
		return refusalError(got)
	}
	return nil
}
