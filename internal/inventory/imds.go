package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	DefaultIMDSEndpoint  = "http://169.254.169.254"
	DefaultIMDSTimeout   = 2 * time.Second
	MaxIdentityDocument  = 4096
	MaxIdentitySignature = 1024
	imdsTokenPath        = "/latest/api/token"
	imdsDocumentPath     = "/latest/dynamic/instance-identity/document"
	imdsSignaturePath    = "/latest/dynamic/instance-identity/signature"
	imdsTokenTTLHeader   = "X-aws-ec2-metadata-token-ttl-seconds"
	imdsTokenHeader      = "X-aws-ec2-metadata-token"
	imdsTokenTTL         = "60"
	imdsTokenBytes       = 256
)

var errTooLarge = errors.New("the metadata answer is larger than the server takes")

// Identity is the EC2 instance identity document, byte for byte as served, and its base64 RSA SHA-256 signature.
type Identity struct {
	Document  string `json:"document"`
	Signature string `json:"signature"`
}

// IMDS reads the identity through IMDSv2 only: a session token PUT first, never a plain GET without one. It talks
// to the link-local address directly, never through a proxy, and gives up after Timeout.
type IMDS struct {
	Endpoint string
	Timeout  time.Duration
}

func (m IMDS) client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       (&net.Dialer{Timeout: m.Timeout}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (m IMDS) call(ctx context.Context, httpClient *http.Client, method string, path string, header string, value string,
	limit int) (string, error) {
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(m.Endpoint, "/")+path, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set(header, value)
	response, err := httpClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the metadata service answered %d to %s", response.StatusCode, path)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit {
		return "", errTooLarge
	}
	return string(data), nil
}

func (m IMDS) Identity(ctx context.Context) (Identity, error) {
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = DefaultIMDSTimeout
		m.Timeout = timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpClient := m.client()
	token, err := m.call(ctx, httpClient, http.MethodPut, imdsTokenPath, imdsTokenTTLHeader, imdsTokenTTL, imdsTokenBytes)
	if err != nil {
		return Identity{}, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return Identity{}, errors.New("the metadata service answered an empty token")
	}
	document, err := m.call(ctx, httpClient, http.MethodGet, imdsDocumentPath, imdsTokenHeader, token, MaxIdentityDocument)
	if err != nil {
		return Identity{}, err
	}
	signature, err := m.call(ctx, httpClient, http.MethodGet, imdsSignaturePath, imdsTokenHeader, token, MaxIdentitySignature)
	if err != nil {
		return Identity{}, err
	}
	if document == "" || strings.TrimSpace(signature) == "" {
		return Identity{}, errors.New("the metadata service answered an empty identity")
	}
	return Identity{Document: document, Signature: signature}, nil
}
