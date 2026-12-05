// Package notify pushes certificate events to a chat service. ntfy is the only
// provider for now; the interface is deliberately small so a second one can be
// added without touching the job runner.
package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Message is one push.
type Message struct {
	Title    string
	Body     string
	Priority string
	Tags     []string
}

// Ntfy sends to one ntfy topic.
type Ntfy struct {
	BaseURL string
	Topic   string
	Token   string
	Client  *http.Client
}

var topicRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Validate checks the endpoint before anything is sent.
func (n Ntfy) Validate() error {
	u, err := url.Parse(strings.TrimRight(n.BaseURL, "/"))
	if err != nil {
		return fmt.Errorf("ntfy base url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("ntfy base url must be http or https")
	}
	if u.Host == "" {
		return errors.New("ntfy base url has no host")
	}
	if !topicRE.MatchString(n.Topic) {
		return errors.New("ntfy topic must be 1-64 characters of A-Z a-z 0-9 _ -")
	}
	return nil
}

// Send posts one message to the topic.
func (n Ntfy) Send(ctx context.Context, msg Message) error {
	if err := n.Validate(); err != nil {
		return err
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint := strings.TrimRight(n.BaseURL, "/") + "/" + n.Topic
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(msg.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", sanitizeHeader(msg.Title))
	if msg.Priority != "" {
		req.Header.Set("Priority", sanitizeHeader(msg.Priority))
	}
	if len(msg.Tags) > 0 {
		req.Header.Set("Tags", sanitizeHeader(strings.Join(msg.Tags, ",")))
	}
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("ntfy returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// sanitizeHeader keeps a header value on one line and within a sane length.
func sanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	if len(v) > 200 {
		v = v[:200]
	}
	return v
}
