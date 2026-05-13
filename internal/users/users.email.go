package users

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const mailBaseURL = "https://mail.savaralabs.com"

type MailSender struct {
	email    string
	password string
	mu       sync.Mutex
	token    string
	tokenExp time.Time
	client   *http.Client
}

func NewMailSender(email, password string) *MailSender {
	return &MailSender{
		email:    email,
		password: password,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
}

// Send implements OTPSender — sends OTP via email
func (m *MailSender) Send(ctx context.Context, to, code string) error {
	token, err := m.getToken(ctx)
	if err != nil {
		return fmt.Errorf("MailSender.Send: auth: %w", err)
	}

	body := map[string]string{
		"to":      to,
		"subject": "Your Sion Travel verification code",
		"body":    buildOTPEmailHTML(code),
	}

	return m.post(ctx, "/send", body, token)
}

// getToken returns a cached token or fetches a new one
func (m *MailSender) getToken(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.token != "" && time.Now().Before(m.tokenExp) {
		return m.token, nil
	}

	payload := map[string]string{
		"email": m.email,
		"pass":  m.password,
	}

	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mailBaseURL+"/login", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("login request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login failed: status %d", resp.StatusCode)
	}

	var result struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("decode token: %w", err)
	}

	m.token = result.Token
	m.tokenExp = time.Now().Add(23 * time.Hour) // token lasts ~24h, refresh before expiry
	return m.token, nil
}

func (m *MailSender) post(ctx context.Context, path string, body map[string]string, token string) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mailBaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("post %s: status %d", path, resp.StatusCode)
	}
	return nil
}

func buildOTPEmailHTML(code string) string {
	return fmt.Sprintf(`
	<div style="font-family:sans-serif;max-width:480px;margin:auto;padding:32px;background:#f9f9f9;border-radius:12px;">
	  <h2 style="color:#1A3D2B;">Sion Travel</h2>
	  <p style="font-size:16px;color:#333;">Your verification code is:</p>
	  <div style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#1A3D2B;margin:24px 0;">%s</div>
	  <p style="font-size:13px;color:#888;">This code expires in 10 minutes. Do not share it with anyone.</p>
	</div>`, code)
}