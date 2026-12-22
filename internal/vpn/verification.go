package vpn

import (
	"context"
	"encoding/xml"
	"net/url"
	"strings"
)

// The gateway specifies the protocol. Where a user receives the message
// (e.g. a phone or an enterprise messenger) does not select an endpoint.
type CodeKind string

const (
	TokenCode     CodeKind = "token"
	DeliveredCode CodeKind = "message"
)

const (
	DeliveryCooldown = "cooldown"
	DeliveryFailed   = "failed"
)

func (k CodeKind) rejected() Failure {
	if k == DeliveredCode {
		return BadMessage
	}
	return Code
}

// AuthIssue is safe to show in the current UI. Never include XML, Message,
// a session identifier, or a free-form server-provided service name.
type AuthIssue struct {
	Stage   string `json:"stage"`
	Service string `json:"service"`
	Number  string `json:"number,omitempty"`
}

func (*AuthIssue) Error() string { return Challenge.Error() }
func (*AuthIssue) Unwrap() error { return Challenge }

// Reject ambiguous XML instead of letting the last marker select a form.
type authMarker struct {
	value string
	seen  bool
}

func (m *authMarker) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if m.seen {
		return Protocol
	}
	var v struct {
		Text   string     `xml:",chardata"`
		Nested []struct{} `xml:",any"`
	}
	if err := d.DecodeElement(&v, &start); err != nil || len(v.Nested) != 0 {
		return Protocol
	}
	m.seen, m.value = true, strings.TrimSpace(v.Text)
	return nil
}

func (r reply) unsupported(stage string) *AuthIssue {
	issue := &AuthIssue{Stage: stage, Service: "other"}
	switch service := r.Service.value; service {
	case "auth/sms", "auth/token", "auth/none", "auth/cert", "auth/radius",
		"auth/email", "auth/mail", "auth/challenge", "auth/smsCheckCode", "auth/psw", "auth/sso":
		issue.Service = service
	case "":
		issue.Service = "unspecified"
	}
	// Only short numeric method identifiers may cross the IPC boundary.
	if n := r.Next.value; n == "-1" || len(n) <= 2 && strings.Trim(n, "0123456789") == "" {
		issue.Number = n
	}
	if strings.TrimSpace(r.Captcha) == "1" {
		issue.Service = "captcha"
	}
	return issue
}

func (r reply) allowsPassword() bool {
	if strings.TrimSpace(r.Captcha) == "1" {
		return false
	}
	switch r.Service.value {
	case "", "auth/none", "auth/psw":
		return r.Next.value == "" || r.Next.value == "-1" || r.Next.value == "1"
	default:
		return false
	}
}

func (r reply) nextCode(stage string) (CodeKind, error) {
	if strings.TrimSpace(r.Captcha) == "1" {
		return "", r.unsupported(stage)
	}
	var kind CodeKind
	switch r.Service.value {
	case "auth/token":
		kind = TokenCode
	case "auth/sms":
		kind = DeliveredCode
	case "", "auth/none":
	default:
		return "", r.unsupported(stage)
	}
	switch r.Next.value {
	case "", "-1":
		return kind, nil
	case "2":
		if r.Service.value == "" || kind == DeliveredCode {
			return DeliveredCode, nil
		}
	case "7":
		if r.Service.value == "" || kind == TokenCode {
			return TokenCode, nil
		}
	}
	return "", r.unsupported(stage)
}

func (r reply) verified(kind CodeKind) bool {
	if r.Result.value != "" {
		return r.Result.value == "1"
	}
	// The delivery service can keep the current, already validated session.
	// Preserve the token service's requirement for an ID with a message.
	// A generic welcome page or a substring such as "not ... success" is insufficient.
	msg := strings.ToLower(strings.TrimSpace(r.Message))
	switch kind {
	case DeliveredCode:
		return msg == "auth sms suc" || msg == "auth sms succ" || msg == "auth sms success"
	case TokenCode:
		return r.ID != "" && (msg == "totp auth succ" || msg == "totp auth success")
	}
	return false
}

func (r reply) deliveryNote() string {
	msg := strings.ToLower(strings.TrimSpace(r.Message))
	if msg == "" {
		return ""
	}
	for _, kw := range []string{"频繁", "冷却", "稍后", "间隔", "已发送过", "too frequent", "interval", "try again later", "wait"} {
		if strings.Contains(msg, kw) {
			return DeliveryCooldown
		}
	}
	for _, kw := range []string{"发送失败", "下发失败", "send fail", "failed to send"} {
		if strings.Contains(msg, kw) {
			return DeliveryFailed
		}
	}
	return ""
}

func (g *portal) resendSMS(ctx context.Context) error {
	if g.sessionID() == "" {
		return Expired
	}
	// 深信服网关优先使用 post_sms.csp 触发短信重发；若不支持再回退查询 login_sms.csp。
	r, err := g.exchange(ctx, "post_sms.csp?apiversion=1", url.Values{})
	if err == Protocol {
		r, err = g.exchange(ctx, "login_sms.csp?apiversion=1", nil)
	}
	if err != nil {
		return err
	}
	if r.deliveryNote() == DeliveryCooldown {
		return ResendLimited
	}
	if r.deliveryNote() == DeliveryFailed {
		return ResendFailed
	}
	if r.Result.value == "0" {
		return ResendFailed
	}
	return nil
}

func (g *portal) verifyCode(ctx context.Context, kind CodeKind, prompt Prompt) error {
	if prompt == nil || g.sessionID() == "" {
		return Challenge
	}
	var path, field string
	switch kind {
	case TokenCode:
		path, field = "login_token.csp", "svpn_inputtoken"
	case DeliveredCode:
		// The user already received a code. Do not initiate or repeat a send.
		path, field = "login_sms1.csp?apiversion=1", "svpn_inputsms"
	default:
		return Challenge
	}
	for n := 0; n < 3; n++ {
		code, err := prompt(ctx, kind, n > 0)
		if err != nil {
			return err
		}
		r, err := g.exchange(ctx, path, url.Values{field: {code}})
		code = ""
		if err != nil {
			return err
		}
		next, err := r.nextCode(string(kind))
		if err != nil {
			return err
		}
		if next == "" {
			if r.verified(kind) {
				return nil
			}
			return kind.rejected()
		}
		if next != kind {
			// Never redirect an existing challenge or submit an automatic
			// token in response to an unexpected second method.
			return r.unsupported(string(kind))
		}
	}
	return kind.rejected()
}
