package vpn

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (s *simulator) deliveredChallenge() string {
	switch s.kind {
	case "sms-legacy":
		return "<NextAuth>2</NextAuth>"
	case "sms-service":
		return "<NextService> auth/sms </NextService>"
	case "sms-unknown":
		return "<NextService>auth/private_username</NextService><NextAuth>2</NextAuth><Message>private diagnostics</Message>"
	case "sms-other":
		return "<NextAuth>123456</NextAuth><NextService>auth/email</NextService>"
	case "sms-radius":
		return "<NextAuth>8</NextAuth><NextService>auth/radius</NextService>"
	case "sms-duplicate":
		return "<NextService>auth/other</NextService><NextService>auth/sms</NextService>"
	case "sms-contradiction":
		return "<NextService>auth/sms</NextService><NextAuth>7</NextAuth>"
	case "sms-cooldown":
		return "<NextService>auth/sms</NextService><NextAuth>2</NextAuth><Message>短信发送过于频繁，请稍后重试</Message><TwfID>delivery</TwfID>"
	case "sms-resend", "sms-resend-fallback":
		return "<NextService>auth/sms</NextService><NextAuth>2</NextAuth><TwfID>delivery</TwfID>"
	}
	return "<NextService>auth/sms</NextService><NextAuth>2</NextAuth><TwfID>delivery</TwfID>"
}

func (s *simulator) verifyDelivered(r *http.Request, id string, write func(string)) {
	n := s.codes.Add(1)
	want := "delivery"
	if s.kind == "sms-legacy" || s.kind == "sms-service" {
		want = "initial"
	} else if n > 1 {
		want = "rotated"
	}
	if !strings.HasPrefix(s.kind, "sms") || id != want || r.Method != "POST" ||
		r.URL.RawQuery != "apiversion=1" || r.ParseForm() != nil || len(r.PostForm) != 1 ||
		len(r.PostForm["svpn_inputsms"]) != 1 {
		s.t.Error("wrong verification form or session")
		write("<Result>0</Result>")
		return
	}
	switch {
	case s.kind == "sms-expired":
		write("<Result>0</Result><Message>验证码已过期</Message><NextAuth>2</NextAuth>")
	case s.kind == "sms-session":
		write("<Message>会话已过期</Message>")
	case s.kind == "sms-negative":
		write("<Message>Not Auth sms suc</Message><TwfID>" + tokenID + "</TwfID>")
	case s.kind == "sms-mixed":
		write("<NextService>auth/token</NextService><Result>1</Result>")
	case s.kind == "sms-loop" || s.kind == "sms-retry" && n == 1:
		write("<Result>0</Result><NextAuth>2</NextAuth><TwfID>rotated</TwfID>")
	case r.PostFormValue("svpn_inputsms") != correctCode:
		write("<Result>0</Result><Message>Auth sms suc</Message><TwfID>" + tokenID + "</TwfID>")
	case s.kind == "sms-legacy":
		write("<Message><![CDATA[Auth sms suc]]></Message><TwfID>" + tokenID + "</TwfID>")
	case s.kind == "sms-same":
		write("<Message><![CDATA[Auth sms suc]]></Message>")
	default:
		write("<Result>1</Result><NextAuth>-1</NextAuth><TwfID>" + tokenID + "</TwfID>")
	}
}

func TestDeliveredSuccessKeepsCurrentSession(t *testing.T) {
	s := startPortal(t, "sms-same")
	g, err := newPortal(s.profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = g.login(t.Context(), user, pass, func(_ context.Context, kind CodeKind, retry bool) (string, error) {
		if kind != DeliveredCode || retry {
			t.Fatal("unexpected message prompt")
		}
		return correctCode, nil
	})
	if err != nil || g.session != "delivery" || s.codes.Load() != 1 {
		t.Fatal("explicit confirmation without rotation was lost", err)
	}
}

// A gateway may deliver a message as soon as the password is accepted.
// Wait for the user in that same session, without requesting another code.
func TestDeliveredCodeAfterPassword(t *testing.T) {
	s := startPortal(t, "sms")
	m := manager(t)
	begin(t, m, s, false)
	challenge := await(t, m, "otp")
	if challenge.CodeKind != DeliveredCode || s.submit.Load() != 1 || s.codes.Load() != 0 {
		t.Fatal("unexpected submission before user input")
	}
	if err := m.Submit(challenge.Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	if state := await(t, m, "connected"); state.CodeKind != "" || state.Challenge != 0 || s.codes.Load() != 1 {
		t.Fatal("verification state was retained or code submitted twice")
	}
}

func TestDeliveredManualEvenWithAutomaticToken(t *testing.T) {
	s := startPortal(t, "sms-retry")
	s.profile.Automatic = true
	m := manager(t)
	creds := Credentials{Password: pass, Seed: "JBSWY3DPEHPK3PXP"}
	if err := m.Start(s.profile, creds, true); err != nil {
		t.Fatal(err)
	}
	a := await(t, m, "otp")
	if a.CodeKind != DeliveredCode || s.codes.Load() != 0 {
		t.Fatal("automatic TOTP sent as a message code")
	}
	if err := m.Submit(a.Challenge, "038619"); err != nil {
		t.Fatal(err)
	}
	b := await(t, m, "otp")
	if b.CodeKind != DeliveredCode || b.Challenge == a.Challenge || b.Failure != BadMessage ||
		m.Submit(a.Challenge, correctCode) != Stale || m.Submit(b.Challenge, "038619") != Reused {
		t.Fatal("retry did not rotate, check kind, or reject reuse")
	}
	if err := m.Submit(b.Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	if !await(t, m, "off").Verified || s.codes.Load() != 2 || s.submit.Load() != 1 {
		t.Fatal("test login not verified")
	}
	if err := m.Start(s.profile, creds, false); err != nil {
		t.Fatal(err)
	}
	if m.Submit(await(t, m, "otp").Challenge, correctCode) != Reused || s.codes.Load() != 2 {
		t.Fatal("replayed test code")
	}
}

func TestDeliveredCancellationTimeoutAndBounds(t *testing.T) {
	for _, action := range []string{"cancel", "timeout", "limit"} {
		t.Run(action, func(t *testing.T) {
			s := startPortal(t, "sms-loop")
			m := manager(t)
			if action == "timeout" {
				m.otpTTL = 150 * time.Millisecond
			}
			begin(t, m, s, false)
			a := await(t, m, "otp")
			switch action {
			case "cancel":
				m.Disconnect()
				if m.Submit(a.Challenge, correctCode) != Stale || s.codes.Load() != 0 {
					t.Fatal("cancelled code accepted")
				}
			case "timeout":
				if await(t, m, "error").Failure != TimedOut || s.codes.Load() != 0 {
					t.Fatal("deadline did not stop login")
				}
			case "limit":
				for _, code := range []string{"000001", "000002", "000003"} {
					if err := m.Submit(await(t, m, "otp").Challenge, code); err != nil {
						t.Fatal(err)
					}
				}
				if await(t, m, "error").Failure != BadMessage || s.codes.Load() != 3 {
					t.Fatal("unbounded retry")
				}
			}
		})
	}
}

func TestUnsupportedVerificationSafeDetail(t *testing.T) {
	for _, tc := range []struct{ mode, stage, service, number string }{
		{"captcha", "start", "captcha", ""},
		{"start-other", "start", "other", "9"},
		{"sms-unknown", "password", "other", "2"},
		{"sms-radius", "password", "auth/radius", "8"},
		{"sms-other", "password", "auth/email", ""},
		{"sms-contradiction", "password", "auth/sms", "7"},
		{"sms-mixed", "message", "auth/token", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := startPortal(t, tc.mode)
			m := manager(t)
			begin(t, m, s, false)
			want := int32(0)
			if tc.stage == "message" {
				if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != nil {
					t.Fatal(err)
				}
				want = 1
			}
			state := await(t, m, "error")
			if state.Failure != Challenge || state.AuthIssue == nil || *state.AuthIssue != (AuthIssue{Stage: tc.stage, Service: tc.service, Number: tc.number}) ||
				s.codes.Load() != want || tc.stage == "start" && s.submit.Load() != 0 {
				t.Fatal("unexpected challenge diagnostics or submission")
			}
			payload, _ := json.Marshal(state)
			for _, secret := range []string{"private", "123456", correctCode, pass, tokenID, "delivery"} {
				if strings.Contains(string(payload), secret) {
					t.Fatal("sensitive verification detail exposed")
				}
			}
		})
	}
}

func TestDeliveredCodeManualResendAndCooldown(t *testing.T) {
	// 1. 网关处于冷却期：自动检测出安全枚举 cooldown，绝不自动重发；手动触发冷却时返回 ResendLimited，不泄漏原文。
	s1 := startPortal(t, "sms-cooldown")
	m1 := manager(t)
	begin(t, m1, s1, false)
	ch1 := await(t, m1, "otp")
	if ch1.CodeKind != DeliveredCode || ch1.DeliveryNote != DeliveryCooldown || s1.resends.Load() != 0 {
		t.Fatalf("unexpected initial cooldown state: %+v resends=%d", ch1, s1.resends.Load())
	}
	if err := m1.Resend(t.Context(), ch1.Challenge); err != ResendLimited || s1.resends.Load() != 1 {
		t.Fatalf("expected ResendLimited from gateway, got %v resends=%d", err, s1.resends.Load())
	}
	// 本地 30s 防刷冷却拦截重复请求，不再次打网关。
	if err := m1.Resend(t.Context(), ch1.Challenge); err != ResendLimited || s1.resends.Load() != 1 {
		t.Fatalf("expected local cooldown guard, got %v resends=%d", err, s1.resends.Load())
	}
	m1.Disconnect()

	// 2. 正常手动重发（post_sms.csp）与不支持 post_sms.csp 时回退 login_sms.csp，且顺延倒计时并可完成验证。
	for _, mode := range []string{"sms-resend", "sms-resend-fallback"} {
		t.Run(mode, func(t *testing.T) {
			s := startPortal(t, mode)
			m := manager(t)
			m.otpTTL = 30 * time.Second
			begin(t, m, s, false)
			ch := await(t, m, "otp")
			if s.resends.Load() != 0 {
				t.Fatal("unprompted resend occurred")
			}
			time.Sleep(25 * time.Millisecond)
			if err := m.Resend(t.Context(), ch.Challenge); err != nil {
				t.Fatalf("manual resend failed: %v", err)
			}
			if s.resends.Load() != 1 {
				t.Fatalf("expected 1 resend call, got %d", s.resends.Load())
			}
			updated, _ := m.Snapshot()
			if updated.Deadline < ch.Deadline {
				t.Fatalf("deadline did not extend: before=%d after=%d", ch.Deadline, updated.Deadline)
			}
			if err := m.Submit(ch.Challenge, correctCode); err != nil {
				t.Fatalf("submit after resend failed: %v", err)
			}
			await(t, m, "connected")
			m.Disconnect()
		})
	}
}
