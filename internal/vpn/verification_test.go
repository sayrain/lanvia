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

func TestSubmitBlockedWhileResendingAndResetIdle(t *testing.T) {
	s := startPortal(t, "sms-resend")
	m := manager(t)
	begin(t, m, s, false)
	ch := await(t, m, "otp")

	// 模拟网关重发请求在途：并发调用 Submit 必须被 Busy 互斥拦截，避免与重发竞争会话状态。
	gate := make(chan struct{})
	release := make(chan struct{})
	m.mu.Lock()
	m.run.resend = func(context.Context) error {
		close(gate)
		<-release
		return nil
	}
	m.mu.Unlock()

	resendDone := make(chan error, 1)
	go func() { resendDone <- m.Resend(t.Context(), ch.Challenge) }()
	<-gate
	if err := m.Submit(ch.Challenge, correctCode); err != Busy {
		t.Fatalf("重发期间提交验证码应返回 Busy，实际 %v", err)
	}
	close(release)
	if err := <-resendDone; err != nil {
		t.Fatalf("重发应正常完成，实际 %v", err)
	}
	if err := m.Submit(ch.Challenge, correctCode); err != nil {
		t.Fatalf("重发结束后提交应放行，实际 %v", err)
	}
	await(t, m, "connected")
	if got := m.ActiveUsername(); got != user {
		t.Fatalf("ActiveUsername = %q, want %q", got, user)
	}
	// 连接中调用 ResetIdle 不得影响活跃连接。
	m.ResetIdle()
	if st, link := m.Snapshot(); st.Phase != "connected" || link == nil {
		t.Fatalf("ResetIdle 不得影响已连接会话: %+v", st)
	}
	m.Disconnect()

	// 使用独立模拟网关与管理器验证：测试登录通过后处于空闲态且残留 Verified/Profile；调用 ResetIdle 必须清空残留。
	s2 := startPortal(t, "sms")
	m2 := manager(t)
	begin(t, m2, s2, true)
	ch2 := await(t, m2, "otp")
	if err := m2.Submit(ch2.Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	verified := await(t, m2, "off")
	if !verified.Verified || verified.Profile == "" {
		t.Fatalf("预期测试登录通过，实际 %+v", verified)
	}
	m2.ResetIdle()
	cleaned, _ := m2.Snapshot()
	if cleaned.Phase != "off" || cleaned.Profile != "" || cleaned.Verified || cleaned.Failure != "" || cleaned.AuthIssue != nil {
		t.Fatalf("ResetIdle 未清空空闲残留状态: %+v", cleaned)
	}
}

// 回归验证 P2-05：取消登录 / Disconnect 时，正在执行中的短信重发请求必须随登录会话立即取消，
// 绝不在后台继续挂起到超时，且不会影响后续新建会话。
func TestCancelLoginCancelsInflightSMSResend(t *testing.T) {
	s := startPortal(t, "sms-resend")
	m := manager(t)
	begin(t, m, s, false)
	ch := await(t, m, "otp")

	entered := make(chan struct{})
	ctxCanceled := make(chan struct{})
	m.mu.Lock()
	m.run.resend = func(rctx context.Context) error {
		close(entered)
		select {
		case <-rctx.Done():
			close(ctxCanceled)
			return rctx.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	}
	m.mu.Unlock()

	errCh := make(chan error, 1)
	go func() { errCh <- m.Resend(t.Context(), ch.Challenge) }()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("重发请求未启动")
	}

	start := time.Now()
	m.Disconnect()

	select {
	case <-ctxCanceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("取消登录后在途短信重发请求未被同步取消")
	}
	select {
	case err := <-errCh:
		if err != Stale {
			t.Fatalf("取消登录后重发应返回 Stale，实际 %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("取消登录后 Resend goroutine 未及时退出")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("取消传播耗时过长: %v", elapsed)
	}

	// 启动新会话：确认旧取消的重发绝不污染新会话状态与冷却时间。
	sNew := startPortal(t, "sms-resend")
	begin(t, m, sNew, false)
	chNew := await(t, m, "otp")
	if err := m.Resend(t.Context(), chNew.Challenge); err != nil {
		t.Fatalf("新会话重发不应受旧会话影响: %v", err)
	}
	m.Disconnect()
}

func TestDisconnectClearsErrorState(t *testing.T) {
	m := New(nil)
	// 构造连接异常状态（模拟网关断线后停留在 error 相位）
	m.mu.Lock()
	m.state = State{Phase: "error", Profile: "corp-1", Failure: "network"}
	m.mu.Unlock()
	if got, _ := m.Snapshot(); got.Phase != "error" || got.Failure != "network" {
		t.Fatalf("expected error state before disconnect, got %+v", got)
	}
	m.Disconnect()
	got, link := m.Snapshot()
	if got.Phase != "off" || got.Failure != "" || got.Profile != "" || link != nil {
		t.Fatalf("Disconnect 必须将 error 状态清零回 off，实际 %+v (link=%v)", got, link)
	}
	select {
	case <-m.Changes():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Disconnect 清除 error 状态后未发出状态通知")
	}
}
