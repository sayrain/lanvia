package vpn

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	tls "github.com/refraction-networking/utls"
)

// A tunnel is selected by a protocol-specific session identifier. uTLS provides
// that hook without reimplementing the TLS record layer or certificate verifier.
func (g *portal) secure(ctx context.Context, l3 bool) (*tls.UConn, error) {
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := g.dial(dctx, "tcp", g.endpoint)
	if err != nil {
		return nil, transportFailure(err)
	}
	minVer := uint16(tls.VersionTLS12)
	if l3 && g.legacyTLS {
		// 仅在用户为旧版深信服网关显式开启兼容模式时，允许 L3IP 数据隧道协商 TLS 1.1；
		// 门户登录与证书链/主机名校验仍严格执行。
		minVer = tls.VersionTLS11
	}
	cfg := &tls.Config{ServerName: g.host, RootCAs: g.roots, MinVersion: minVer, DynamicRecordSizingDisabled: true}
	conn := tls.UClient(raw, cfg, tls.HelloGolang)
	if l3 {
		conn = tls.UClient(raw, cfg, tls.HelloCustom)
		var spec tls.ClientHelloSpec
		if g.legacyTLS {
			spec = tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS11, TLSVersMax: tls.VersionTLS12,
				CipherSuites: []uint16{
					tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
					tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
					tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
					tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
					tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				},
				Extensions: []tls.TLSExtension{
					&tls.SNIExtension{}, &tls.ExtendedMasterSecretExtension{},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}},
					&tls.SupportedPointsExtension{SupportedPoints: []byte{0}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256, tls.Ed25519, tls.PSSWithSHA384, tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA512, tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512}},
				},
			}
		} else {
			spec = tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS12, TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
					tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				},
				Extensions: []tls.TLSExtension{
					&tls.SNIExtension{}, &tls.ExtendedMasterSecretExtension{},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}},
					&tls.SupportedPointsExtension{SupportedPoints: []byte{0}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256, tls.Ed25519, tls.PSSWithSHA384, tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA512, tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512}},
					&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
					&tls.KeyShareExtension{KeyShares: []tls.KeyShare{{Group: tls.X25519}}},
					&tls.GenericExtension{Id: 15, Data: []byte{1}},
				},
			}
		}
		if err := conn.ApplyPreset(&spec); err != nil {
			raw.Close()
			return nil, Compatibility
		}
		id := make([]byte, 32)
		copy(id, "L3IP")
		conn.HandshakeState.Hello.SessionId = id
	}
	if err := conn.HandshakeContext(dctx); err != nil {
		raw.Close()
		if l3 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return nil, Compatibility
		}
		return nil, transportFailure(err)
	}
	state := conn.ConnectionState()
	if state.Version < minVer || len(state.VerifiedChains) == 0 {
		raw.Close()
		return nil, Certificate
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	return conn, nil
}
func (g *portal) bind(ctx context.Context) ([48]byte, error) {
	var token [48]byte
	sid := g.sessionID()
	if len(sid) != 16 {
		return token, Protocol
	}
	conn, err := g.secure(ctx, false)
	if err != nil {
		return token, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.NetConn().Close() })
	defer stop()
	hello := conn.HandshakeState.ServerHello
	if hello == nil || len(hello.SessionId) < 16 {
		return token, Compatibility
	}
	copy(token[:31], hex.EncodeToString(hello.SessionId))
	copy(token[32:], sid)
	// The portal associates the cookie and session ID when receiving these two requests.
	for _, path := range []string{"conf.csp", "rclist.csp"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+g.endpoint+"/por/"+path, nil)
		if err != nil {
			return token, Invalid
		}
		req.AddCookie(&http.Cookie{Name: "TWFID", Value: sid})
		req.Header.Set("User-Agent", "EasyConnect_windows")
		if err := req.Write(conn); err != nil {
			return token, transportFailure(err)
		}
	}
	br := bufio.NewReader(io.LimitReader(conn, 1<<16))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return token, Protocol
	}
	defer conn.NetConn().Close()
	if resp.StatusCode != 200 {
		return token, Expired
	}
	return token, nil
}

func (g *portal) channel(ctx context.Context, token [48]byte, cmd byte, ip *[4]byte) (net.Conn, error) {
	conn, err := g.secure(ctx, true)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.NetConn().Close() })
	defer stop()
	ok := false
	defer func() {
		if !ok {
			conn.NetConn().Close()
		}
	}()
	frame := [64]byte{cmd}
	copy(frame[4:52], token[:])
	for i := range 4 {
		frame[60+i] = ip[3-i]
	}
	if _, err = conn.Write(frame[:]); err != nil {
		return nil, transportFailure(err)
	}
	var response [256]byte
	n, err := conn.Read(response[:])
	if err != nil {
		return nil, transportFailure(err)
	}
	if n == 0 {
		return nil, Protocol
	}
	switch response[0] {
	case 8:
		return nil, Expired
	case 5, 6, 7, 9:
		return nil, Refused
	}
	if cmd == 0 {
		if response[0] != 0 {
			return nil, Refused
		}
		if n < 8 {
			if _, err := io.ReadFull(conn, response[n:8]); err != nil {
				return nil, transportFailure(err)
			}
		}
		copy(ip[:], response[4:8])
	} else if (cmd == 5 && response[0] != 2) || (cmd == 6 && response[0] != 1) {
		return nil, Protocol
	}
	if !stop() || ctx.Err() != nil {
		return nil, context.Canceled
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, Network
	}
	ok = true
	return conn, nil
}
