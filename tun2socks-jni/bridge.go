package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// bufferedConn ensures bytes pre-read by bufio.Reader are not lost after HTTP CONNECT handshake.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

// LocalBridge is an in-process SOCKS5 server listening on 127.0.0.1:0.
// It forwards TCP CONNECT through an upstream HTTP, HTTPS, or SOCKS5 proxy,
// and resolves UDP/53 DNS queries over HTTPS (DoH) tunneled through the same upstream proxy.
type LocalBridge struct {
	upstream  *url.URL
	listener  net.Listener
	dohClient *http.Client
	closed    chan struct{}
	closeOnce sync.Once
}

func StartLocalBridge(upstream *url.URL) (*LocalBridge, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	b := &LocalBridge{
		upstream: upstream,
		listener: ln,
		closed:   make(chan struct{}),
	}

	tr := &http.Transport{
		DialContext:         b.dialViaUpstream,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	b.dohClient = &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}

	go b.acceptLoop()
	return b, nil
}

func (b *LocalBridge) Addr() string {
	return b.listener.Addr().String()
}

func (b *LocalBridge) Close() {
	b.closeOnce.Do(func() {
		close(b.closed)
		_ = b.listener.Close()
		b.dohClient.CloseIdleConnections()
	})
}

func (b *LocalBridge) acceptLoop() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				continue
			}
		}
		go b.handleClient(conn)
	}
}

func (b *LocalBridge) handleClient(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. SOCKS5 method negotiation
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. SOCKS5 request
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	host, port, err := readSocks5Addr(conn, atyp)
	if err != nil {
		return
	}

	// Clear handshake deadline for active session
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case 0x01: // CONNECT
		target := net.JoinHostPort(host, strconv.Itoa(port))
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		upConn, dialErr := b.dialViaUpstream(ctx, "tcp", target)
		cancel()
		if dialErr != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upConn.Close()

		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upConn, conn)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(conn, upConn)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()

	case 0x03: // UDP ASSOCIATE (handles DNS port 53 over DoH through upstream proxy)
		b.handleUdpAssociate(conn)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (b *LocalBridge) handleUdpAssociate(tcpCtrl net.Conn) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{
		0x05, 0x00, 0x00, 0x01,
		127, 0, 0, 1,
		byte(localAddr.Port >> 8),
		byte(localAddr.Port & 0xff),
	}
	if _, err := tcpCtrl.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, clientAddr, rErr := udpConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 10 {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			go b.handleUdpDatagram(udpConn, clientAddr, pkt)
		}
	}()

	// Hold UDP association open until TCP control socket closes
	tmp := make([]byte, 16)
	for {
		if _, err := tcpCtrl.Read(tmp); err != nil {
			break
		}
	}
	_ = udpConn.Close()
	<-done
}

func (b *LocalBridge) handleUdpDatagram(udpConn *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	// SOCKS5 UDP header: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA
	if pkt[2] != 0x00 {
		return // fragmented UDP not supported
	}
	atyp := pkt[3]
	headerLen := 4
	switch atyp {
	case 0x01:
		headerLen += 4 + 2
	case 0x03:
		if len(pkt) < 5 {
			return
		}
		headerLen += 1 + int(pkt[4]) + 2
	case 0x04:
		headerLen += 16 + 2
	default:
		return
	}
	if len(pkt) <= headerLen {
		return
	}
	dstPort := int(binary.BigEndian.Uint16(pkt[headerLen-2 : headerLen]))
	payload := pkt[headerLen:]

	if dstPort == 53 {
		respDns, err := b.resolveDoH(payload)
		if err != nil || len(respDns) == 0 {
			return
		}
		out := make([]byte, headerLen+len(respDns))
		copy(out[:headerLen], pkt[:headerLen])
		copy(out[headerLen:], respDns)
		_, _ = udpConn.WriteToUDP(out, clientAddr)
	}
}

func (b *LocalBridge) resolveDoH(dnsWire []byte) ([]byte, error) {
	endpoints := []string{
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
	}
	var lastErr error
	for _, ep := range endpoints {
		req, err := http.NewRequest(http.MethodPost, ep, bytes.NewReader(dnsWire))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := b.dohClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65535))
		_ = resp.Body.Close()
		if readErr == nil && resp.StatusCode == http.StatusOK && len(body) > 0 {
			return body, nil
		}
		lastErr = fmt.Errorf("doh status %d", resp.StatusCode)
	}
	return nil, lastErr
}

func (b *LocalBridge) dialViaUpstream(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	scheme := strings.ToLower(b.upstream.Scheme)
	switch scheme {
	case "http", "https":
		return b.dialViaHttpConnect(ctx, targetAddr, scheme == "https")
	case "socks5":
		return b.dialViaSocks5(ctx, targetAddr)
	default:
		return nil, fmt.Errorf("unsupported upstream scheme: %s", scheme)
	}
}

func (b *LocalBridge) dialViaHttpConnect(ctx context.Context, targetAddr string, useTlsToProxy bool) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", b.upstream.Host)
	if err != nil {
		return nil, err
	}

	var conn net.Conn = rawConn
	if useTlsToProxy {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: b.upstream.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1
Host: %s
Proxy-Connection: Keep-Alive
", targetAddr, targetAddr)
	if b.upstream.User != nil {
		user := b.upstream.User.Username()
		pass, _ := b.upstream.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s
", cred)
	}
	reqBuf.WriteString("
")

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('
')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, " 200") {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s", strings.TrimSpace(statusLine))
	}
	// Drain remaining response headers
	for {
		line, err := br.ReadString('
')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if line == "
" || line == "
" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	return &bufferedConn{Conn: conn, r: br}, nil
}

func (b *LocalBridge) dialViaSocks5(ctx context.Context, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", b.upstream.Host)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	hasAuth := b.upstream.User != nil && b.upstream.User.Username() != ""
	var greet []byte
	if hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		_ = conn.Close()
		return nil, err
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodResp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodResp[0] != 0x05 {
		_ = conn.Close()
		return nil, errors.New("invalid socks5 version")
	}

	switch methodResp[1] {
	case 0x00:
		// No auth required
	case 0x02:
		if !hasAuth {
			_ = conn.Close()
			return nil, errors.New("socks5 requires auth")
		}
		user := b.upstream.User.Username()
		pass, _ := b.upstream.User.Password()
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, []byte(user)...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, []byte(pass)...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, err
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil || authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, errors.New("socks5 auth rejected")
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported auth method: %d", methodResp[1])
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(portNum>>8), byte(portNum&0xff))

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	repHead := make([]byte, 4)
	if _, err := io.ReadFull(conn, repHead); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if repHead[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: 0x%02x", repHead[1])
	}
	if _, _, err := readSocks5Addr(conn, repHead[3]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func readSocks5Addr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	default:
		return "", 0, fmt.Errorf("unknown atyp %d", atyp)
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	return host, port, nil
}
