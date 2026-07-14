package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"mitmproxy/pki"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	upstreamDialTimeout     = 10 * time.Second
	serverReadHeaderTimeout = 10 * time.Second
	serverIdleTimeout       = 60 * time.Second
)

var transport = &http.Transport{
	DialContext: (&net.Dialer{
		Timeout:   upstreamDialTimeout,
		KeepAlive: 30 * time.Second,
	}).DialContext,
}

func main() {
	server := &http.Server{
		Addr: "127.0.0.1:8080",

		Handler: http.HandlerFunc(handleProxy),

		ReadHeaderTimeout: serverReadHeaderTimeout,
		IdleTimeout:       serverIdleTimeout,
	}

	log.Println("proxy listening on http://127.0.0.1:8080")

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		handleConnect(w, r)
		return
	}

	handleHTTP(w, r)
}

func handleHTTP(w http.ResponseWriter, r *http.Request) {
	log.Printf("HTTP %s %s", r.Method, r.URL.String())

	// GET http://example.com/path HTTP/1.1
	if r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(
			w,
			"proxy request must use an absolute URL",
			http.StatusBadRequest,
		)
		return
	}

	if r.URL.Scheme != "http" {
		http.Error(
			w,
			"unsupported URL scheme",
			http.StatusBadRequest,
		)
		return
	}

	resp, err := roundTrip(r, r.URL.Scheme, r.URL.Host)
	if err != nil {
		log.Printf("upstream request failed: %v", err)

		http.Error(
			w,
			"upstream request failed",
			http.StatusBadGateway,
		)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	var responseBody bytes.Buffer
	if _, err := io.Copy(w, io.TeeReader(resp.Body, &responseBody)); err != nil {
		log.Printf("copy response body failed: %v", err)
	}
	log.Printf("HTTP response body:\n%s", responseBody.Bytes())
}

func modifyResponse(req *http.Request, resp *http.Response) error {
	resp.Header.Set("X-MITM-Proxy", "enabled")
	return nil
}

func roundTrip(inReq *http.Request, scheme string, authority string) (*http.Response, error) {
	outReq := inReq.Clone(inReq.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = scheme
	outReq.URL.Host = authority
	outReq.Host = authority

	removeHopByHopHeaders(outReq.Header)
	// Let http.Transport request gzip and transparently decompress the response.
	outReq.Header.Del("Accept-Encoding")

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		return nil, err
	}
	removeHopByHopHeaders(resp.Header)

	if err := modifyResponse(outReq, resp); err != nil {
		resp.Body.Close()
		return nil, err
	}

	return resp, nil
}

func handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	log.Printf("CONNECT %s", target)

	caCert, caKey, err := pki.LoadCA()
	if err != nil {
		http.Error(
			w,
			"failed to load CA",
			http.StatusBadGateway,
		)
		return
	}
	leafCert, err := pki.GenerateLeafCertificate(target, caCert, caKey)
	if err != nil {
		http.Error(
			w,
			"failed to generate leaf certificate",
			http.StatusBadGateway,
		)
		return
	}

	serverName := target
	if host, _, err := net.SplitHostPort(target); err == nil {
		serverName = host
	}
	serverName = strings.Trim(serverName, "[]")

	upstreamConn, err := (&net.Dialer{Timeout: upstreamDialTimeout}).DialContext(r.Context(), "tcp", target)
	if err != nil {
		http.Error(
			w,
			"failed to connect target",
			http.StatusBadGateway,
		)
		return
	}
	defer upstreamConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(
			w,
			"connection hijacking is not supported",
			http.StatusInternalServerError,
		)
		return
	}

	clientConn, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := buffered.WriteString(
		"HTTP/1.1 200 Connection Established\r\n\r\n",
	); err != nil {
		return
	}

	if err := buffered.Flush(); err != nil {
		return
	}

	tlsConn := tls.Server(&bufferedConn{Conn: clientConn, reader: buffered.Reader}, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	upstreamTLSConn := tls.Client(upstreamConn, &tls.Config{
		ServerName: serverName,
		NextProtos: []string{"http/1.1"},
	})
	defer upstreamTLSConn.Close()

	upstreamHandshake := make(chan error, 1)
	go func() {
		upstreamHandshake <- upstreamTLSConn.Handshake()
	}()

	if err := tlsConn.Handshake(); err != nil {
		log.Printf("TLS handshake failed: %v", err)
		return
	}

	if err := <-upstreamHandshake; err != nil {
		log.Printf("upstream TLS handshake failed: %v", err)
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamTLSConn, tlsConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(tlsConn, upstreamTLSConn)
		done <- struct{}{}
	}()
	<-done
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (conn *bufferedConn) Read(p []byte) (int, error) {
	return conn.reader.Read(p)
}

func copyHeaders(dst, src http.Header) {
	for name, values := range src {
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

func removeHopByHopHeaders(header http.Header) {
	// reomve extra headers in Connection
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			name = strings.TrimSpace(name)
			if name != "" {
				header.Del(name)
			}
		}
	}

	hopByHopHeaders := []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"TE",
		"Transfer-Encoding",
		"Upgrade",
	}

	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
}
