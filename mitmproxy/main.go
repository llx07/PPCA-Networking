package main

import (
	"bytes"
	"io"
	"log"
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

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Host = r.URL.Host

	removeHopByHopHeaders(outReq.Header)
	// Let http.Transport request gzip and transparently decompress the response.
	outReq.Header.Del("Accept-Encoding")

	resp, err := transport.RoundTrip(outReq)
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

	removeHopByHopHeaders(resp.Header)

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	var responseBody bytes.Buffer
	if _, err := io.Copy(w, io.TeeReader(resp.Body, &responseBody)); err != nil {
		log.Printf("copy response body failed: %v", err)
	}
	log.Printf("HTTP response body:\n%s", responseBody.Bytes())
}

func handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	log.Printf("CONNECT %s", target)

	upstreamConn, err := net.DialTimeout(
		"tcp",
		target,
		upstreamDialTimeout,
	)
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

	done := make(chan struct{}, 2)

	go func() {
		_, _ = io.Copy(upstreamConn, buffered)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		done <- struct{}{}
	}()

	<-done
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
