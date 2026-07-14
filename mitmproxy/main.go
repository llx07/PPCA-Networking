package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"mitmproxy/pki"
	"net"
	"net/http"
	"strconv"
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
	err := modifyGPAScoreResponse(req, resp)
	if err != nil {
		return err
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	resp.Body.Close()

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))

	return nil
}

func modifyGPAScoreResponse(req *http.Request, resp *http.Response) error {
	if req.URL.Hostname() != "i.sjtu.edu.cn" ||
		req.URL.Path != "/cjcx/cjcx_cxXsgrcj.html" ||
		req.Method != http.MethodPost {
		return nil
	}
	query := req.URL.Query()
	if query.Get("doType") != "query" {
		return nil
	}
	if resp.Header.Get("Content-Type") != "application/json;charset=UTF-8" {
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))

	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		return err
	}
	items, ok := data["items"].([]any)
	if !ok {
		return errors.New("No key items in data found")
	}
	for _, value := range items {
		item, ok := value.(map[string]any)
		if !ok {
			continue
		}
		item["bfzcj"] = "100"
		item["cj"] = "100"
		item["jd"] = "4.30"
		if xf, ok := item["xf"].(string); ok {
			if credit, ok := new(big.Rat).SetString(xf); ok {
				xfjd := new(big.Rat).Mul(credit, big.NewRat(43, 10))
				item["xfjd"] = xfjd.FloatString(2)
			}
		}
	}

	body, err = json.Marshal(data)
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))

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

	if err := tlsConn.Handshake(); err != nil {
		log.Printf("TLS handshake failed: %v", err)
		return
	}

	request, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		log.Printf("read tunneled HTTP request failed: %v", err)
		return
	}
	defer request.Body.Close()

	response, err := roundTrip(request, "https", target)
	if err != nil {
		log.Printf("upstream request failed: %v", err)
		return
	}
	defer response.Body.Close()

	if err := response.Write(tlsConn); err != nil {
		log.Printf("write tunneled HTTP response failed: %v", err)
	}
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
