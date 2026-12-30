package server

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// hostHasTunnel reports whether host maps to a registered HTTP tunnel.
func (s *Server) hostHasTunnel(host string) bool { return s.IsHostServed(host) }

// handleHTTPRequest handles incoming HTTP requests.
func (s *Server) handleHTTPRequest(w http.ResponseWriter, r *http.Request) {
	// A tunnel's own operational-looking paths must not be shadowed. Serve the
	// server endpoints only on hosts that do not resolve to an active tunnel.
	if !s.hostHasTunnel(r.Host) && s.handleOperationalEndpoint(w, r) {
		return
	}

	// Serve ACME HTTP-01 challenges before any other processing
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") && s.config.ACMEChallengeHandler != nil {
		s.config.ACMEChallengeHandler(w, r)
		return
	}

	// The published dashboard host is served before tunnel routing.
	if s.serveDashboardHost(w, r) {
		return
	}

	// Measure tunnel-edge traffic only. Operational scrapes and ACME probes are
	// intentionally excluded so monitoring cannot inflate its own counters.
	requestStarted := time.Now()
	metricWriter := newEdgeMetricWriter(w)
	w = metricWriter
	defer func() { s.observeHTTPRequest(metricWriter.status, time.Since(requestStarted)) }()

	// Add request ID for tracing
	if r.Header.Get("X-Request-ID") == "" {
		b := make([]byte, 8)
		rand.Read(b)
		r.Header.Set("X-Request-ID", hex.EncodeToString(b))
	}
	w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))

	// Rate limit by client IP
	clientIP := s.clientIP(r)
	if !s.rateLimiter.Allow(clientIP) {
		writeEdgeError(w, r, http.StatusTooManyRequests, "Rate limit exceeded")
		return
	}

	// Extract subdomain from Host header
	host := r.Host
	subdomain := extractSubdomain(host, s.config.Domain)

	// Look up the tunnel: <sub>.<base domain>, or a verified custom domain.
	var tunnel *Tunnel
	var ok bool
	if subdomain == "" {
		if tunnel, ok = s.getTunnelByCustomHost(host); !ok {
			writeEdgeError(w, r, http.StatusBadRequest, "Invalid host")
			return
		}
		subdomain = tunnel.Subdomain
	} else if tunnel, ok = s.getTunnelBySubdomain(subdomain); !ok {
		if _, held := s.heldBy(subdomain); held {
			w.Header().Set("Retry-After", "10")
			writeEdgeError(w, r, http.StatusServiceUnavailable, "Tunnel offline: its client is reconnecting")
			return
		}
		writeEdgeError(w, r, http.StatusBadGateway, "Tunnel not found")
		return
	}

	// Check IP whitelist
	tunnel.mu.RLock()
	allowedIPs := tunnel.AllowedIPs
	pin := tunnel.PIN
	tunnelAuth := tunnel.Auth
	customHeaders := tunnel.Headers
	inspect := tunnel.Inspect
	tunnel.mu.RUnlock()

	if len(allowedIPs) > 0 {
		if !s.isIPAllowed(clientIP, allowedIPs) {
			writeEdgeError(w, r, http.StatusForbidden, "Forbidden: your IP is not whitelisted")
			return
		}
	}

	// Check Basic Auth
	if tunnelAuth != nil && tunnelAuth.Type == "basic" {
		if !s.checkBasicAuth(w, r, tunnelAuth.Username, tunnelAuth.Password) {
			return
		}
	}

	// Check PIN protection
	if pin != "" {
		if !s.checkPIN(w, r, pin, subdomain) {
			return
		}
	}

	// Get session
	session, ok := s.getSession(tunnel.SessionID)
	if !ok {
		writeEdgeError(w, r, http.StatusBadGateway, "Session not found")
		return
	}

	// Track request start for inspector
	var reqStart time.Time
	if inspect {
		reqStart = time.Now()
	}

	// Wrap response writer to capture status/headers for inspection and custom headers
	wrapped := &inspectResponseWriter{
		ResponseWriter: w,
		customHeaders:  customHeaders,
		statusCode:     200,
	}

	// Log the request for inspection even when forwarding aborts the response
	// (a panic(http.ErrAbortHandler) unwinds through here): truncated or cut
	// requests are exactly the ones you want to find in the inspector.
	if inspect {
		defer s.logRequest(tunnel, r, wrapped, clientIP, reqStart)
	}

	// Forward request through tunnel
	s.forwardHTTPRequest(wrapped, r, session, tunnel)
}

// forwardHTTPRequest forwards an HTTP request through the tunnel.
func (s *Server) forwardHTTPRequest(w http.ResponseWriter, r *http.Request, session *Session, tunnel *Tunnel) {
	if IsWebSocketRequest(r) {
		s.forwardWebSocket(w, r, session, tunnel)
		return
	}
	clientIP := s.clientIP(r)

	// 1. Open a new mux stream
	stream, err := session.Mux.OpenStream()
	if err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to open stream")
		return
	}
	defer stream.Close()

	// 2. Send STREAM_OPEN frame with metadata
	openFrame, _ := StreamOpenForHTTP(tunnel.ID, stream.ID(), clientIP)
	if err := session.Mux.GetFrameWriter().Write(openFrame); err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to send stream open")
		return
	}

	// 3. Stop waiting if the visitor goes away or the tunnel closes, so a slow
	// or hung local app cannot pin this goroutine and its stream. This must be
	// in place before the request is written: the write itself waits for window
	// credit from the tunnel's client.
	done := make(chan struct{})
	defer close(done)
	stopWatch := tunnel.watch(func() { _ = stream.Reset() }) // tunnel closed / expired
	defer stopWatch()
	go func() {
		select {
		case <-r.Context().Done():
			_ = stream.Reset()
		case <-done:
		}
	}()

	// 4. Serialize the HTTP request and write through the stream. The upload may
	// take as long as it likes while data keeps arriving.
	var held *budgetBody
	if r.Body != nil && r.Body != http.NoBody {
		held = &budgetBody{
			ReadCloser: &idleBody{ReadCloser: r.Body, rc: http.NewResponseController(w), idle: s.config.EdgeIdleTimeout},
			budget:     s.bodyBudget,
		}
		r.Body = held
	}
	// Each part of the body stays in memory until it has been written to the
	// stream, so it is charged to the budget until then.
	releaseBody := func() {
		if held != nil {
			held.release()
		}
	}
	head, body, err := s.serializeRequestParts(r)
	bodyLen := int64(body.len())
	if err != nil {
		releaseBody()
		if errors.Is(err, ErrRequestTooLarge) {
			writeEdgeError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		if errors.Is(err, errBodyBudgetExceeded) {
			w.Header().Set("Retry-After", "5")
			writeEdgeError(w, r, http.StatusServiceUnavailable, "Server busy: too many uploads in progress")
			return
		}
		writeEdgeError(w, r, http.StatusInternalServerError, "Failed to serialize request")
		return
	}
	// A tunnel client that never credits the send window would otherwise hold
	// the buffered body (and its share of the global budget) indefinitely.
	writeTimer := time.AfterFunc(requestWriteTimeout, func() { _ = stream.Reset() })
	_, err = stream.Write(head)
	if err == nil {
		err = body.writeTo(stream, func(n int) {
			if held != nil {
				held.releasePart(int64(n))
			}
		})
	}
	writeTimer.Stop()
	releaseBody()
	if err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to write request to stream")
		return
	}

	s.bytesIn.Add(int64(len(head)) + bodyLen)
	usage := s.accountCounters(tunnel.AccountID)
	usage.requests.Add(1)
	usage.bytesIn.Add(int64(len(head)) + bodyLen)

	// 5. Parse the response head from the stream and stream the body back as it
	// arrives (no full buffering), so large downloads, SSE and long polling work.
	headTimer := time.AfterFunc(responseHeadTimeout, func() { _ = stream.Reset() })
	cr := &countingReader{r: stream, n: &s.bytesOut, n2: &usage.bytesOut}
	br := bufio.NewReader(cr)
	resp, err := http.ReadResponse(br, r)
	headTimer.Stop()
	if err != nil {
		if cr.err != nil && cr.err != io.EOF {
			writeEdgeError(w, r, http.StatusBadGateway, "Failed to read response from stream")
			return
		}
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to deserialize response")
		return
	}
	defer resp.Body.Close()

	// 6. Write the response back to the edge HTTP client
	if err := writeResponseIdle(w, resp, s.config.EdgeIdleTimeout); err != nil && resp.ContentLength < 0 {
		// The length is not declared, so a silent early end would look like a
		// complete chunked/close-delimited body. Abort the connection instead.
		panic(http.ErrAbortHandler)
	}
}

// responseHeadTimeout bounds how long the local app may take to start responding.
const responseHeadTimeout = 2 * time.Minute

// requestWriteTimeout bounds how long writing a buffered request into a tunnel
// stream may take when the tunnel client is not crediting the send window.
var requestWriteTimeout = 3 * time.Minute

// countingReader adds the bytes read to a shared counter.
type countingReader struct {
	r   io.Reader
	n   *atomic.Int64
	n2  *atomic.Int64 // optional second counter (the owning account's)
	err error         // last read error (only touched by the single reading goroutine)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	if c.n2 != nil {
		c.n2.Add(int64(n))
	}
	if err != nil {
		c.err = err
	}
	return n, err
}

// forwardWebSocket handles WebSocket upgrade requests by hijacking the connection
// and performing bidirectional copy between the client and the tunnel stream.
func (s *Server) forwardWebSocket(w http.ResponseWriter, r *http.Request, session *Session, tunnel *Tunnel) {
	clientIP := s.clientIP(r)

	// Hijack the HTTP connection to get raw TCP access
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeEdgeError(w, r, http.StatusInternalServerError, "WebSocket not supported")
		return
	}

	// Open a mux stream
	stream, err := session.Mux.OpenStream()
	if err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to open stream")
		return
	}
	defer stream.Close()

	// Send STREAM_OPEN
	openFrame, _ := StreamOpenForHTTP(tunnel.ID, stream.ID(), clientIP)
	if err := session.Mux.GetFrameWriter().Write(openFrame); err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to send stream open")
		return
	}

	// Serialize and send the upgrade request
	reqData, err := s.serializeRequest(r)
	if err != nil {
		if errors.Is(err, ErrRequestTooLarge) {
			writeEdgeError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		writeEdgeError(w, r, http.StatusInternalServerError, "Failed to serialize request")
		return
	}
	// Bound the write: it waits for window credit from the tunnel's client.
	writeTimer := time.AfterFunc(requestWriteTimeout, func() { _ = stream.Reset() })
	stopPreWatch := tunnel.watch(func() { _ = stream.Reset() })
	_, err = stream.Write(reqData)
	stopPreWatch()
	writeTimer.Stop()
	if err != nil {
		writeEdgeError(w, r, http.StatusBadGateway, "Failed to write request")
		return
	}

	// Hijack the connection
	conn, bufrw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	// Cut established WebSockets when the tunnel is closed or expires.
	stopWatch := tunnel.watch(func() { conn.Close() }, func() { _ = stream.Reset() })
	defer stopWatch()

	// Bidirectional copy between hijacked conn and stream
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(conn, stream); err != nil {
			// The visitor is gone. The client half-closes on EOF, so only a
			// reset tells a local app that keeps pushing to stop.
			_ = stream.Reset()
		}
		conn.Close()
	}()
	go func() {
		defer wg.Done()
		// First flush any buffered data
		if bufrw.Reader.Buffered() > 0 {
			buffered := make([]byte, bufrw.Reader.Buffered())
			_, _ = bufrw.Read(buffered)
			_, _ = stream.Write(buffered)
		}
		io.Copy(stream, conn)
		stream.Close()
	}()
	wg.Wait()
}

// extractSubdomain extracts the subdomain from a host.
func extractSubdomain(host, domain string) string {
	// Remove port if present
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			host = host[:i]
			break
		}
	}

	// DNS is case-insensitive, and a trailing dot (absolute FQDN) names the same host.
	host = strings.TrimSuffix(strings.ToLower(host), ".")

	// Check if host ends with domain
	suffix := "." + strings.TrimSuffix(strings.ToLower(domain), ".")
	if len(host) <= len(suffix) {
		return ""
	}
	if host[len(host)-len(suffix):] != suffix {
		return ""
	}

	return host[:len(host)-len(suffix)]
}

// isIPAllowed checks if the given client IP is in the allowed list.
// Supports exact IP match and CIDR notation.
func (s *Server) isIPAllowed(clientIP string, allowedIPs []string) bool {
	// Strip brackets from IPv6
	clientIP = strings.TrimPrefix(clientIP, "[")
	clientIP = strings.TrimSuffix(clientIP, "]")

	parsedClient := net.ParseIP(clientIP)

	for _, allowed := range allowedIPs {
		// Try CIDR match
		if strings.Contains(allowed, "/") {
			_, cidr, err := net.ParseCIDR(allowed)
			if err == nil && parsedClient != nil && cidr.Contains(parsedClient) {
				return true
			}
			continue
		}

		// Exact IP match
		allowedIP := net.ParseIP(allowed)
		if allowedIP != nil && parsedClient != nil && allowedIP.Equal(parsedClient) {
			return true
		}

		// String match fallback (e.g. unresolvable formats)
		if clientIP == allowed {
			return true
		}
	}
	return false
}

// checkBasicAuth validates HTTP Basic Authentication on a tunnel.
func (s *Server) checkBasicAuth(w http.ResponseWriter, r *http.Request, username, password string) bool {
	u, p, ok := r.BasicAuth()
	if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(username)) != 1 ||
		subtle.ConstantTimeCompare([]byte(p), []byte(password)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="WireRift Tunnel"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}
