package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// inspectResponseWriter wraps http.ResponseWriter to capture status and inject custom headers.
type inspectResponseWriter struct {
	http.ResponseWriter
	customHeaders map[string]string
	statusCode    int
	responseBytes int64
	written       bool
}

func (w *inspectResponseWriter) WriteHeader(code int) {
	if w.written {
		return
	}
	w.written = true
	w.statusCode = code
	// Inject custom response headers before writing
	for k, v := range w.customHeaders {
		w.ResponseWriter.Header().Set(k, v)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *inspectResponseWriter) Write(b []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	w.responseBytes += int64(n)
	return n, err
}

// Unwrap lets http.NewResponseController reach the real connection (deadlines, flush).
func (w *inspectResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush implements http.Flusher for streaming response support.
func (w *inspectResponseWriter) Flush() { _ = w.FlushError() }

// FlushError preserves errors exposed by the underlying response writer.
func (w *inspectResponseWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack implements http.Hijacker so WebSocket upgrades work through the wrapper.
func (w *inspectResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not support hijacking")
}

// redactHeader hides credentials so the inspector (and its API) never stores
// or exposes them.
func redactHeader(key, value string) string {
	switch http.CanonicalHeaderKey(key) {
	case "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Wirerift-Pin":
		return "[redacted]"
	}
	return value
}

// maxLoggedHeaderBytes bounds the header bytes the inspector keeps per message.
// Visitors control their headers (up to the server's 1 MB limit) and the
// inspector retains hundreds of entries, so without a cap one tunnel's traffic
// could pin hundreds of MB.
const maxLoggedHeaderBytes = 32 * 1024

// captureHeaders flattens h for the inspector: credentials redacted, total size
// capped at maxLoggedHeaderBytes (values are cut and marked, in sorted key order
// so the result is deterministic).
func captureHeaders(h http.Header) map[string]string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(keys))
	remaining := maxLoggedHeaderBytes
	for _, k := range keys {
		if remaining <= 0 {
			break
		}
		v := redactHeader(k, strings.Join(h.Values(k), ", "))
		if len(k)+len(v) > remaining {
			cut := remaining - len(k)
			if cut < 0 {
				cut = 0
			}
			v = strings.ToValidUTF8(v[:cut], "") + "…[truncated]"
			remaining = 0
		} else {
			remaining -= len(k) + len(v)
		}
		out[k] = v
	}
	return out
}

// logRequest captures a request/response pair for the traffic inspector.
func (s *Server) logRequest(tunnel *Tunnel, r *http.Request, w *inspectResponseWriter, clientIP string, start time.Time) {
	reqHeaders := captureHeaders(r.Header)
	resHeaders := captureHeaders(w.Header())

	log := RequestLog{
		ID:         fmt.Sprintf("req_%s", generateSubdomain()),
		TunnelID:   tunnel.ID,
		AccountID:  tunnel.AccountID,
		Method:     r.Method,
		Path:       r.URL.Path,
		Query:      r.URL.RawQuery,
		rawPath:    r.URL.RawPath,
		forceQuery: r.URL.ForceQuery,
		Host:       r.Host,
		StatusCode: w.statusCode,
		Duration:   time.Since(start),
		ReqHeaders: reqHeaders,
		ResHeaders: resHeaders,
		ReqSize:    r.ContentLength,
		ResSize:    w.responseBytes,
		ClientIP:   clientIP,
		Timestamp:  start,
	}

	s.logMu.Lock()
	s.requestLogs = append(s.requestLogs, log)
	if len(s.requestLogs) > s.maxLogs {
		kept := make([]RequestLog, s.maxLogs)
		copy(kept, s.requestLogs[len(s.requestLogs)-s.maxLogs:])
		s.requestLogs = kept
	}
	s.logMu.Unlock()
}

// GetRequestLogs returns captured request logs, optionally filtered by tunnel ID.
func (s *Server) GetRequestLogs(tunnelID string, limit int) []RequestLog {
	s.logMu.RLock()
	defer s.logMu.RUnlock()

	if limit <= 0 || limit > len(s.requestLogs) {
		limit = len(s.requestLogs)
	}

	var result []RequestLog
	// Iterate backwards (newest first)
	for i := len(s.requestLogs) - 1; i >= 0 && len(result) < limit; i-- {
		if tunnelID == "" || s.requestLogs[i].TunnelID == tunnelID {
			result = append(result, s.requestLogs[i])
		}
	}
	return result
}

// replayTimeout bounds one replay: a local app that never answers must not pin
// the dashboard handler and its stream until the whole session dies.
var replayTimeout = 2 * time.Minute

// ReplayRequest replays a captured request by ID.
func (s *Server) ReplayRequest(logID string) (*RequestLog, error) {
	return s.ReplayRequestAs(logID, "")
}

// ReplayRequestAs replays a captured request on behalf of an account: a log
// that belongs to another account is reported as not found. An empty
// accountID is the administrator and may replay anything.
func (s *Server) ReplayRequestAs(logID, accountID string) (*RequestLog, error) {
	s.logMu.RLock()
	var original *RequestLog
	for i := range s.requestLogs {
		if s.requestLogs[i].ID == logID && (accountID == "" || s.requestLogs[i].AccountID == accountID) {
			orig := s.requestLogs[i]
			original = &orig
			break
		}
	}
	s.logMu.RUnlock()

	if original == nil {
		return nil, fmt.Errorf("request log not found: %s", logID)
	}

	if original.ReqSize != 0 {
		return nil, fmt.Errorf("request body was not captured, so this request cannot be replayed faithfully")
	}

	// Find the tunnel
	tunnel, ok := s.getTunnelByID(original.TunnelID)
	if !ok {
		return nil, fmt.Errorf("tunnel not found: %s", original.TunnelID)
	}

	session, ok := s.getSession(tunnel.SessionID)
	if !ok {
		return nil, fmt.Errorf("session not found")
	}

	// Create a new HTTP request from the log, restoring the query string so
	// the replay reaches the local app exactly as the original did.
	// The logged Path is the decoded one, so re-escape it: a path with "%3F" or
	// "%zz" must not turn into a query split or an unparsable URL.
	target := (&url.URL{
		Path: original.Path, RawPath: original.rawPath,
		RawQuery: original.Query, ForceQuery: original.forceQuery,
	}).String()
	req, err := http.NewRequestWithContext(context.Background(), original.Method, target, nil)
	if err != nil {
		return nil, fmt.Errorf("replay: cannot rebuild the request: %w", err)
	}
	for k, v := range original.ReqHeaders {
		req.Header.Set(k, v)
	}
	req.Host = original.Host
	if req.Host == "" {
		req.Host = tunnel.Subdomain + "." + s.config.Domain
	}

	// Open stream and forward
	start := time.Now()
	stream, err := session.Mux.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()
	// Reset wakes the reader blocked below once the replay has run out of time.
	watchdog := time.AfterFunc(replayTimeout, func() { _ = stream.Reset() })
	defer watchdog.Stop()

	openFrame, _ := StreamOpenForHTTP(tunnel.ID, stream.ID(), original.ClientIP)
	if err := session.Mux.GetFrameWriter().Write(openFrame); err != nil {
		return nil, fmt.Errorf("send stream open: %w", err)
	}

	reqData, err := SerializeRequest(req)
	if err != nil {
		return nil, fmt.Errorf("serialize request: %w", err)
	}
	if _, err := stream.Write(reqData); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}

	const maxReplayResponseSize = 64 * 1024 * 1024
	respData, err := io.ReadAll(io.LimitReader(stream, maxReplayResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(respData) > maxReplayResponseSize {
		return nil, fmt.Errorf("replay response exceeds %d bytes", maxReplayResponseSize)
	}
	resp, err := DeserializeResponseFor(respData, req)
	if err != nil {
		return nil, fmt.Errorf("deserialize: %w", err)
	}
	defer resp.Body.Close()
	responseSize, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}

	resHeaders := captureHeaders(resp.Header)

	replay := &RequestLog{
		ID:         fmt.Sprintf("req_%s", generateSubdomain()),
		TunnelID:   original.TunnelID,
		AccountID:  original.AccountID,
		Method:     original.Method,
		Path:       original.Path,
		Query:      original.Query,
		rawPath:    original.rawPath,
		forceQuery: original.forceQuery,
		Host:       original.Host,
		StatusCode: resp.StatusCode,
		Duration:   time.Since(start),
		ReqHeaders: original.ReqHeaders,
		ResHeaders: resHeaders,
		ResSize:    responseSize,
		ClientIP:   "replay",
		Timestamp:  time.Now(),
	}

	s.logMu.Lock()
	s.requestLogs = append(s.requestLogs, *replay)
	if len(s.requestLogs) > s.maxLogs {
		s.requestLogs = append([]RequestLog(nil), s.requestLogs[len(s.requestLogs)-s.maxLogs:]...)
	}
	s.logMu.Unlock()

	return replay, nil
}

// getTunnelByID looks up a tunnel by ID across all stored tunnels.
func (s *Server) getTunnelByID(tunnelID string) (*Tunnel, bool) {
	var found *Tunnel
	s.tunnels.Range(func(key, value any) bool {
		if t, ok := value.(*Tunnel); ok && t.ID == tunnelID {
			found = t
			return false
		}
		return true
	})
	return found, found != nil
}
