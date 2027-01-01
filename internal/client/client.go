package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

// Errors returned by client operations.
var (
	ErrNotConnected = errors.New("not connected to server")
	ErrAuthFailed   = errors.New("authentication failed")
	ErrTunnelFailed = errors.New("tunnel creation failed")
)

// Config holds client configuration.
type Config struct {
	// ServerAddr is the address of the tunnel server.
	ServerAddr string

	// Token is the authentication token.
	Token string

	// Version is reported to the server at login (the CLI sets its build
	// version). Empty means "unknown".
	Version string

	// TLSConfig is the TLS configuration.
	TLSConfig *tls.Config

	// Reconnect enables automatic reconnection.
	Reconnect bool

	// ReconnectInterval is the initial reconnect interval.
	ReconnectInterval time.Duration

	// MaxReconnectInterval is the maximum reconnect interval.
	MaxReconnectInterval time.Duration

	// HeartbeatInterval is the interval for sending heartbeats.
	HeartbeatInterval time.Duration

	// OnExchange, when set, is called for every visitor exchange relayed to a
	// local service, after it ends (the client's web UI uses it). It must not
	// block for long. Nil costs nothing.
	OnExchange func(Exchange)

	// CaptureBody is how many bytes of each request and response body
	// OnExchange receives (0: headers and sizes only).
	CaptureBody int
}

// DefaultConfig returns the default client configuration.
func DefaultConfig() Config {
	return Config{
		ServerAddr:           "wirerift.com:4443",
		Reconnect:            true,
		ReconnectInterval:    1 * time.Second,
		MaxReconnectInterval: 30 * time.Second,
		HeartbeatInterval:    30 * time.Second,
	}
}

// Client is the tunnel client.
type Client struct {
	config Config
	logger *slog.Logger

	// Connection. connMu guards conn, mux and sessionID: reconnectLoop replaces
	// them while Close and the public accessors read them.
	connMu sync.RWMutex
	conn   net.Conn
	mux    *mux.Mux

	// Session state
	sessionID  string
	connected  atomic.Bool
	maxTunnels int

	// Tunnels
	tunnels sync.Map // map[string]*Tunnel

	// openMu keeps one tunnel request in flight: the control channel carries
	// no request ID, so with two outstanding requests the responses could be
	// handed to the wrong callers.
	openMu sync.Mutex

	// opening is closed when the tunnel request in flight has been settled (nil:
	// none in flight). findTunnelForStream waits on it.
	opening atomic.Pointer[chan struct{}]

	// exchangeSeq numbers the exchanges reported to Config.OnExchange.
	exchangeSeq atomic.Uint64

	// HTTP client for proxying (shared for connection reuse)
	httpClient *http.Client
	localConns sync.Map // map[*trackedLocalConn]struct{}

	// Lifecycle
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	handlerWG   sync.WaitGroup
	lifecycleMu sync.Mutex
	lifecycle   clientLifecycleState

	// failed is closed, with failErr set, when the client gave up for good
	// (the server rejected the token), so callers do not wait on a dead client.
	failed   chan struct{}
	failOnce sync.Once
	failErr  error
}

type clientLifecycleState uint8

const (
	clientLifecycleNew clientLifecycleState = iota
	clientLifecycleConnecting
	clientLifecycleRunning
	clientLifecycleClosing
	clientLifecycleClosed
)

// Tunnel represents an active tunnel.
type Tunnel struct {
	mu        sync.Mutex
	closed    bool
	ID        string
	Type      proto.TunnelType
	PublicURL string
	LocalAddr string
	Subdomain string
	Port      int
	ExpiresAt time.Time // zero when the tunnel has no time limit
	client    *Client
	request   *proto.TunnelRequest // original creation request for reconnect

	// autoSubdomain marks a name the server picked: a reconnect asks for the
	// same one so the URL survives, and falls back to a new one if it is gone.
	autoSubdomain bool

	// autoPort is the same for a TCP tunnel whose public port the server picked.
	autoPort bool
}

// New creates a new client.
func New(config Config, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}

	ctx, cancel := context.WithCancel(context.Background())

	c := &Client{
		config: config,
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
		failed: make(chan struct{}),
	}
	c.httpClient = &http.Client{
		// No overall Timeout: it would also cap body streaming and cut off
		// large downloads/SSE. Bound connect and time-to-first-byte instead.
		// Redirects are the visitor's to follow, not this relay's.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:           c.dialLocalHTTP,
			ResponseHeaderTimeout: 2 * time.Minute, // as the server waits
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   10,
			IdleConnTimeout:       90 * time.Second,
			// Relay what the visitor asked for: Go would otherwise request gzip
			// by itself and unpack the answer, which loses its Content-Length.
			DisableCompression: true,
		},
	}
	return c
}

type trackedLocalConn struct {
	net.Conn
	owner *Client
	once  sync.Once
}

func (c *trackedLocalConn) Close() error {
	var err error
	c.once.Do(func() {
		c.owner.localConns.Delete(c)
		err = c.Conn.Close()
	})
	return err
}

func (c *Client) dialLocalHTTP(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tracked := &trackedLocalConn{Conn: conn, owner: c}
	c.localConns.Store(tracked, struct{}{})
	return tracked, nil
}

func (c *Client) closeLocalHTTPConnections() {
	c.localConns.Range(func(key, _ any) bool {
		_ = key.(*trackedLocalConn).Close()
		return true
	})
}

// Failed returns a channel that is closed when the client has given up for good
// and will not reconnect; Err then says why.
func (c *Client) Failed() <-chan struct{} { return c.failed }

// Err returns the reason the client gave up, or nil while it is still running.
func (c *Client) Err() error {
	select {
	case <-c.failed:
		return c.failErr
	default:
		return nil
	}
}

func (c *Client) fail(err error) {
	c.failOnce.Do(func() {
		c.failErr = err
		close(c.failed)
	})
}

// Connect connects to the tunnel server.
func (c *Client) Connect() error {
	c.lifecycleMu.Lock()
	if c.lifecycle != clientLifecycleNew {
		c.lifecycleMu.Unlock()
		return fmt.Errorf("client already connected, connecting, or closed")
	}
	c.lifecycle = clientLifecycleConnecting
	c.lifecycleMu.Unlock()

	if err := c.connect(); err != nil {
		c.lifecycleMu.Lock()
		if c.lifecycle == clientLifecycleConnecting {
			c.lifecycle = clientLifecycleNew
		}
		c.lifecycleMu.Unlock()
		return err
	}

	// Close may have cancelled and joined the connection while connect was
	// authenticating. It owns the lifecycle transition once state changed.
	c.lifecycleMu.Lock()
	if c.lifecycle != clientLifecycleConnecting {
		c.lifecycleMu.Unlock()
		return fmt.Errorf("client closed while connecting")
	}
	c.lifecycle = clientLifecycleRunning

	// Start stream handler (pass mux explicitly to avoid race on reconnect)
	currentMux := c.currentMux()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.handleStreams(currentMux)
	}()

	// Start heartbeat (pass mux explicitly to avoid race on reconnect)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.heartbeatLoop(currentMux)
	}()

	// Start reconnect loop if enabled
	if c.config.Reconnect {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.reconnectLoop()
		}()
	}
	c.lifecycleMu.Unlock()

	return nil
}

// TLSScheme prefixes a server address to request TLS on the control plane
// (e.g. "tls://tunnel.example.com:4443").
const TLSScheme = "tls://"

// dialServer connects to the control plane, using TLS when the address has the
// tls:// prefix or Config.TLSConfig is set. WIRERIFT_TLS_CA may name a PEM file
// with an extra CA to trust (for servers using a private certificate). Close
// interrupts it.
func (c *Client) dialServer() (net.Conn, error) {
	addr, useTLS := SplitServerAddr(c.config.ServerAddr)
	useTLS = useTLS || c.config.TLSConfig != nil
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !useTLS {
		return dialer.DialContext(c.ctx, "tcp", addr)
	}
	cfg, err := ControlTLSConfig(c.config.TLSConfig)
	if err != nil {
		return nil, err
	}
	return (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(c.ctx, "tcp", addr)
}

// SplitServerAddr strips an optional tls:// scheme from a server address and
// reports whether TLS was requested.
func SplitServerAddr(addr string) (hostPort string, useTLS bool) {
	if strings.HasPrefix(addr, TLSScheme) {
		return strings.TrimPrefix(addr, TLSScheme), true
	}
	return addr, false
}

// ControlTLSConfig returns the TLS configuration used to reach a TLS control
// plane: base (or secure defaults) plus the extra CA named by WIRERIFT_TLS_CA.
func ControlTLSConfig(base *tls.Config) (*tls.Config, error) {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if caFile := os.Getenv("WIRERIFT_TLS_CA"); caFile != "" && cfg.RootCAs == nil {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read WIRERIFT_TLS_CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("WIRERIFT_TLS_CA %s contains no certificates", caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// connect establishes the connection and authenticates.
func (c *Client) connect() error {
	// Dial server
	conn, err := c.dialServer()
	if err != nil {
		return fmt.Errorf("dial server: %w", err)
	}

	// Send magic bytes (4 bytes write to a just-opened TCP connection cannot fail)
	_ = proto.WriteMagic(conn)

	// Create mux and start run loop FIRST so it dispatches control frames
	m := mux.New(conn, mux.DefaultConfig())

	// Publish the new connection unless the client was closed meanwhile. Close
	// cancels the context before taking this lock, so either we see the
	// cancellation here, or Close sees (and closes) the connection published here.
	c.connMu.Lock()
	if c.ctx.Err() != nil {
		c.connMu.Unlock()
		m.Close()
		conn.Close()
		return fmt.Errorf("cancelled")
	}
	c.conn, c.mux = conn, m
	c.connMu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		_ = m.Run()
	}()

	// Authenticate
	if err := c.authenticate(); err != nil {
		m.Close() // Close mux first to stop mux.Run() goroutine
		conn.Close()
		return err
	}

	c.connected.Store(true)
	c.logger.Info("connected", "session", c.SessionID())

	return nil
}

func (c *Client) versionString() string {
	if c.config.Version == "" {
		return "unknown"
	}
	return c.config.Version
}

// authenticate sends authentication request.
func (c *Client) authenticate() error {
	authReq := &proto.AuthRequest{
		Token:   c.config.Token,
		Version: c.versionString(),
	}

	// EncodeJSONPayload cannot fail for AuthRequest (only string fields)
	frame, _ := proto.EncodeJSONPayload(proto.FrameAuthReq, proto.ControlStreamID, authReq)

	m := c.currentMux()
	if err := m.GetFrameWriter().Write(frame); err != nil {
		return fmt.Errorf("send auth request: %w", err)
	}

	// Read response from control frame channel (dispatched by mux.Run)
	var respFrame *proto.Frame
	select {
	case f := <-m.ControlFrame():
		respFrame = f
	case <-m.Done():
		// A refusal and the close that follows it arrive together, and select
		// picks at random between them: the verdict wins over the bare close.
		select {
		case respFrame = <-m.ControlFrame():
		default:
			if _, useTLS := SplitServerAddr(c.config.ServerAddr); !useTLS && c.config.TLSConfig == nil {
				return fmt.Errorf("connection closed before login finished; if the server uses TLS (ACME or -control-tls-cert), address it as tls://%s", c.config.ServerAddr)
			}
			return fmt.Errorf("connection closed")
		}
	case <-c.ctx.Done():
		return fmt.Errorf("cancelled")
	}

	if respFrame.Type != proto.FrameAuthRes {
		return fmt.Errorf("unexpected frame type: %v", respFrame.Type)
	}

	var authRes proto.AuthResponse
	if err := proto.DecodeJSONPayload(respFrame, &authRes); err != nil {
		return fmt.Errorf("decode auth response: %w", err)
	}

	if !authRes.OK {
		if authRes.Retry {
			// Not a verdict on the token (session limit, throttled IP, typically a
			// session of ours the server has not yet noticed is dead): retryable.
			return fmt.Errorf("server refused the login for now: %s", authRes.Error)
		}
		return fmt.Errorf("%w: %s", ErrAuthFailed, authRes.Error)
	}

	c.connMu.Lock()
	c.sessionID = authRes.SessionID
	c.connMu.Unlock()
	c.maxTunnels = authRes.MaxTunnels

	return nil
}

// Close closes the client.
func (c *Client) Close() error {
	c.lifecycleMu.Lock()
	if c.lifecycle == clientLifecycleClosed {
		c.lifecycleMu.Unlock()
		return nil
	}
	c.lifecycle = clientLifecycleClosing
	defer func() {
		c.lifecycle = clientLifecycleClosed
		c.lifecycleMu.Unlock()
	}()

	c.cancel()
	c.connected.Store(false)
	c.closeLocalHTTPConnections()

	c.connMu.RLock()
	m, conn := c.mux, c.conn
	c.connMu.RUnlock()
	if m != nil {
		// Say goodbye so the server releases this client's subdomains at once
		// instead of holding them for a reconnect that will not come. A dead
		// peer must not delay Close, so the notice gets one second.
		sent := make(chan struct{})
		go func() {
			_ = m.SendGoAway("client_exit", "client is closing")
			close(sent)
		}()
		select {
		case <-sent:
		case <-time.After(time.Second):
		}
		m.Close()
	}
	if conn != nil {
		conn.Close()
	}

	c.wg.Wait()
	// handleStreams is part of wg, so after it exits no new handlerWG.Add can
	// race this Wait. Every accepted local relay is now owned by Close.
	c.handlerWG.Wait()
	return nil
}

// HTTP opens an HTTP tunnel.
func (c *Client) HTTP(localAddr string, opts ...HTTPOption) (*Tunnel, error) {
	if !c.connected.Load() {
		return nil, ErrNotConnected
	}

	req := &proto.TunnelRequest{
		Type:      proto.TunnelTypeHTTP,
		LocalAddr: localAddr,
	}

	for _, opt := range opts {
		opt(req)
	}

	return c.openTunnel(req)
}

// TCP opens a TCP tunnel.
func (c *Client) TCP(localAddr string, port int, opts ...TCPOption) (*Tunnel, error) {
	if !c.connected.Load() {
		return nil, ErrNotConnected
	}

	req := &proto.TunnelRequest{
		Type:       proto.TunnelTypeTCP,
		LocalAddr:  localAddr,
		RemotePort: port,
	}
	for _, opt := range opts {
		opt(req)
	}

	return c.openTunnel(req)
}

// openTunnel sends a tunnel request.
func (c *Client) openTunnel(req *proto.TunnelRequest) (*Tunnel, error) {
	c.openMu.Lock()
	defer c.openMu.Unlock()
	settled := make(chan struct{})
	c.opening.Store(&settled)
	defer func() {
		c.opening.Store(nil)
		close(settled)
	}()

	// EncodeJSONPayload cannot fail for TunnelRequest (simple JSON-serializable fields)
	frame, _ := proto.EncodeJSONPayload(proto.FrameTunnelReq, proto.ControlStreamID, req)

	m := c.currentMux()
	if err := m.GetFrameWriter().Write(frame); err != nil {
		return nil, fmt.Errorf("send tunnel request: %w", err)
	}

	// Read response from control frame channel (dispatched by mux.Run)
	var respFrame *proto.Frame
	select {
	case f := <-m.ControlFrame():
		respFrame = f
	case <-m.Done():
		return nil, fmt.Errorf("connection closed")
	case <-c.ctx.Done():
		return nil, fmt.Errorf("cancelled")
	}

	if respFrame.Type != proto.FrameTunnelRes {
		return nil, fmt.Errorf("unexpected frame type: %v", respFrame.Type)
	}

	var res proto.TunnelResponse
	if err := proto.DecodeJSONPayload(respFrame, &res); err != nil {
		return nil, fmt.Errorf("decode tunnel response: %w", err)
	}

	if !res.OK {
		return nil, fmt.Errorf("%w: %s", ErrTunnelFailed, res.Error)
	}

	// The server does not echo the assigned port in TunnelResponse; for TCP
	// tunnels it is only carried in PublicURL ("tcp://domain:port"). Consumers
	// (the CLI prints Tunnel.Port) need the assigned port.
	tunnel := &Tunnel{
		ID:        res.TunnelID,
		Type:      res.Type,
		PublicURL: res.PublicURL,
		LocalAddr: req.LocalAddr,
		Subdomain: req.Subdomain,
		Port:      assignedTCPPort(res.Type, res.PublicURL, req.RemotePort),
		client:    c,
		request:   req,
	}
	if res.Type == proto.TunnelTypeTCP && res.Port != 0 {
		tunnel.Port = res.Port
	}
	if req.RemotePort == 0 && res.Type == proto.TunnelTypeTCP && tunnel.Port != 0 {
		// The server picked the port: a reconnect asks for the same one.
		tunnel.autoPort = true
		pinned := *req
		pinned.RemotePort = tunnel.Port
		tunnel.request = &pinned
	}
	if req.Subdomain == "" && res.Subdomain != "" && res.Type == proto.TunnelTypeHTTP {
		tunnel.Subdomain = res.Subdomain
		tunnel.autoSubdomain = true
		pinned := *req
		pinned.Subdomain = res.Subdomain
		tunnel.request = &pinned
	}

	if res.ExpiresAt != nil {
		tunnel.ExpiresAt = *res.ExpiresAt
	}
	c.tunnels.Store(res.TunnelID, tunnel)

	c.logger.Info("tunnel opened", "id", res.TunnelID, "url", res.PublicURL)

	return tunnel, nil
}

// assignedTCPPort returns the server-assigned public port for a TCP tunnel.
// The assigned port is only carried in publicURL ("tcp://domain:port"), so it
// is parsed from there; on any parse failure (or a zero port) the requested
// remotePort is returned. For non-TCP tunnels the requested value is returned
// unchanged (HTTP tunnels have no public port).
func assignedTCPPort(tunnelType proto.TunnelType, publicURL string, remotePort int) int {
	if tunnelType != proto.TunnelTypeTCP {
		return remotePort
	}
	u, err := url.Parse(publicURL)
	if err != nil {
		return remotePort
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p == 0 {
		return remotePort
	}
	return p
}

// CloseTunnel closes a tunnel.
func (c *Client) CloseTunnel(id string) error {
	if value, ok := c.tunnels.Load(id); ok {
		tunnel := value.(*Tunnel)
		activeID, first := tunnel.markClosed()
		if !first {
			return nil
		}
		id = activeID
	}
	return c.closeTunnelID(id)
}

func (c *Client) closeTunnelID(id string) error {
	m := c.currentMux()
	if m == nil {
		c.tunnels.Delete(id)
		return ErrNotConnected
	}

	closeReq := &proto.TunnelClose{TunnelID: id}
	// EncodeJSONPayload cannot fail for TunnelClose (only string field)
	frame, _ := proto.EncodeJSONPayload(proto.FrameTunnelClose, proto.ControlStreamID, closeReq)

	err := m.GetFrameWriter().Write(frame)
	c.tunnels.Delete(id)
	c.logger.Info("tunnel closed", "id", id)
	return err
}

// SessionID returns the current session ID.
func (c *Client) SessionID() string {
	c.connMu.RLock()
	defer c.connMu.RUnlock()
	return c.sessionID
}

// currentMux returns the active mux (nil before the first connection).
func (c *Client) currentMux() *mux.Mux {
	c.connMu.RLock()
	defer c.connMu.RUnlock()
	return c.mux
}

// IsConnected returns true if connected.
func (c *Client) IsConnected() bool {
	return c.connected.Load()
}

// FrameWriter returns the frame writer (for internal use).
func (c *Client) FrameWriter() *proto.FrameWriter {
	m := c.currentMux()
	if m == nil {
		return nil
	}
	return m.GetFrameWriter()
}

// FrameReader returns the frame reader (for internal use).
func (c *Client) FrameReader() *proto.FrameReader {
	m := c.currentMux()
	if m == nil {
		return nil
	}
	return m.GetFrameReader()
}

// heartbeatLoop sends periodic heartbeats using the given mux.
// The mux is captured at start to avoid racing with reconnectLoop replacing c.mux.
func (c *Client) heartbeatLoop(m *mux.Mux) {
	ticker := time.NewTicker(c.config.HeartbeatInterval)
	defer ticker.Stop()
	started := time.Now()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			if !c.connected.Load() {
				continue
			}

			// Dead-peer detection: a half-open TCP connection never errors,
			// so give up after three intervals without any heartbeat ack and
			// let the reconnect loop take over.
			lastAlive := started
			if hb := m.LastHeartbeat(); hb.After(lastAlive) {
				lastAlive = hb
			}
			if time.Since(lastAlive) > 3*c.config.HeartbeatInterval {
				c.logger.Warn("no heartbeat ack from server, closing connection")
				m.Close()
				continue
			}

			frame := &proto.Frame{
				Version:  proto.Version,
				Type:     proto.FrameHeartbeat,
				StreamID: 0,
				Payload:  proto.HeartbeatPayload(),
			}

			if err := m.GetFrameWriter().Write(frame); err != nil {
				c.logger.Warn("heartbeat failed", "error", err)
			}
		case <-m.Done():
			c.connMu.RLock()
			current := c.mux == m
			c.connMu.RUnlock()
			if current {
				c.connected.Store(false)
				if ga := m.GoAway(); ga != nil {
					c.logger.Warn("server closed the connection", "reason", ga.Reason, "message", ga.Message)
				} else {
					c.logger.Warn("connection lost")
				}
			}
			return
		}
	}
}

// reconnectLoop handles automatic reconnection.
func (c *Client) reconnectLoop() {
	interval := c.config.ReconnectInterval

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.mux.Done():
			if !c.config.Reconnect {
				return
			}

			c.connected.Store(false)

			// Ensure old mux and connection are fully closed before reconnecting.
			// This allows the old mux.Run() goroutine to exit cleanly.
			if c.mux != nil {
				c.mux.Close()
			}
			if c.conn != nil {
				c.conn.Close()
			}

			c.logger.Info("reconnecting", "interval", interval)

			timer := time.NewTimer(interval)
			select {
			case <-c.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			if err := c.connect(); err != nil {
				if errors.Is(err, ErrAuthFailed) {
					// Retrying cannot help: the token was revoked or changed.
					c.logger.Error("server rejected the token; giving up", "error", err)
					c.fail(err)
					return
				}
				c.logger.Warn("reconnect failed", "error", err)
				interval = interval * 2
				if interval > c.config.MaxReconnectInterval {
					interval = c.config.MaxReconnectInterval
				}
				continue
			}

			// Restart stream handler and heartbeat for new connection. They must
			// run before the tunnels are re-created: that can take many seconds
			// (refused ones are retried), and the tunnels that are already back
			// have visitors.
			reconnectedMux := c.mux
			c.wg.Add(2)
			go func() {
				defer c.wg.Done()
				c.handleStreams(reconnectedMux)
			}()
			go func() {
				defer c.wg.Done()
				c.heartbeatLoop(reconnectedMux)
			}()

			// Re-create tunnels from previous session
			c.recreateTunnels()

			interval = c.config.ReconnectInterval
			c.logger.Info("tunnel restored", "session", c.SessionID())
		}
	}
}

// tunnelRetryBase is the initial backoff between tunnel re-creation attempts.
var tunnelRetryBase = time.Second

// recreateTunnels re-creates all tunnels after a reconnect.
func (c *Client) recreateTunnels() {
	type tunnelSnapshot struct {
		key    string
		tunnel *Tunnel
	}
	var oldTunnels []tunnelSnapshot
	c.tunnels.Range(func(key, value any) bool {
		oldTunnels = append(oldTunnels, tunnelSnapshot{key: key.(string), tunnel: value.(*Tunnel)})
		return true
	})

	// Keep the old desired-tunnel entry registered while the request is in
	// flight. Tunnel.Close can then find and tombstone it; a stale response may
	// only replace it while holding the same tunnel ownership lock.
	m := c.currentMux()

	for _, snapshot := range oldTunnels {
		t := snapshot.tunnel
		if t.request == nil {
			c.tunnels.Delete(snapshot.key)
			continue
		}
		request := *t.request
		request.Reconnect = true
		// The server may still hold the previous session (and its subdomain or
		// port) for a moment, so retry with backoff before giving up.
		var newTunnel *Tunnel
		var err error
		expired, lost, closed := false, false, false
		for attempt, delay := 0, tunnelRetryBase; attempt < 5; attempt, delay = attempt+1, delay*2 {
			if t.isClosed() {
				closed = true
				break
			}
			// A time-limited tunnel keeps its ORIGINAL deadline across reconnects.
			// The remaining time is recomputed on every attempt (the retry sleeps
			// eat into it) and rounded DOWN, so no reconnect can extend the
			// deadline; once it has passed the tunnel is not revived.
			if !t.ExpiresAt.IsZero() {
				remaining := time.Until(t.ExpiresAt)
				if remaining < time.Second {
					expired = true
					break
				}
				request.TTLSeconds = int(remaining / time.Second)
			}
			if newTunnel, err = c.openTunnel(&request); err == nil {
				break
			}
			select {
			case <-m.Done():
				// The connection dropped again: retrying on a dead mux only burns
				// time. Leave it to the next reconnect.
				lost = true
			default:
			}
			if lost {
				break
			}
			if attempt == 4 {
				break // out of attempts: nothing left to wait for
			}
			c.logger.Warn("failed to re-create tunnel, will retry", "id", t.ID, "attempt", attempt+1, "error", err)
			select {
			case <-time.After(delay):
			case <-c.ctx.Done():
				return
			}
		}
		// The name or port the server picked is gone (someone else got it): a
		// tunnel the user never named is better off with a new one than without.
		if err != nil && !expired && !lost && !closed && !t.isClosed() && (t.autoSubdomain || t.autoPort) && errors.Is(err, ErrTunnelFailed) && strings.Contains(err.Error(), "taken") {
			newTunnel, expired, err = c.settleForNewName(t, &request)
		}
		if newTunnel != nil && err == nil && t.autoSubdomain {
			newTunnel.autoSubdomain = true // a pinned reconnect request does not set it itself
		}
		if expired {
			c.logger.Info("tunnel expired, not re-creating", "id", t.ID)
			c.tunnels.Delete(snapshot.key)
			continue
		}
		if closed || t.isClosed() {
			c.tunnels.Delete(snapshot.key)
			if newTunnel != nil && err == nil {
				_ = c.closeTunnelID(newTunnel.ID)
			}
			continue
		}
		if lost {
			c.logger.Warn("connection lost while re-creating tunnel, will retry on next reconnect", "id", t.ID, "error", err)
			continue
		}
		if err != nil {
			c.logger.Error("giving up re-creating tunnel for now, will retry on next reconnect", "id", t.ID, "error", err)
			continue
		}
		oldID := t.ID
		if !c.publishTunnelReplacement(snapshot.key, t, newTunnel) {
			continue
		}
		c.logger.Info("tunnel re-created", "old_id", oldID, "new_id", t.ID, "url", t.PublicURL)
	}
}

// settleForNewName asks again, without the name or port that is gone, for a
// tunnel the user never named. The retries took time, so the remaining life of
// a time-limited tunnel is recomputed first; expired reports that it ran out.
func (c *Client) settleForNewName(t *Tunnel, request *proto.TunnelRequest) (*Tunnel, bool, error) {
	if t.autoSubdomain {
		c.logger.Warn("previous subdomain is taken, asking for a new one", "id", t.ID, "subdomain", request.Subdomain)
		request.Subdomain = ""
	} else {
		c.logger.Warn("previous port is taken, asking for a new one", "id", t.ID, "port", request.RemotePort)
		request.RemotePort = 0
	}
	if !t.ExpiresAt.IsZero() {
		remaining := time.Until(t.ExpiresAt)
		if remaining < time.Second {
			return nil, true, nil
		}
		request.TTLSeconds = int(remaining / time.Second)
	}
	nt, err := c.openTunnel(request)
	return nt, false, err
}

func (c *Client) publishTunnelReplacement(oldKey string, current, replacement *Tunnel) bool {
	current.mu.Lock()
	if current.closed {
		current.mu.Unlock()
		c.tunnels.Delete(oldKey)
		_ = c.closeTunnelID(replacement.ID)
		return false
	}

	oldID := current.ID
	originalExpiry := current.ExpiresAt
	autoSubdomain := current.autoSubdomain
	current.ID = replacement.ID
	current.Type = replacement.Type
	current.PublicURL = replacement.PublicURL
	current.LocalAddr = replacement.LocalAddr
	current.Subdomain = replacement.Subdomain
	current.Port = replacement.Port
	current.request = replacement.request
	current.autoSubdomain = autoSubdomain || replacement.autoSubdomain
	current.autoPort = current.autoPort || replacement.autoPort
	if originalExpiry.IsZero() {
		current.ExpiresAt = replacement.ExpiresAt
	} else {
		current.ExpiresAt = originalExpiry
	}
	c.tunnels.Delete(oldKey)
	if oldID != oldKey {
		c.tunnels.Delete(oldID)
	}
	// openTunnel temporarily registered the response object. Replace it with
	// the stable handle originally returned to the caller, in one step: visitors
	// may already be looking the new ID up.
	c.tunnels.Store(current.ID, current)
	current.mu.Unlock()
	return true
}

// HTTPOption is an option for HTTP tunnels.
type HTTPOption func(*proto.TunnelRequest)

// TCPOption is an option for TCP tunnels.
type TCPOption = HTTPOption

// WithTTL makes the server close the tunnel automatically after d (rounded up
// to whole seconds). It works for both HTTP and TCP tunnels.
func WithTTL(d time.Duration) HTTPOption {
	return func(req *proto.TunnelRequest) {
		if d < 0 {
			req.TTLSeconds = -1 // rejected by the server; never "no limit"
			return
		}
		req.TTLSeconds = int((d + time.Second - 1) / time.Second)
	}
}

// WithSubdomain sets the subdomain.
func WithSubdomain(subdomain string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.Subdomain = subdomain
	}
}

// WithCustomDomain also serves the tunnel on a domain you own (e.g.
// app.example.com). The server verifies ownership through a DNS TXT record and
// reports the exact record to create when it is missing.
func WithCustomDomain(domain string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.CustomDomain = domain
	}
}

// WithInspect enables traffic inspection.
func WithInspect() HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.Inspect = true
	}
}

// WithAuth sets tunnel authentication.
func WithAuth(username, password string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.Auth = &proto.TunnelAuth{
			Type:     "basic",
			Username: username,
			Password: password,
		}
	}
}

// WithHeaders sets custom headers.
func WithHeaders(headers map[string]string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.Headers = maps.Clone(headers)
	}
}

// WithAllowedIPs sets the IP whitelist for the tunnel.
// Only requests from these IPs will be allowed. Supports CIDR notation.
func WithAllowedIPs(ips []string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.AllowedIPs = slices.Clone(ips)
	}
}

// WithPIN sets PIN protection for the tunnel.
// Visitors must enter the PIN to access the tunnel.
func WithPIN(pin string) HTTPOption {
	return func(req *proto.TunnelRequest) {
		req.PIN = pin
	}
}

// Close closes the tunnel.
func (t *Tunnel) Close() error {
	id, first := t.markClosed()
	if !first {
		return nil
	}
	return t.client.closeTunnelID(id)
}

func (t *Tunnel) markClosed() (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return t.ID, false
	}
	t.closed = true
	return t.ID, true
}

func (t *Tunnel) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// handleStreams accepts incoming streams from the given mux and dispatches them.
// The mux is passed explicitly to avoid a race where reconnectLoop replaces c.mux
// while a previous handleStreams goroutine is still running on the old mux.
func (c *Client) handleStreams(m *mux.Mux) {
	for {
		stream, err := m.AcceptStream()
		if err != nil {
			return
		}
		c.handlerWG.Add(1)
		go func() {
			defer c.handlerWG.Done()
			defer func() {
				if r := recover(); r != nil {
					c.logger.Error("panic in stream handler", "error", r)
				}
			}()
			c.handleStream(stream)
		}()
	}
}

// handleStream routes a stream based on its protocol.
func (c *Client) handleStream(stream *mux.Stream) {
	defer stream.Close()
	protocol := stream.Protocol()

	switch protocol {
	case "http":
		c.handleHTTPStream(stream)
	case "tcp":
		c.handleTCPStream(stream)
	default:
		_ = stream.Reset()
	}
}

// handleHTTPStream handles an incoming HTTP stream by proxying to the local service.
func (c *Client) handleHTTPStream(stream *mux.Stream) {
	// Find the tunnel for this stream
	tunnel := c.findTunnelForStream(stream)
	if tunnel == nil {
		_ = stream.Reset()
		return
	}

	// Read HTTP request from stream
	reader := bufio.NewReader(stream)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}

	// WebSocket upgrades cannot pass through http.Client/resp.Write: a 101
	// Switching Protocols response carries a live bidirectional body that
	// blocks the response writer forever, so the visitor's handshake never
	// completes. Relay them as a raw pipe instead.
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		c.handleUpgradeStream(stream, reader, req, tunnel)
		return
	}

	// Forward to local service
	var rec *recorder
	if c.config.OnExchange != nil {
		rec = c.beginExchange(tunnel, req)
	}
	keepNoUserAgent(req)
	// End the local request when the visitor goes away, also while neither side
	// has anything to send (a quiet event stream, a long poll).
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	stream.OnReset(cancel)
	req = req.WithContext(ctx)
	req.URL.Scheme = "http"
	req.URL.Host = tunnel.LocalAddr
	req.RequestURI = ""

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if rec != nil {
			if !stream.IsClosed() { // else the visitor left before the answer
				rec.unanswered(err)
			}
			defer rec.finish()
		}
		// The local app did not answer. The port is deliberately not shown:
		// the visitor is on the public internet.
		_, _ = stream.Write(localUnreachableResponse(strings.Contains(req.Header.Get("Accept"), "text/html") && req.Method != http.MethodHead))
		return
	}
	defer resp.Body.Close()

	if rec != nil {
		rec.wrapResponse(resp)
		defer func() {
			if !stream.IsClosed() {
				rec.bodyFailed()
			}
			rec.finish()
		}()
	}

	// Keep a shared map so trailers discovered while reading the body are
	// visible to the response writer after it has sent the headers.
	if resp.Trailer == nil && len(resp.TransferEncoding) > 0 {
		resp.Trailer = make(http.Header)
	}

	// Write response back through stream
	_ = resp.Write(stream)
}

// keepNoUserAgent stops the Go HTTP stack from inventing a User-Agent for a
// visitor request that had none: an explicitly empty value is not sent.
func keepNoUserAgent(req *http.Request) {
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""}
	}
}

// handleUpgradeStream relays a WebSocket upgrade as a raw bidirectional pipe:
// the upgrade request is written verbatim to the local service and both
// directions are copied with per-direction closes, so the 101 handshake,
// frames, and EOF all propagate (mirrors the server-side proxyTCPConnection
// relay and handleTCPStream).
func (c *Client) handleUpgradeStream(stream *mux.Stream, reader *bufio.Reader, req *http.Request, tunnel *Tunnel) {
	start := time.Now()
	hdr := req.Header.Clone()
	path, host := req.URL.RequestURI(), req.Host
	keepNoUserAgent(req)
	localConn, err := net.DialTimeout("tcp", tunnel.LocalAddr, 10*time.Second)
	if err != nil {
		c.emitStream(tunnel, "websocket", start, 0, 0, req.Method, path, host, hdr, err.Error())
		stream.Close()
		return
	}
	defer localConn.Close()

	if err := req.Write(localConn); err != nil {
		c.emitStream(tunnel, "websocket", start, 0, 0, req.Method, path, host, hdr, err.Error())
		stream.Close()
		return
	}

	// The reader that parsed the request may already hold the visitor's first
	// bytes (sent right behind the handshake); they are no longer on the stream.
	var pre int64
	if n := reader.Buffered(); n > 0 {
		buffered, _ := reader.Peek(n)
		w, err := localConn.Write(buffered)
		if err != nil {
			c.emitStream(tunnel, "websocket", start, int64(w), 0, req.Method, path, host, hdr, err.Error())
			stream.Close()
			return
		}
		pre = int64(w)
	}

	var wg sync.WaitGroup
	var in, out int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		var copyErr error
		in, copyErr = io.Copy(localConn, stream)
		in += pre
		if copyErr != nil {
			localConn.Close()
		} else if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		out, _ = io.Copy(stream, localConn)
		stream.Close()
	}()
	wg.Wait()
	c.emitStream(tunnel, "websocket", start, in, out, req.Method, path, host, hdr, "")
}

// handleTCPStream handles an incoming TCP stream by proxying to the local service.
func (c *Client) handleTCPStream(stream *mux.Stream) {
	tunnel := c.findTunnelForStream(stream)
	if tunnel == nil {
		_ = stream.Reset()
		return
	}

	// Dial local service
	start := time.Now()
	localConn, err := net.DialTimeout("tcp", tunnel.LocalAddr, 10*time.Second)
	if err != nil {
		c.emitStream(tunnel, "tcp", start, 0, 0, "", "", "", nil, err.Error())
		stream.Close()
		return
	}
	defer localConn.Close()

	// Bidirectional copy
	var wg sync.WaitGroup
	var in, out int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, err := io.Copy(localConn, stream)
		in = n
		if err != nil {
			// A reset or lost mux is an abort, not a normal half-close. Close the
			// whole local socket so the opposite copy cannot remain blocked forever.
			localConn.Close()
			return
		}
		// Remote finished sending: propagate EOF to the local service.
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		out, _ = io.Copy(stream, localConn)
		// Local service finished: half-close so the visitor sees EOF.
		stream.Close()
	}()
	wg.Wait()
	c.emitStream(tunnel, "tcp", start, in, out, "", "", "", nil, "")
}

// findTunnelForStream finds the tunnel associated with a stream.
func (c *Client) findTunnelForStream(stream *mux.Stream) *Tunnel {
	tunnelID := stream.TunnelID()
	opening := c.opening.Load() // before the lookup, so no tunnel is missed in between
	v, ok := c.tunnels.Load(tunnelID)
	if !ok && opening != nil {
		// The server routes visitors to a tunnel before its response reaches us.
		<-*opening
		v, ok = c.tunnels.Load(tunnelID)
	}
	if !ok {
		return nil
	}
	return v.(*Tunnel)
}

const unreachableText = "Local service unreachable: the tunnel is up, but nothing answered on the local port."

const unreachableHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>502 Bad Gateway - WireRift</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}.card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:40px;max-width:480px;width:90%}.code{font-size:14px;color:#818cf8;font-weight:600;margin-bottom:8px}h1{font-size:22px;margin-bottom:12px;color:#fff}p{color:#94a3b8;font-size:15px;line-height:1.5}.brand{margin-top:24px;font-size:12px;color:#64748b}</style></head>
<body><div class="card"><div class="code">502 Bad Gateway</div><h1>The local app is not responding</h1>
<p>The tunnel is working, but nothing answered on the local port. Start your app (or check that it listens on the port you exposed), then refresh this page.</p>
<div class="brand">WireRift</div></div></body></html>`

// localUnreachableResponse builds the raw HTTP 502 sent through the tunnel when
// the local service cannot be reached.
func localUnreachableResponse(html bool) []byte {
	body, ctype := unreachableText+"\n", "text/plain; charset=utf-8"
	if html {
		body, ctype = unreachableHTML, "text/html; charset=utf-8"
	}
	return []byte("HTTP/1.1 502 Bad Gateway\r\n" +
		"Content-Type: " + ctype + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Cache-Control: no-store\r\n" +
		"X-WireRift-Error: local-service-unreachable\r\n\r\n" + body)
}
