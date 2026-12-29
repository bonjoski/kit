package uds

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxConns caps concurrent UDS connections handled by Server.
	DefaultMaxConns = 64
	// DefaultFrameTimeout bounds per-frame read/write deadlines on UDS connections.
	DefaultFrameTimeout = 10 * time.Second
	// DefaultMaxFrameBytes caps a single UDS line frame (1 MiB).
	DefaultMaxFrameBytes = 1 << 20
)

var (
	// ErrFrameTooLarge indicates a UDS frame exceeded maxBytes.
	ErrFrameTooLarge = errors.New("uds: frame exceeds maximum byte limit")
	// ErrOverloaded indicates all connection semaphore slots are occupied.
	ErrOverloaded = errors.New("uds: max concurrent connections reached")
)

// ConnHandler handles an authenticated UDS connection.
type ConnHandler func(ctx context.Context, conn net.Conn, cred *PeerCred)

// ServerConfig configures a connection-capped, peer-authenticated UDS Server.
type ServerConfig struct {
	// MaxConns bounds simultaneous active connections (default DefaultMaxConns).
	MaxConns int
	// FrameTimeout sets the initial per-frame deadline on accepted connections (default DefaultFrameTimeout).
	FrameTimeout time.Duration
	// SkipPeerCheck disables default kernel peer UID verification (default false, fail-closed).
	SkipPeerCheck bool
	// Handler processes each accepted connection.
	Handler ConnHandler
}

// Server serves a hardened UDS Listener with a bounded connection semaphore,
// kernel peer credential verification, per-frame deadline defaults, and graceful shutdown.
type Server struct {
	maxConns      int
	frameTimeout  time.Duration
	skipPeerCheck bool
	handler       ConnHandler

	sem      chan struct{}
	draining atomic.Bool
	wg       sync.WaitGroup
}

// NewServer constructs a validated UDS Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Handler == nil {
		return nil, errors.New("uds: connection handler is required")
	}
	if cfg.MaxConns < 0 {
		return nil, fmt.Errorf("uds: MaxConns must be non-negative, got %d", cfg.MaxConns)
	}
	if cfg.FrameTimeout < 0 {
		return nil, fmt.Errorf("uds: FrameTimeout must be non-negative, got %v", cfg.FrameTimeout)
	}
	mc := cfg.MaxConns
	if mc == 0 {
		mc = DefaultMaxConns
	}
	ft := cfg.FrameTimeout
	if ft == 0 {
		ft = DefaultFrameTimeout
	}
	return &Server{
		maxConns:      mc,
		frameTimeout:  ft,
		skipPeerCheck: cfg.SkipPeerCheck,
		handler:       cfg.Handler,
		sem:           make(chan struct{}, mc),
	}, nil
}

// Serve accepts connections from ln until ctx cancels or ln closes.
// Active connection goroutines are tracked by sync.WaitGroup and bounded by MaxConns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ctx == nil {
		return errors.New("uds: nil context")
	}
	if ln == nil {
		return errors.New("uds: nil listener")
	}

	stopClose := context.AfterFunc(ctx, func() {
		s.draining.Store(true)
		_ = ln.Close()
	})
	defer stopClose()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.wg.Wait()
			if s.draining.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("uds: accept: %w", err)
		}

		// Non-blocking semaphore acquisition prevents accept-loop exhaustion / slowloris pin.
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer func() { _ = c.Close() }()

			var cred *PeerCred
			if !s.skipPeerCheck {
				var pErr error
				cred, pErr = GetPeerCred(c)
				if pErr != nil || RequireSameUID(cred) != nil {
					return
				}
			}

			_ = c.SetDeadline(time.Now().Add(s.frameTimeout))
			s.handler(ctx, c, cred)
		}(conn)
	}
}

// ReadFrameLine refreshes conn's read deadline and reads one newline-delimited frame
// capped at maxBytes (defaulting to DefaultMaxFrameBytes if <= 0).
func ReadFrameLine(conn net.Conn, br *bufio.Reader, timeout time.Duration, maxBytes int) ([]byte, error) {
	if conn == nil {
		return nil, errors.New("uds: nil connection")
	}
	if timeout <= 0 {
		timeout = DefaultFrameTimeout
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFrameBytes
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("uds: set read deadline: %w", err)
	}
	if br == nil {
		br = bufio.NewReaderSize(conn, min(64<<10, maxBytes+1))
	}

	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return nil, ErrFrameTooLarge
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

// WriteFrameLine refreshes conn's write deadline and writes data terminated by '\n'.
func WriteFrameLine(conn net.Conn, timeout time.Duration, data []byte) error {
	if conn == nil {
		return errors.New("uds: nil connection")
	}
	if timeout <= 0 {
		timeout = DefaultFrameTimeout
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("uds: set write deadline: %w", err)
	}
	out := make([]byte, len(data)+1)
	copy(out, data)
	out[len(data)] = '\n'
	_, err := conn.Write(out)
	return err
}
