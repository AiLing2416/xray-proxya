package gracefulreload

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
	"xray-proxya/internal/config"
)

const (
	ActionReload = "reload"
	ActionStatus = "status"
)

// ReloadRequest is sent over the local root-only Unix domain control socket
// from `xray-proxya apply` to the running `xray-proxya run` supervisor.
type ReloadRequest struct {
	Action       string `json:"action"`
	DrainSeconds int    `json:"drain_seconds"`
}

// ReloadResponse is returned by the running `xray-proxya run` supervisor.
type ReloadResponse struct {
	OK               bool   `json:"ok"`
	Error            string `json:"error,omitempty"`
	ActiveBasePort   int    `json:"active_base_port,omitempty"`
	ActivePorts      []int  `json:"active_ports,omitempty"`
	ActivePID        int    `json:"active_pid,omitempty"`
	DrainingBasePort int    `json:"draining_base_port,omitempty"`
	DrainingPorts    []int  `json:"draining_ports,omitempty"`
	DrainingPID      int    `json:"draining_pid,omitempty"`
}

// DialError indicates that the control socket could not be reached before any
// mutation was attempted on the running Xray process.
type DialError struct {
	Err error
}

func (e *DialError) Error() string {
	return fmt.Sprintf("connect to graceful reload control socket: %v", e.Err)
}

func (e *DialError) Unwrap() error {
	return e.Err
}

// IsDialError reports whether err was caused by failing to dial the control socket.
func IsDialError(err error) bool {
	var de *DialError
	return errors.As(err, &de)
}

// ControlSocketPath returns the Unix domain socket path inside the active config
// directory (accessible under systemd PrivateTmp=yes, ProtectSystem=strict,
// ReadWritePaths=configDir, OpenRC, Procd, and SELinux xray_proxya_config_t).
func ControlSocketPath() string {
	return filepath.Join(config.GetConfigDir(), "reload.sock")
}

// ControlServer serves ReloadRequest messages over a local Unix domain socket.
type ControlServer struct {
	sockPath string
	ln       net.Listener
	closeMu  sync.Mutex
	closed   bool
}

// StartControlServer binds a 0600 Unix domain socket at sockPath and serves
// requests using handler until Close is called.
func StartControlServer(sockPath string, handler func(ReloadRequest) ReloadResponse) (*ControlServer, error) {
	if sockPath == "" {
		return nil, fmt.Errorf("control socket path cannot be empty")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0700); err != nil {
		return nil, fmt.Errorf("create control socket directory: %w", err)
	}
	// Remove stale socket left behind by an abrupt crash.
	if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove stale control socket %s: %w", sockPath, err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod control socket %s: %w", sockPath, err)
	}

	srv := &ControlServer{
		sockPath: sockPath,
		ln:       ln,
	}
	go srv.acceptLoop(handler)
	return srv, nil
}

func (s *ControlServer) acceptLoop(handler func(ReloadRequest) ReloadResponse) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed {
				return
			}
			continue
		}
		go s.handleConn(conn, handler)
	}
}

func (s *ControlServer) handleConn(conn net.Conn, handler func(ReloadRequest) ReloadResponse) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	var req ReloadRequest
	dec := json.NewDecoder(io.LimitReader(conn, 64*1024))
	if err := dec.Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(ReloadResponse{
			OK:    false,
			Error: fmt.Sprintf("decode reload request: %v", err),
		})
		return
	}
	resp := handler(req)
	_ = json.NewEncoder(conn).Encode(resp)
}

// Close stops the control server and removes its socket file.
func (s *ControlServer) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	err := s.ln.Close()
	_ = os.Remove(s.sockPath)
	return err
}

// SendReload sends a graceful reload request to the running supervisor over sockPath.
func SendReload(sockPath string, drainSeconds int, timeout time.Duration) (*ReloadResponse, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.Dial("unix", sockPath)
	if err != nil {
		return nil, &DialError{Err: err}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := ReloadRequest{
		Action:       ActionReload,
		DrainSeconds: drainSeconds,
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, fmt.Errorf("send reload request: %w", err)
	}
	var resp ReloadResponse
	if err := json.NewDecoder(io.LimitReader(conn, 64*1024)).Decode(&resp); err != nil {
		return nil, fmt.Errorf("read reload response: %w", err)
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "unknown graceful reload error"
		}
		return &resp, errors.New(msg)
	}
	return &resp, nil
}
