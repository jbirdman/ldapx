package ldapx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

var (
	errPoolClosed  = errors.New("connection pool is closed")
	errPoolTimeout = errors.New("timed out waiting for LDAP connection")
)

type connectionPool interface {
	Get(timeout time.Duration) (*ldap.Conn, error)
	Put(conn *ldap.Conn)
	Close(conn *ldap.Conn)
	Release()
}

type poolConfig struct {
	InitialCap       int
	MaxIdle          int
	MaxCap           int
	IdleTimeout      time.Duration
	OperationTimeout time.Duration
	Factory          func(timeout time.Duration) (*ldap.Conn, error)
	Close            func(*ldap.Conn) error
	Ping             func(*ldap.Conn) error
}

type idleConnection struct {
	conn  *ldap.Conn
	since time.Time
}

type ldapPool struct {
	mu               sync.Mutex
	closed           bool
	done             chan struct{}
	idle             chan idleConnection
	slots            chan struct{}
	idleTimeout      time.Duration
	operationTimeout time.Duration
	factory          func(time.Duration) (*ldap.Conn, error)
	closeFn          func(*ldap.Conn) error
	pingFn           func(*ldap.Conn) error
	reaperDone       chan struct{}
}

func newLDAPPool(cfg poolConfig) (*ldapPool, error) {
	if cfg.InitialCap < 0 || cfg.MaxIdle < 0 || cfg.MaxCap <= 0 ||
		cfg.InitialCap > cfg.MaxIdle || cfg.MaxIdle > cfg.MaxCap {
		return nil, errors.New("invalid pool capacity settings")
	}
	if cfg.Factory == nil || cfg.Close == nil {
		return nil, errors.New("invalid pool callbacks")
	}

	p := &ldapPool{
		done:             make(chan struct{}),
		idle:             make(chan idleConnection, cfg.MaxIdle),
		slots:            make(chan struct{}, cfg.MaxCap),
		idleTimeout:      cfg.IdleTimeout,
		operationTimeout: cfg.OperationTimeout,
		factory:          cfg.Factory,
		closeFn:          cfg.Close,
		pingFn:           cfg.Ping,
	}

	for i := 0; i < cfg.InitialCap; i++ {
		conn, err := cfg.Factory(time.Duration(0))
		if err != nil {
			p.Release()
			return nil, fmt.Errorf("factory is not able to fill the pool: %w", err)
		}
		if p.operationTimeout > 0 {
			conn.SetTimeout(p.operationTimeout)
		}
		p.slots <- struct{}{}
		p.idle <- idleConnection{conn: conn, since: time.Now()}
	}
	if cfg.IdleTimeout > 0 {
		p.reaperDone = make(chan struct{})
		go func() {
			defer close(p.reaperDone)
			p.reapIdle()
		}()
	}

	return p, nil
}

func (p *ldapPool) reapIdle() {
	interval := p.idleTimeout / 2
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			p.reapIdleOnce()
		}
	}
}

func (p *ldapPool) reapIdleOnce() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}

	var keep []idleConnection
	var expired []*ldap.Conn
	for {
		select {
		case entry := <-p.idle:
			if p.idleTimeout > 0 && time.Since(entry.since) > p.idleTimeout {
				expired = append(expired, entry.conn)
			} else {
				keep = append(keep, entry)
			}
		default:
			for _, entry := range keep {
				p.idle <- entry
			}
			p.mu.Unlock()
			for _, conn := range expired {
				p.closeAndRelease(conn)
			}
			return
		}
	}
}

func (p *ldapPool) Get(timeout time.Duration) (*ldap.Conn, error) {
	deadline := time.Now().Add(timeout)
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var slotToken bool
	defer func() {
		if slotToken {
			<-p.slots
		}
	}()

	for {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return nil, errPoolClosed
		}

		select {
		case entry := <-p.idle:
			if p.isClosed() {
				p.closeAndRelease(entry.conn)
				return nil, errPoolClosed
			}
			if time.Until(deadline) <= 0 {
				p.putIdle(entry)
				return nil, errPoolTimeout
			}
			if !p.validIdle(entry, deadline) {
				p.closeAndRelease(entry.conn)
				continue
			}
			return entry.conn, nil
		default:
		}

		select {
		case entry := <-p.idle:
			if p.isClosed() {
				p.closeAndRelease(entry.conn)
				return nil, errPoolClosed
			}
			if time.Until(deadline) <= 0 {
				p.putIdle(entry)
				return nil, errPoolTimeout
			}
			if !p.validIdle(entry, deadline) {
				p.closeAndRelease(entry.conn)
				continue
			}
			return entry.conn, nil
		case p.slots <- struct{}{}:
			slotToken = true
			if p.isClosed() {
				return nil, errPoolClosed
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, errPoolTimeout
			}
			conn, err := p.factory(remaining)
			if err != nil {
				if isTimeoutError(err) || time.Until(deadline) <= 0 {
					return nil, errPoolTimeout
				}
				return nil, err
			}
			if p.isClosed() {
				_ = p.closeFn(conn)
				return nil, errPoolClosed
			}
			if time.Until(deadline) <= 0 {
				_ = p.closeFn(conn)
				return nil, errPoolTimeout
			}
			if p.operationTimeout > 0 {
				conn.SetTimeout(p.operationTimeout)
			}
			slotToken = false
			return conn, nil
		case <-p.done:
			return nil, errPoolClosed
		case <-timer.C:
			return nil, errPoolTimeout
		}
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) && ldapErr.Err != nil && ldapErr.Err != err {
		return isTimeoutError(ldapErr.Err)
	}
	return false
}

func (p *ldapPool) Put(conn *ldap.Conn) {
	if conn == nil {
		return
	}
	p.putIdle(idleConnection{conn: conn, since: time.Now()})
}

func (p *ldapPool) putIdle(entry idleConnection) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.closeAndRelease(entry.conn)
		return
	}
	select {
	case p.idle <- entry:
		p.mu.Unlock()
	default:
		p.mu.Unlock()
		p.closeAndRelease(entry.conn)
	}
}

func (p *ldapPool) Close(conn *ldap.Conn) {
	if conn == nil {
		return
	}
	p.closeAndRelease(conn)
}

func (p *ldapPool) Release() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.done)
	p.mu.Unlock()

	for {
		select {
		case entry := <-p.idle:
			p.closeAndRelease(entry.conn)
		default:
			if p.reaperDone != nil {
				<-p.reaperDone
			}
			return
		}
	}
}

func (p *ldapPool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *ldapPool) validIdle(entry idleConnection, deadline time.Time) bool {
	if p.idleTimeout > 0 && time.Since(entry.since) > p.idleTimeout {
		return false
	}
	if p.pingFn != nil {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		entry.conn.SetTimeout(remaining)
		err := p.pingFn(entry.conn)
		entry.conn.SetTimeout(p.operationTimeout)
		if err != nil || time.Until(deadline) <= 0 {
			return false
		}
	}
	return true
}

func (p *ldapPool) closeAndRelease(conn *ldap.Conn) {
	_ = p.closeFn(conn)
	select {
	case <-p.slots:
	default:
	}
}
