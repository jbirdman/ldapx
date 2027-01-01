package ldapx

import (
	"errors"
	"fmt"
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
	InitialCap  int
	MaxIdle     int
	MaxCap      int
	IdleTimeout time.Duration
	Factory     func() (*ldap.Conn, error)
	Close       func(*ldap.Conn) error
	Ping        func(*ldap.Conn) error
}

type idleConnection struct {
	conn  *ldap.Conn
	since time.Time
}

type ldapPool struct {
	mu          sync.Mutex
	closed      bool
	done        chan struct{}
	idle        chan idleConnection
	slots       chan struct{}
	idleTimeout time.Duration
	factory     func() (*ldap.Conn, error)
	closeFn     func(*ldap.Conn) error
	pingFn      func(*ldap.Conn) error
}

func newLDAPPool(cfg poolConfig) (*ldapPool, error) {
	if cfg.InitialCap < 0 || cfg.MaxIdle < 0 || cfg.MaxCap < 0 ||
		cfg.InitialCap > cfg.MaxIdle || cfg.MaxIdle > cfg.MaxCap {
		return nil, errors.New("invalid pool capacity settings")
	}
	if cfg.Factory == nil || cfg.Close == nil {
		return nil, errors.New("invalid pool callbacks")
	}

	p := &ldapPool{
		done:        make(chan struct{}),
		idle:        make(chan idleConnection, cfg.MaxIdle),
		slots:       make(chan struct{}, cfg.MaxCap),
		idleTimeout: cfg.IdleTimeout,
		factory:     cfg.Factory,
		closeFn:     cfg.Close,
		pingFn:      cfg.Ping,
	}

	for i := 0; i < cfg.InitialCap; i++ {
		conn, err := cfg.Factory()
		if err != nil {
			p.Release()
			return nil, fmt.Errorf("factory is not able to fill the pool: %w", err)
		}
		p.slots <- struct{}{}
		p.idle <- idleConnection{conn: conn, since: time.Now()}
	}

	return p, nil
}

func (p *ldapPool) Get(timeout time.Duration) (*ldap.Conn, error) {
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
			if !p.validIdle(entry) {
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
			if !p.validIdle(entry) {
				p.closeAndRelease(entry.conn)
				continue
			}
			return entry.conn, nil
		case p.slots <- struct{}{}:
			slotToken = true
			if p.isClosed() {
				return nil, errPoolClosed
			}
			conn, err := p.factory()
			if err != nil {
				return nil, err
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

func (p *ldapPool) Put(conn *ldap.Conn) {
	if conn == nil {
		return
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.closeAndRelease(conn)
		return
	}
	select {
	case p.idle <- idleConnection{conn: conn, since: time.Now()}:
		p.mu.Unlock()
	default:
		p.mu.Unlock()
		p.closeAndRelease(conn)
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
			return
		}
	}
}

func (p *ldapPool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *ldapPool) validIdle(entry idleConnection) bool {
	if p.idleTimeout > 0 && time.Since(entry.since) > p.idleTimeout {
		return false
	}
	if p.pingFn != nil {
		if err := p.pingFn(entry.conn); err != nil {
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
