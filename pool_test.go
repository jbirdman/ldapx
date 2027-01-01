package ldapx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLDAPPoolReusesIdleConnection(t *testing.T) {
	created := 0
	closed := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 2,
		MaxCap:  2,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Same(t, first, second)
	assert.Equal(t, 1, created)

	p.Put(second)
	p.Release()
	assert.Equal(t, 1, closed)
}

func TestLDAPPoolClosesOverflowIdleConnections(t *testing.T) {
	created := 0
	closed := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  2,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Equal(t, 2, created)

	p.Put(first)
	p.Put(second)
	assert.Equal(t, 1, closed)

	reused, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Same(t, first, reused)

	createdConn, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.NotSame(t, reused, createdConn)
	assert.Equal(t, 3, created)
}

func TestLDAPPoolMaxCapTimeout(t *testing.T) {
	created := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)

	_, err = p.Get(50 * time.Millisecond)
	assert.ErrorIs(t, err, errPoolTimeout)

	p.Put(first)
	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Same(t, first, second)
	assert.Equal(t, 1, created)
}

func TestLDAPPoolDisposesFailedPing(t *testing.T) {
	created := 0
	closed := 0
	pingErr := errors.New("ping failed")
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 2,
		MaxCap:  2,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
		Ping: func(*ldap.Conn) error {
			return pingErr
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	assert.Equal(t, 2, created)
	assert.Equal(t, 1, closed)
}

func TestLDAPPoolIdleTimeout(t *testing.T) {
	created := 0
	var closed atomic.Int64
	p, err := newLDAPPool(poolConfig{
		MaxIdle:     1,
		MaxCap:      2,
		IdleTimeout: 5 * time.Millisecond,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed.Add(1)
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)
	time.Sleep(20 * time.Millisecond)

	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	assert.Equal(t, 2, created)
	assert.Equal(t, int64(1), closed.Load())
}

func TestLDAPPoolRelease(t *testing.T) {
	created := 0
	closed := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 2,
		MaxCap:  2,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
	})
	require.NoError(t, err)

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Equal(t, 2, created)

	p.Put(first)
	p.Release()
	assert.Equal(t, 1, closed)

	p.Put(second)
	assert.Equal(t, 2, closed)

	_, err = p.Get(time.Second)
	assert.ErrorIs(t, err, errPoolClosed)

	p.Release()
	assert.Equal(t, 2, closed)
}

func TestLDAPPoolOperationTimeout(t *testing.T) {
	ldapConn := newLDAPTestClient(t)
	p, err := newLDAPPool(poolConfig{
		MaxIdle:          1,
		MaxCap:           1,
		OperationTimeout: 30 * time.Millisecond,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			return ldapConn, nil
		},
		Close: func(conn *ldap.Conn) error {
			return conn.Close()
		},
		Ping: func(*ldap.Conn) error {
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	conn, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(conn)
	conn, err = p.Get(time.Second)
	require.NoError(t, err)

	start := time.Now()
	_, err = conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.DerefAlways, 0, 0, false, "(objectclass=*)", nil, nil))
	elapsed := time.Since(start)
	p.Close(conn)

	require.Error(t, err)
	assert.GreaterOrEqual(t, elapsed, 20*time.Millisecond)
	assert.Less(t, elapsed, time.Second)
}

func TestIsTimeoutErrorWrappedLDAPError(t *testing.T) {
	inner := fmt.Errorf("wrapped: %w", context.DeadlineExceeded)
	ldapErr := &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: inner}
	wrapped := fmt.Errorf("outer: %w", ldapErr)

	assert.True(t, isTimeoutError(wrapped))
	assert.False(t, isTimeoutError(errors.New("other")))
}

func TestLDAPPoolInvalidMaxCap(t *testing.T) {
	_, err := newLDAPPool(poolConfig{
		MaxIdle: 0,
		MaxCap:  0,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			return nil
		},
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid pool capacity settings")
}

func TestLDAPPoolFactoryTimeout(t *testing.T) {
	var receivedTimeout time.Duration
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(timeout time.Duration) (*ldap.Conn, error) {
			receivedTimeout = timeout
			return nil, context.DeadlineExceeded
		},
		Close: func(*ldap.Conn) error {
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	_, err = p.Get(50 * time.Millisecond)

	assert.ErrorIs(t, err, errPoolTimeout)
	assert.Greater(t, receivedTimeout, time.Duration(0))
}

func TestLDAPPoolSlowPingTimesOut(t *testing.T) {
	closed := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
		Ping: func(*ldap.Conn) error {
			time.Sleep(80 * time.Millisecond)
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	_, err = p.Get(30 * time.Millisecond)

	assert.ErrorIs(t, err, errPoolTimeout)
	assert.Equal(t, 1, closed)
}

func TestLDAPPoolReaperClosesExpiredIdle(t *testing.T) {
	closed := make(chan struct{}, 1)
	created := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle:     1,
		MaxCap:      1,
		IdleTimeout: 15 * time.Millisecond,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			select {
			case closed <- struct{}{}:
			default:
			}
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("reaper did not close expired idle connection")
	}

	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	assert.Equal(t, 2, created)
}

func TestLDAPPoolGetClosedIfReleasedDuringFactory(t *testing.T) {
	started := make(chan struct{})
	releaseFactory := make(chan struct{})
	closed := make(chan struct{}, 1)
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			close(started)
			<-releaseFactory
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			select {
			case closed <- struct{}{}:
			default:
			}
			return nil
		},
	})
	require.NoError(t, err)

	result := make(chan error, 1)
	go func() {
		_, err := p.Get(time.Second)
		result <- err
	}()

	<-started
	p.Release()
	close(releaseFactory)

	err = <-result
	assert.ErrorIs(t, err, errPoolClosed)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("connection created during release was not closed")
	}
}

func TestLDAPPoolTimeoutRetainsIdleConnection(t *testing.T) {
	created := 0
	closed := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed++
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	_, err = p.Get(0)
	assert.ErrorIs(t, err, errPoolTimeout)
	assert.Equal(t, 0, closed)

	second, err := p.Get(time.Second)
	require.NoError(t, err)
	assert.Same(t, first, second)
	assert.Equal(t, 1, created)
	assert.Equal(t, 0, closed)
}

func TestLDAPPoolTimeoutPreservesIdleTimestamp(t *testing.T) {
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	first, err := p.Get(time.Second)
	require.NoError(t, err)
	p.Put(first)

	entry := <-p.idle
	entry.since = entry.since.Add(-time.Hour)
	p.idle <- entry

	_, err = p.Get(0)
	assert.ErrorIs(t, err, errPoolTimeout)

	requeued := <-p.idle
	assert.Same(t, first, requeued.conn)
	assert.Equal(t, entry.since, requeued.since)
}

func TestLDAPPoolConcurrentAccess(t *testing.T) {
	var created atomic.Int64
	var closed atomic.Int64

	p, err := newLDAPPool(poolConfig{
		MaxIdle:     2,
		MaxCap:      4,
		IdleTimeout: 20 * time.Millisecond,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created.Add(1)
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			closed.Add(1)
			return nil
		},
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				conn, err := p.Get(2 * time.Second)
				if err != nil {
					t.Errorf("Get failed: %v", err)
					return
				}
				if (i+j)%7 == 0 {
					p.Close(conn)
					continue
				}
				p.Put(conn)
			}
		}(i)
	}
	wg.Wait()
	p.Release()

	assert.Equal(t, created.Load(), closed.Load())
}

func TestConn_GetTimeout(t *testing.T) {
	created := 0
	p, err := newLDAPPool(poolConfig{
		MaxIdle: 1,
		MaxCap:  1,
		Factory: func(time.Duration) (*ldap.Conn, error) {
			created++
			return &ldap.Conn{}, nil
		},
		Close: func(*ldap.Conn) error {
			return nil
		},
	})
	require.NoError(t, err)
	defer p.Release()

	c := &Conn{pool: p, getTimeout: 50 * time.Millisecond}

	first, err := c.get()
	require.NoError(t, err)

	_, err = c.get()
	assert.ErrorIs(t, err, errPoolTimeout)

	c.put(first)
	second, err := c.get()
	require.NoError(t, err)
	assert.Same(t, first, second)
	assert.Equal(t, 1, created)
}
