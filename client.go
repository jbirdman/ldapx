// Package ldapx provides a higher level abstraction around github.com/go-ldap/ldap/v3
// that makes use of connection pooling.
package ldapx

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jbirdman/ldapurl"
)

// Conn represents a connection to an LDAP server.
type Conn struct {
	ldapURL      *ldapurl.LdapURL // LDAP URL
	url          string
	pool         connectionPool
	bindDN       string
	bindPassword string
	schema       *LDAPSchema
	tlsConfig    *tls.Config
	txConn       *ldap.Conn
	base         *Conn
	getTimeout   time.Duration
}

const (
	defaultConnectionTimeout = 5 * time.Second
	defaultOperationTimeout  = 60 * time.Second
)

// Client represents a client that can execute LDAP operations.
type Client interface {
	Execute(f func(*Conn) (interface{}, error)) (interface{}, error)
	ExecuteAs(dn string, password string, f func(*ldap.Conn) (interface{}, error)) (interface{}, error)
	Add(*ldap.AddRequest) error
	Del(*ldap.DelRequest) error
	CheckBind(dn string, password string) error
	Modify(*ldap.ModifyRequest) error
	Compare(dn string, attribute string, value string) (bool, error)
	PasswordModify(*ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error)
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(request *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error)
	Lookup(dn string) (*Entry, error)
	LookupOrNew(dn string) (*Entry, error)
	QuickSearch(dn string, filter string, attributes []string) (*ldap.SearchResult, error)
	FindEntry(dn string, filter string, attributes []string) (*Entry, error)
	RootDSE() (*RootDSE, error)
	Schema() (*LDAPSchema, error)
	UpdateEntry(string, EntryUpdateFunc) error
	Update(entry *Entry) error
	Close() error
}

var _ Client = &Conn{}

// OpenURLSimple opens a connection to an LDAP server using the provided URL.
func OpenURLSimple(ldapURL, binddn, bindpw string, insecureSkipVerify bool) (*Conn, error) {
	// Get the host portion of the URL.
	host, err := urlHost(ldapURL)
	if err != nil {
		return nil, err
	}

	return OpenURL(ldapURL, binddn, bindpw, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecureSkipVerify, //nolint: gosec
	})
}

// urlHost returns the hostname portion of a URL without the port.
func urlHost(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}

	return u.Hostname(), nil
}

// OpenURL opens a connection to an LDAP server using the provided URL.
func OpenURL(url string, bindDN string, bindPassword string, tlsConfig *tls.Config) (*Conn, error) {
	// Parse the URL
	ldapURL, err := ldapurl.Parse(url)
	if err != nil {
		return nil, err
	}

	// Set up the connection pool.
	pl, err := setupConnectionPool(url, bindDN, bindPassword, tlsConfig)
	if err != nil {
		return nil, err
	}

	// Create the connection.
	conn := &Conn{
		ldapURL:      ldapURL,
		url:          url,
		pool:         pl,
		bindDN:       bindDN,
		bindPassword: bindPassword,
		tlsConfig:    tlsConfig,
	}

	// Get the schema.
	schema, err := conn.Schema()
	if err != nil {
		pl.Release()
		return nil, err
	}

	conn.schema = schema

	return conn, err
}

func (c *Conn) Close() error {
	if c.base != nil || c.pool == nil {
		return nil
	}
	c.pool.Release()
	return nil
}

func bind(conn *ldap.Conn, bindDN string, bindPassword string) error {
	if bindPassword == "" {
		if bindDN != "" {
			return fmt.Errorf("bind DN %q requires a non-empty password", bindDN)
		}
		return conn.UnauthenticatedBind("")
	}
	return conn.Bind(bindDN, bindPassword)
}

// setupConnectionPool sets up the connection pool.
func setupConnectionPool(url string, bindDN string, bindPassword string, tlsConfig *tls.Config) (connectionPool, error) {
	pl, err := newLDAPPool(poolConfig{
		InitialCap:       0,
		MaxIdle:          10,
		MaxCap:           10,
		IdleTimeout:      60 * time.Second,
		OperationTimeout: defaultOperationTimeout,
		Factory: func(timeout time.Duration) (*ldap.Conn, error) {
			// Dial the LDAP server.
			dialTimeout := timeout
			if dialTimeout <= 0 {
				dialTimeout = defaultConnectionTimeout
			}
			conn, err := dialURL(url, tlsConfig, dialTimeout)
			if err != nil {
				return nil, fmt.Errorf("create client connection error: %w", err)
			}

			// Bind to the LDAP server.
			conn.SetTimeout(dialTimeout)
			err = bind(conn, bindDN, bindPassword)
			conn.SetTimeout(0)
			if err != nil {
				conn.Close()
				return nil, fmt.Errorf("create client connection bind error: %w", err)
			}

			return conn, nil
		},
		Close: func(conn *ldap.Conn) error {
			return conn.Close()
		},
		Ping: func(conn *ldap.Conn) error {
			return pingConnection(conn)
		},
	})
	if err != nil {
		return nil, err
	}

	return pl, nil
}

func pingConnection(conn *ldap.Conn) error {
	_, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.DerefAlways, 0, 0, false, "(objectclass=*)", nil, nil))
	return err
}

// dialURL dials the LDAP server.
func dialURL(url string, tlsConfig *tls.Config, timeout time.Duration) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return ldap.DialURL(url, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsConfig))
}

// get gets a connection from the pool.
func (c *Conn) get() (*ldap.Conn, error) {
	if c.txConn != nil {
		return c.txConn, nil
	}
	if c.pool == nil {
		return nil, fmt.Errorf("connection pool is not configured")
	}
	timeout := c.getTimeout
	if timeout <= 0 {
		timeout = defaultConnectionTimeout
	}
	return c.pool.Get(timeout)
}

// put puts a connection back into the pool.
func (c *Conn) put(lc *ldap.Conn) {
	if lc == nil {
		return
	}
	if c.txConn != nil && c.txConn == lc {
		return
	}
	if lc.IsClosing() {
		c.discard(lc)
		return
	}
	if c.pool == nil {
		_ = lc.Close()
		return
	}
	c.pool.Put(lc)
}

func connectionBroken(err error) bool {
	if err == nil {
		return false
	}
	if ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// discard closes a connection instead of returning it to the pool.
func (c *Conn) discard(lc *ldap.Conn) {
	if c.txConn != nil && c.txConn == lc {
		_ = lc.Close()
		return
	}
	if c.pool != nil {
		c.pool.Close(lc)
		return
	}
	_ = lc.Close()
}

func (c *Conn) NewTx(conn *ldap.Conn) *Conn {
	base := c
	if c.base != nil {
		base = c.base
	}
	return &Conn{
		ldapURL:      base.ldapURL,
		url:          base.url,
		bindDN:       base.bindDN,
		bindPassword: base.bindPassword,
		schema:       base.schema,
		tlsConfig:    base.tlsConfig,
		txConn:       conn,
		base:         base,
	}
}

func (c *Conn) Execute(f func(*Conn) (interface{}, error)) (interface{}, error) {
	conn, err := c.get()
	if err != nil {
		return nil, err
	}
	healthy := true
	defer func() {
		if healthy {
			c.put(conn)
		} else {
			c.discard(conn)
		}
	}()

	result, err := f(c.NewTx(conn))
	if err != nil && (connectionBroken(err) || conn.IsClosing()) {
		healthy = false
	}
	return result, err
}

func (c *Conn) ExecuteLdap(f func(*ldap.Conn) (interface{}, error)) (interface{}, error) {
	conn, err := c.get()
	if err != nil {
		return nil, err
	}
	healthy := true
	defer func() {
		if healthy {
			c.put(conn)
		} else {
			c.discard(conn)
		}
	}()

	result, err := f(conn)
	if err != nil && (connectionBroken(err) || conn.IsClosing()) {
		healthy = false
	}
	return result, err
}

// ExecuteAs executes a function with a connection from the pool as a different user.
func (c *Conn) ExecuteAs(dn string, password string, f func(*ldap.Conn) (interface{}, error)) (result interface{}, err error) {
	conn, err := c.get()
	if err != nil {
		return nil, err
	}
	healthy := true
	defer func() {
		if healthy {
			c.put(conn)
		} else {
			c.discard(conn)
		}
	}()

	if err = bind(conn, dn, password); err != nil {
		healthy = false
		return nil, err
	}
	defer func() {
		if rebindErr := c.rebind(conn); rebindErr != nil {
			healthy = false
			if err == nil {
				result = nil
				err = fmt.Errorf("rebind after ExecuteAs failed: %w", rebindErr)
			}
		}
		if err != nil && (connectionBroken(err) || conn.IsClosing()) {
			healthy = false
		}
	}()

	return f(conn)
}

// Search searches the LDAP server.
func (c *Conn) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.Search(request)
	})
	if err != nil {
		return nil, err
	}
	return result.(*ldap.SearchResult), nil
}

// SearchWithPaging searches the LDAP server with paging.
func (c *Conn) SearchWithPaging(request *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.SearchWithPaging(request, pagingSize)
	})
	if err != nil {
		return nil, err
	}
	return result.(*ldap.SearchResult), nil
}

// Add adds an entry to the LDAP server.
func (c *Conn) Add(request *ldap.AddRequest) error {
	_, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return nil, conn.Add(request)
	})
	return err
}

// Del deletes an entry from the LDAP server.
func (c *Conn) Del(request *ldap.DelRequest) error {
	_, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return nil, conn.Del(request)
	})
	return err
}

// Modify modifies an entry on the LDAP server.
func (c *Conn) Modify(request *ldap.ModifyRequest) error {
	_, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return nil, conn.Modify(request)
	})
	return err
}

// PasswordModify modifies a user's password on the LDAP server.
func (c *Conn) PasswordModify(request *ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.PasswordModify(request)
	})
	if err != nil {
		return nil, err
	}
	return result.(*ldap.PasswordModifyResult), nil
}

// Compare compares an attribute value on the LDAP server.
func (c *Conn) Compare(dn string, attribute string, value string) (bool, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.Compare(dn, attribute, value)
	})
	if err != nil {
		return false, err
	}
	matched, ok := result.(bool)
	if !ok {
		return false, fmt.Errorf("unexpected compare result type: %T", result)
	}
	return matched, nil
}

// CheckBind checks the bind credentials on the LDAP server.
func (c *Conn) CheckBind(dn string, password string) error {
	conn, err := c.get()
	if err != nil {
		return err
	}
	healthy := true
	defer func() {
		if healthy {
			c.put(conn)
		} else {
			c.discard(conn)
		}
	}()

	if err = bind(conn, dn, password); err != nil {
		healthy = false
		return err
	}
	if err = c.rebind(conn); err != nil {
		healthy = false
		return fmt.Errorf("rebind after CheckBind failed: %w", err)
	}
	return nil
}

// rebind rebinds to the LDAP server.
func (c *Conn) rebind(conn *ldap.Conn) error {
	return bind(conn, c.bindDN, c.bindPassword)
}
