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
// A base Conn owns a connection pool. Transaction Conn values returned by
// Execute use one leased connection and share base configuration.
type Conn struct {
	ldapURL      *ldapurl.LdapURL // parsed LDAP URL
	url          string           // original LDAP URL
	pool         connectionPool   // connection pool; nil on transaction Conns
	bindDN       string           // base bind DN used to restore pooled connections
	bindPassword string           // base bind password used to restore pooled connections
	schema       *LDAPSchema      // schema loaded by OpenURL
	tlsConfig    *tls.Config      // TLS configuration for new connections
	txConn       *ldap.Conn       // leased LDAP connection on transaction Conns
	base         *Conn            // root Conn for transaction Conns
	getTimeout   time.Duration    // pool acquire timeout; zero uses defaultConnectionTimeout
}

const (
	// defaultConnectionTimeout bounds waiting for a pooled connection.
	defaultConnectionTimeout = 5 * time.Second
	// defaultOperationTimeout bounds LDAP requests on pooled connections.
	defaultOperationTimeout = 60 * time.Second
)

// Client represents a client that can execute LDAP operations.
type Client interface {
	// Execute leases one connection and passes it as a transaction Conn.
	Execute(f func(*Conn) (interface{}, error)) (interface{}, error)
	// ExecuteAs temporarily binds a connection as dn and restores the base bind.
	ExecuteAs(dn string, password string, f func(*ldap.Conn) (interface{}, error)) (interface{}, error)
	// Add performs an LDAP add request.
	Add(*ldap.AddRequest) error
	// Del performs an LDAP delete request.
	Del(*ldap.DelRequest) error
	// CheckBind verifies bind credentials and restores the base bind.
	CheckBind(dn string, password string) error
	// Modify performs an LDAP modify request.
	Modify(*ldap.ModifyRequest) error
	// Compare tests an attribute value on the server.
	Compare(dn string, attribute string, value string) (bool, error)
	// PasswordModify performs an LDAP password modify extended operation.
	PasswordModify(*ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error)
	// Search performs an LDAP search.
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	// SearchWithPaging performs a paged LDAP search.
	SearchWithPaging(request *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error)
	// Lookup returns the entry at dn or an LDAP no-such-object error.
	Lookup(dn string) (*Entry, error)
	// LookupOrNew returns the entry at dn or a new add entry when it is missing.
	LookupOrNew(dn string) (*Entry, error)
	// QuickSearch searches a subtree with the given filter and attributes.
	QuickSearch(dn string, filter string, attributes []string) (*ldap.SearchResult, error)
	// FindEntry returns the single entry matching filter, nil when none match.
	FindEntry(dn string, filter string, attributes []string) (*Entry, error)
	// RootDSE returns the server root DSE.
	RootDSE() (*RootDSE, error)
	// Schema returns the server schema subentry.
	Schema() (*LDAPSchema, error)
	// UpdateEntry looks up, transforms, and updates one entry atomically.
	UpdateEntry(string, EntryUpdateFunc) error
	// Update applies an entry's pending changes.
	Update(entry *Entry) error
	// Close releases the connection pool.
	Close() error
}

var _ Client = &Conn{}

// OpenURLSimple opens a connection using the URL host without port as the
// TLS ServerName. insecureSkipVerify disables certificate verification.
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

// OpenURL creates a pooled LDAP connection and loads its schema.
// It releases the pool if schema loading fails.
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

// Close releases the connection pool. It is a no-op on transaction Conns,
// which are owned by their parent Execute call.
func (c *Conn) Close() error {
	if c.base != nil || c.pool == nil {
		return nil
	}
	c.pool.Release()
	return nil
}

// bind performs an anonymous bind for an empty DN and password.
// It rejects a non-empty DN with an empty password instead of sending an
// unauthenticated bind with a claimed identity.
func bind(conn *ldap.Conn, bindDN string, bindPassword string) error {
	if bindPassword == "" {
		if bindDN != "" {
			return fmt.Errorf("bind DN %q requires a non-empty password", bindDN)
		}
		return conn.UnauthenticatedBind("")
	}
	return conn.Bind(bindDN, bindPassword)
}

// setupConnectionPool creates the pool used by a base Conn.
// It limits total connections to 10, keeps up to 10 idle connections, and
// applies connection creation, ping, and operation timeouts.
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

// pingConnection checks connection health with a root DSE base search.
func pingConnection(conn *ldap.Conn) error {
	_, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.DerefAlways, 0, 0, false, "(objectclass=*)", nil, nil))
	return err
}

// dialURL dials the LDAP server with a bounded timeout and TLS config.
func dialURL(url string, tlsConfig *tls.Config, timeout time.Duration) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return ldap.DialURL(url, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsConfig))
}

// get returns the leased transaction connection or leases one from the pool.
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

// put returns a healthy connection to the pool. It discards closing
// connections and ignores transaction connections owned by the parent.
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

// connectionBroken reports whether err indicates a network or closed
// connection error, as opposed to a normal LDAP result error.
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

// discard closes a connection without returning it to the pool.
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

// NewTx creates a transaction Conn around conn, copying base credentials,
// schema, and TLS settings. The new Conn does not own the pool.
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

// Execute leases one connection, passes it to f as a transaction Conn, and
// returns the connection to the pool. It discards the connection when f
// reports a connection failure or closes the connection.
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

// ExecuteLdap leases one connection, passes the raw LDAP connection to f,
// and returns the connection to the pool. It discards broken connections.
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

// ExecuteAs temporarily binds a pooled connection as dn and runs f.
// It always restores the base bind and discards the connection if bind,
// rebind, or the callback fails with a broken connection.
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

// Search performs an LDAP search on a pooled connection.
func (c *Conn) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.Search(request)
	})
	if err != nil {
		return nil, err
	}
	return result.(*ldap.SearchResult), nil
}

// SearchWithPaging performs a paged LDAP search on a pooled connection.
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

// PasswordModify performs an LDAP password modify extended operation.
func (c *Conn) PasswordModify(request *ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error) {
	result, err := c.ExecuteLdap(func(conn *ldap.Conn) (interface{}, error) {
		return conn.PasswordModify(request)
	})
	if err != nil {
		return nil, err
	}
	return result.(*ldap.PasswordModifyResult), nil
}

// Compare reports whether attribute at dn equals value on the server.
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

// CheckBind verifies dn and password by binding a pooled connection and
// rebinding with the base credentials. It discards the connection if bind
// or rebind fails.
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
