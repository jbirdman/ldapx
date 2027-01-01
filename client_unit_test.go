package ldapx

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakePool struct {
	conns    []*ldap.Conn
	gets     int
	puts     int
	closes   int
	releases int
}

func (p *fakePool) Get(timeout time.Duration) (*ldap.Conn, error) {
	if len(p.conns) == 0 {
		return nil, errors.New("no connections")
	}
	p.gets++
	conn := p.conns[0]
	p.conns = p.conns[1:]
	return conn, nil
}

func (p *fakePool) Put(conn *ldap.Conn) {
	p.puts++
	p.conns = append(p.conns, conn)
}

func (p *fakePool) Close(conn *ldap.Conn) {
	p.closes++
	_ = conn.Close()
}

func (p *fakePool) Release() {
	p.releases++
}

func (p *fakePool) Len() int {
	return len(p.conns)
}

func TestOpenURLReleasesPoolOnSchemaFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = ln.Close()
	})

	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := writeLDAPTestResponse(conn, int64(ldap.LDAPResultSuccess)); err != nil {
			return
		}
		if err := writeLDAPTestResponse(conn, int64(ldap.LDAPResultSuccess)); err != nil {
			return
		}
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		close(closed)
	}()

	conn, err := OpenURL("ldap://"+ln.Addr().String(), "", "", &tls.Config{})
	require.Error(t, err)
	assert.Nil(t, conn)

	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("pool connection was not released after schema failure")
	}
}

func TestURLHost(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{url: "ldaps://ldap.example.com:1636", want: "ldap.example.com"},
		{url: "ldaps://ldap.example.com", want: "ldap.example.com"},
		{url: "ldaps://ldap.example.com:1636/dc=example,dc=com", want: "ldap.example.com"},
		{url: "ldaps://[2001:db8::1]:1636", want: "2001:db8::1"},
		{url: "ldap://127.0.0.1:389", want: "127.0.0.1"},
	}

	for _, tt := range tests {
		got, err := urlHost(tt.url)
		require.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}
}

func TestBindEmptyPassword(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	require.NoError(t, bind(ldapConn, "", ""))

	err := bind(nil, "cn=admin,dc=example,dc=com", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-empty password")
}

func TestConn_NewTxCopiesBaseConfig(t *testing.T) {
	pl := &fakePool{}
	base := &Conn{
		url:          "ldap://example.com",
		pool:         pl,
		bindDN:       "cn=admin,dc=example,dc=com",
		bindPassword: "secret",
		schema:       &LDAPSchema{Syntaxes: []string{"syntax"}},
		tlsConfig:    &tls.Config{},
	}
	ldapConn := newLDAPTestClient(t)

	tx := base.NewTx(ldapConn)

	assert.Equal(t, base.url, tx.url)
	assert.Equal(t, base.bindDN, tx.bindDN)
	assert.Equal(t, base.bindPassword, tx.bindPassword)
	assert.Equal(t, base.schema, tx.schema)
	assert.Equal(t, base.tlsConfig, tx.tlsConfig)
	assert.Equal(t, base, tx.base)
	assert.Nil(t, tx.pool)

	require.NoError(t, tx.Close())
	assert.Equal(t, 0, pl.releases)
}

func TestConn_LookupEmptyResult(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}
	dn := "cn=missing,dc=example,dc=com"

	entry, err := c.Lookup(dn)

	require.Error(t, err)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject))
	assert.Nil(t, entry)
}

func TestConn_LookupOrNewPropagatesError(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultInsufficientAccessRights))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	entry, err := c.LookupOrNew("cn=test,dc=example,dc=com")

	require.Error(t, err)
	assert.Nil(t, entry)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights))
}

func TestConn_RootDSEEmptyResult(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	root, err := c.RootDSE()

	require.Error(t, err)
	assert.Nil(t, root)
}

func TestConn_SchemaRootDSEEmptyResult(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	schema, err := c.Schema()

	require.Error(t, err)
	assert.Nil(t, schema)
}

func TestConn_UpdateEntryNilResult(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultNoSuchObject))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.UpdateEntry("cn=new,dc=example,dc=com", func(entry *Entry) (*Entry, error) {
		return nil, nil
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil entry")
}

func TestConn_UpdateEntryDeleteWithoutChanges(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultNoSuchObject), int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.UpdateEntry("cn=new,dc=example,dc=com", func(entry *Entry) (*Entry, error) {
		entry.ChangeType = ChangeDelete
		return entry, nil
	})

	require.NoError(t, err)
}

func TestConn_UpdateEntryUsesSingleConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultNoSuchObject), int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.UpdateEntry("cn=new,dc=example,dc=com", func(entry *Entry) (*Entry, error) {
		entry.AddAttributeValue("cn", "new")
		return entry, nil
	})

	require.NoError(t, err)
	assert.Equal(t, 1, pl.gets)
	assert.Equal(t, 1, pl.puts)
}

func TestConn_ExecuteLdapDiscardsBrokenConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.ExecuteLdap(func(*ldap.Conn) (interface{}, error) {
		return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("network error"))
	})

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_ExecuteLdapReturnsConnectionOnResultError(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.ExecuteLdap(func(*ldap.Conn) (interface{}, error) {
		return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	})

	require.Error(t, err)
	assert.Equal(t, 1, pl.puts)
	assert.Equal(t, 0, pl.closes)
}

func TestConn_ExecuteDiscardsConnectionClosedByTxCheckBind(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.Execute(func(tx *Conn) (interface{}, error) {
		return nil, tx.CheckBind("uid=test,dc=example,dc=com", "wrong")
	})

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_ExecuteDiscardsConnectionClosedByTxExecuteAs(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.Execute(func(tx *Conn) (interface{}, error) {
		return tx.ExecuteAs("uid=test,dc=example,dc=com", "wrong", func(*ldap.Conn) (interface{}, error) {
			return nil, nil
		})
	})

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_ComparePoolError(t *testing.T) {
	c := &Conn{pool: &fakePool{}}

	matched, err := c.Compare("uid=test,dc=example,dc=com", "uid", "test")

	require.Error(t, err)
	assert.False(t, matched)
}

func TestConn_ExecuteAsFailedBindDiscardsConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.ExecuteAs("uid=test,dc=example,dc=com", "wrong", func(conn *ldap.Conn) (interface{}, error) {
		return nil, nil
	})

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_ExecuteAsFailedRebindDiscardsConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess), int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	_, err := c.ExecuteAs("uid=test,dc=example,dc=com", "right", func(conn *ldap.Conn) (interface{}, error) {
		return "ok", nil
	})

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_ExecuteAsSuccessReturnsResult(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess), int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	result, err := c.ExecuteAs("uid=test,dc=example,dc=com", "right", func(*ldap.Conn) (interface{}, error) {
		return "result", nil
	})

	require.NoError(t, err)
	assert.Equal(t, "result", result)
	assert.Equal(t, 1, pl.puts)
	assert.Equal(t, 0, pl.closes)
}

func TestConn_CheckBindFailedBindDiscardsConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.CheckBind("uid=test,dc=example,dc=com", "wrong")

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_CheckBindFailedRebindDiscardsConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess), int64(ldap.LDAPResultInvalidCredentials))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.CheckBind("uid=test,dc=example,dc=com", "right")

	require.Error(t, err)
	assert.Equal(t, 0, pl.puts)
	assert.Equal(t, 1, pl.closes)
}

func TestConn_CheckBindSuccessReturnsConnection(t *testing.T) {
	ldapConn := newLDAPTestClient(t, int64(ldap.LDAPResultSuccess), int64(ldap.LDAPResultSuccess))
	pl := &fakePool{conns: []*ldap.Conn{ldapConn}}
	c := &Conn{pool: pl}

	err := c.CheckBind("uid=test,dc=example,dc=com", "right")

	require.NoError(t, err)
	assert.Equal(t, 1, pl.puts)
	assert.Equal(t, 0, pl.closes)
}
