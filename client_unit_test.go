package ldapx

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakePool struct {
	conns  []*ldap.Conn
	puts   int
	closes int
}

func (p *fakePool) Get() (interface{}, error) {
	if len(p.conns) == 0 {
		return nil, errors.New("no connections")
	}
	conn := p.conns[0]
	p.conns = p.conns[1:]
	return conn, nil
}

func (p *fakePool) Put(conn interface{}) error {
	p.puts++
	return nil
}

func (p *fakePool) Close(conn interface{}) error {
	p.closes++
	return conn.(*ldap.Conn).Close()
}

func (p *fakePool) Release() {}

func (p *fakePool) Len() int {
	return len(p.conns)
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
