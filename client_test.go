//go:build integration
// +build integration

package ldapx

import (
	"crypto/tls"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
)

const (
	server       = "ldaps://localhost:1636"
	binddn       = ""
	bindpassword = ""
)

var tlsConfig = &tls.Config{InsecureSkipVerify: true}

func TestOpenURL(t *testing.T) {
	_, err := OpenURL(server, binddn, bindpassword, tlsConfig)

	assert.Nil(t, err)
}

func TestConn_Search(t *testing.T) {
	conn, err := OpenURL(server, binddn, bindpassword, tlsConfig)

	assert.NoError(t, err, "Connection error")

	request := NewSearchRequest("dc=example,dc=com", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(dc=example)", nil, nil)
	result, err := conn.Search(request)

	assert.NoError(t, err, "Search")
	assert.EqualValues(t, 1, len(result.Entries))
}

func TestConn_SearchWithPaging(t *testing.T) {
	conn, err := OpenURL(server, binddn, bindpassword, tlsConfig)

	assert.NoError(t, err, "Connection error")

	request := NewSearchRequest("ou=users,dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=user*)", nil, nil)
	result, err := conn.SearchWithPaging(request, 100)

	assert.NoError(t, err, "Search")
	assert.Condition(t, func() bool { return len(result.Entries) > 0 })
}

func TestConn_CheckBind(t *testing.T) {
	conn, err := OpenURL(server, binddn, bindpassword, tlsConfig)

	assert.NoError(t, err, "Connection error")

	err = conn.CheckBind("uid=user,ou=users,dc=example,dc=com", "password")
	assert.NoError(t, err)
}

func TestConn_Compare(t *testing.T) {
	conn, err := OpenURL(server, binddn, bindpassword, tlsConfig)

	assert.NoError(t, err, "Connection error")

	result, err := conn.Compare("uid=user,ou=users,dc=example,dc=com", "uid", "user")
	assert.True(t, result, "Check for matching value")

	result, err = conn.Compare("uid=user,ou=users,dc=example,dc=com", "uid", "other-user")
	assert.False(t, result, "Check for non-matching value")
}
