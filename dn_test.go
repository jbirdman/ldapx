package ldapx

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNToStringEscapesValues(t *testing.T) {
	dn, err := ParseDN("cn=test")
	require.NoError(t, err)

	dn.Append("ou", "Example, Inc")

	assert.Equal(t, `ou=Example\, Inc,cn=test`, dn.ToString())

	parsed, err := ldap.ParseDN(dn.ToString())
	require.NoError(t, err)
	require.Len(t, parsed.RDNs, 2)
	assert.Equal(t, "Example, Inc", parsed.RDNs[0].Attributes[0].Value)
}

func TestIsDN(t *testing.T) {
	assert.False(t, IsDN(""))
	assert.False(t, IsDN("   "))
	assert.False(t, IsDN("invalid"))
	assert.True(t, IsDN("cn=test"))
}
