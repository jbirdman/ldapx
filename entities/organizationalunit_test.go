package entities

import (
	"testing"

	"github.com/jbirdman/ldapx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewOrganizationalUnitEscapesDN(t *testing.T) {
	ou := `Example, Inc + Ops = \ test `
	entry := NewOrganizationalUnit("dc=example,dc=com", ou)

	parsed, err := ldapx.ParseDN(entry.DN)
	require.NoError(t, err)
	require.Len(t, parsed.RDNs, 3)
	require.Len(t, parsed.RDNs[0].Attributes, 1)
	assert.Equal(t, "ou", parsed.RDNs[0].Attributes[0].Type)
	assert.Equal(t, ou, parsed.RDNs[0].Attributes[0].Value)
	assert.Equal(t, ou, entry.GetAttributeValue("ou"))
}

func TestNewOrganizationalUnitEscapesWithInvalidBaseDN(t *testing.T) {
	entry := NewOrganizationalUnit("not-a-dn", "Sales, East")

	assert.Equal(t, `ou=Sales\, East,not-a-dn`, entry.DN)
}
