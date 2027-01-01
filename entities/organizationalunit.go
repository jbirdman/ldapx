// Package entities provides builders for common LDAP entry types.
package entities

import "github.com/jbirdman/ldapx"

// NewOrganizationalUnit builds an organizationalUnit entry under baseDN.
// It escapes ou as an RFC 4514 RDN value and sets objectClass and ou.
func NewOrganizationalUnit(baseDN, ou string) *ldapx.Entry {
	entry := ldapx.NewEntry("")

	if parsed, err := ldapx.ParseDN(baseDN); err == nil {
		parsed.Append("ou", ou)
		entry.DN = parsed.ToString()
	} else {
		// Escape ou even when baseDN is invalid, so the RDN value stays valid.
		dn := &ldapx.DN{}
		dn.Append("ou", ou)
		entry.DN = dn.ToString() + "," + baseDN
	}

	entry.ReplaceAttributeValues("objectclass", []string{"top", "organizationalUnit"})
	entry.ReplaceAttributeValue("ou", ou)

	return entry
}
