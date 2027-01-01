package entities

import "github.com/jbirdman/ldapx"

func NewOrganizationalUnit(baseDN, ou string) *ldapx.Entry {
	entry := ldapx.NewEntry("")

	if parsed, err := ldapx.ParseDN(baseDN); err == nil {
		parsed.Append("ou", ou)
		entry.DN = parsed.ToString()
	} else {
		dn := &ldapx.DN{}
		dn.Append("ou", ou)
		entry.DN = dn.ToString() + "," + baseDN
	}

	entry.ReplaceAttributeValues("objectclass", []string{"top", "organizationalUnit"})
	entry.ReplaceAttributeValue("ou", ou)

	return entry
}
