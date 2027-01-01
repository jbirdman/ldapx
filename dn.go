package ldapx

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// DN is a distinguished name.
type DN ldap.DN

// ParseDN parses the given string into a DN.
func ParseDN(str string) (*DN, error) {
	dn, err := ldap.ParseDN(str)
	return (*DN)(dn), err
}

// ToString returns the string representation of the DN.
func (dn *DN) ToString() string {
	return (*ldap.DN)(dn).String()
}

// Append appends the given attribute and value to the DN.
func (dn *DN) Append(attr, value string) {
	dn.RDNs = append([]*ldap.RelativeDN{{
		Attributes: []*ldap.AttributeTypeAndValue{{
			Type:  attr,
			Value: value,
		}},
	}}, dn.RDNs...)
}

// IsDN returns true if the string is a DN.
func IsDN(dn string) bool {
	if strings.TrimSpace(dn) == "" {
		return false
	}
	_, err := ParseDN(dn)

	return err == nil
}
