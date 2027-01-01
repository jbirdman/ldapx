package ldapx

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// DN is a distinguished name.
type DN ldap.DN

// ParseDN parses the given string into an RFC 4514 DN.
func ParseDN(str string) (*DN, error) {
	dn, err := ldap.ParseDN(str)
	return (*DN)(dn), err
}

// ToString returns the DN as an escaped RFC 4514 string.
func (dn *DN) ToString() string {
	return (*ldap.DN)(dn).String()
}

// Append prepends the attribute and value as a new RDN.
// ToString applies RFC 4514 escaping to the value.
func (dn *DN) Append(attr, value string) {
	dn.RDNs = append([]*ldap.RelativeDN{{
		Attributes: []*ldap.AttributeTypeAndValue{{
			Type:  attr,
			Value: value,
		}},
	}}, dn.RDNs...)
}

// IsDN reports whether dn is a non-empty, valid DN.
func IsDN(dn string) bool {
	if strings.TrimSpace(dn) == "" {
		return false
	}
	_, err := ParseDN(dn)

	return err == nil
}
