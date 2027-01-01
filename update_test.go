package ldapx

import (
	"errors"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLDAPTestConn(t *testing.T, resultCodes ...int64) *Conn {
	t.Helper()
	return &Conn{txConn: newLDAPTestClient(t, resultCodes...)}
}

func newLDAPTestClient(t *testing.T, resultCodes ...int64) *ldap.Conn {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer serverConn.Close()

		for _, resultCode := range resultCodes {
			if err := writeLDAPTestResponse(serverConn, resultCode); err != nil {
				return
			}
		}
		for {
			if _, err := ber.ReadPacket(serverConn); err != nil {
				return
			}
		}
	}()

	ldapConn := ldap.NewConn(clientConn, false)
	ldapConn.Start()

	t.Cleanup(func() {
		_ = ldapConn.Close()
		<-done
	})

	return ldapConn
}

func writeLDAPTestResponse(conn net.Conn, resultCode int64) error {
	packet, err := ber.ReadPacket(conn)
	if err != nil {
		return err
	}
	messageID, ok := packet.Children[0].Value.(int64)
	if !ok {
		return errors.New("invalid message ID")
	}

	requestTag := packet.Children[1].Tag
	responseTag := requestTag + 1
	if requestTag == ldap.ApplicationSearchRequest {
		responseTag = ldap.ApplicationSearchResultDone
	}
	response := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "Message ID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, responseTag, nil, "LDAP Response")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, resultCode, "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	response.AppendChild(op)

	_, err = conn.Write(response.Bytes())
	return err
}

func TestEntry_UpdateRetryAfterFailure(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.ChangeType = ChangeUpdate
	entry.AddAttributeValue("cn", "test")

	conn := newLDAPTestConn(t, int64(ldap.LDAPResultUnwillingToPerform), int64(ldap.LDAPResultSuccess))

	err := entry.Update(conn)
	require.Error(t, err)
	assert.True(t, entry.Changed())
	assert.False(t, entry.committed)

	err = entry.Update(conn)
	require.NoError(t, err)
	assert.False(t, entry.Changed())
	assert.True(t, entry.committed)
}

func TestEntry_UpdateAddRetryAfterFailure(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValue("cn", "test")

	conn := newLDAPTestConn(t, int64(ldap.LDAPResultUnwillingToPerform), int64(ldap.LDAPResultSuccess))

	err := entry.Update(conn)
	require.Error(t, err)
	assert.True(t, entry.Changed())
	assert.False(t, entry.committed)

	err = entry.Update(conn)
	require.NoError(t, err)
	assert.False(t, entry.Changed())
	assert.True(t, entry.committed)
}

func TestEntry_UpdateAddRetryAlreadyExists(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValue("cn", "test")
	conn := newLDAPTestConn(t,
		int64(ldap.LDAPResultUnwillingToPerform),
		int64(ldap.LDAPResultEntryAlreadyExists),
	)

	err := entry.Update(conn)
	require.Error(t, err)
	assert.False(t, entry.committed)

	err = entry.Update(conn)
	require.NoError(t, err)
	assert.True(t, entry.committed)
	assert.False(t, entry.Changed())
}

func TestEntry_UpdateModifyRetryAlreadyApplied(t *testing.T) {
	codes := []int64{
		int64(ldap.LDAPResultAttributeOrValueExists),
		int64(ldap.LDAPResultNoSuchAttribute),
	}
	for _, code := range codes {
		entry := NewEntryFromLdapEntry(&ldap.Entry{
			DN:         "cn=test",
			Attributes: []*ldap.EntryAttribute{ldap.NewEntryAttribute("cn", []string{"test"})},
		})
		entry.AddAttributeValue("cn", "other")
		conn := newLDAPTestConn(t, int64(ldap.LDAPResultUnwillingToPerform), code)

		err := entry.Update(conn)
		require.Error(t, err)
		assert.False(t, entry.committed)

		err = entry.Update(conn)
		require.NoError(t, err)
		assert.True(t, entry.committed)
		assert.False(t, entry.Changed())
	}
}

func TestEntry_UpdateDeleteRetryNoSuchObject(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.ChangeType = ChangeDelete
	conn := newLDAPTestConn(t,
		int64(ldap.LDAPResultUnwillingToPerform),
		int64(ldap.LDAPResultNoSuchObject),
	)

	err := entry.Update(conn)
	require.Error(t, err)
	assert.False(t, entry.committed)

	err = entry.Update(conn)
	require.NoError(t, err)
	assert.True(t, entry.committed)
	assert.False(t, entry.Changed())
}

func TestEntry_UpdateAddFirstAttemptAlreadyExistsReturnsError(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValue("cn", "test")
	conn := newLDAPTestConn(t, int64(ldap.LDAPResultEntryAlreadyExists))

	err := entry.Update(conn)

	require.Error(t, err)
	assert.False(t, entry.committed)
	assert.True(t, entry.Changed())
}

func TestEntry_UpdateDeleteWithoutChanges(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.ChangeType = ChangeDelete
	require.False(t, entry.Changed())

	conn := newLDAPTestConn(t, int64(ldap.LDAPResultSuccess))

	err := entry.Update(conn)
	require.NoError(t, err)
	assert.True(t, entry.committed)
	assert.False(t, entry.Changed())

	require.NoError(t, entry.Update(&Conn{}))
}

func TestEntry_UpdateAfterCommit(t *testing.T) {
	t.Run("update without changes returns nil", func(t *testing.T) {
		entry := NewEntry("cn=test")
		entry.ChangeType = ChangeUpdate
		entry.AddAttributeValue("cn", "test")
		conn := newLDAPTestConn(t, int64(ldap.LDAPResultSuccess))

		require.NoError(t, entry.Update(conn))
		require.NoError(t, entry.Update(&Conn{}))
	})

	t.Run("update with new changes returns error", func(t *testing.T) {
		entry := NewEntry("cn=test")
		entry.ChangeType = ChangeUpdate
		entry.AddAttributeValue("cn", "test")
		conn := newLDAPTestConn(t, int64(ldap.LDAPResultSuccess))

		require.NoError(t, entry.Update(conn))
		entry.AddAttributeValue("cn", "other")

		err := entry.Update(&Conn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "entry can only be updated once")
	})
}

func TestEntry_UpdateUnsupportedChangeTypeWithoutChanges(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.ChangeType = "invalid"

	err := entry.Update(&Conn{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported change type")
}

func TestBuildModifyRequestErrors(t *testing.T) {
	_, err := buildModifyRequest("cn=test", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no changes")

	_, err = buildModifyRequest("cn=test", []AttributeChange{
		{Action: "invalid", Attr: "cn", Value: []string{"test"}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported change action")
}

func TestEntry_UpdateInvalidActionKeepsState(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.ChangeType = ChangeUpdate
	entry.AddAttributeChange("invalid", "cn", []string{"test"})

	err := entry.Update(&Conn{})

	require.Error(t, err)
	assert.True(t, entry.Changed())
	assert.False(t, entry.committed)
}

func TestEntry_UpdateUnsupportedChangeType(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValue("cn", "test")
	entry.ChangeType = "invalid"

	err := entry.Update(&Conn{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported change type")
	assert.True(t, entry.Changed())
	assert.False(t, entry.committed)
}
