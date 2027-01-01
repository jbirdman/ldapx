package ldapx

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsAny(t *testing.T) {
	assert.True(t, ContainsAny([]string{"a", "b"}, []string{"b", "c"}))
	assert.False(t, ContainsAny([]string{"a", "b"}, []string{"c", "d"}))
	assert.False(t, ContainsAny([]string{}, []string{"a"}))
	assert.False(t, ContainsAny([]string{"a"}, []string{}))
	assert.True(t, ContainsAnyFold([]string{"A", "B"}, []string{"b"}))
	assert.False(t, ContainsAnyFold([]string{"A", "B"}, []string{"c"}))
}
