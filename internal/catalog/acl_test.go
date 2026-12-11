package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeACL(t *testing.T) {
	raw := []byte(`[
		{"grantee":"Weird Role","grantor":"owner","privilege":"SELECT","grantable":true},
		{"grantee":"Weird Role","grantor":"owner","privilege":"INSERT","grantable":false},
		{"grantee":"","grantor":"owner","privilege":"SELECT","grantable":false}
	]`)

	acl, err := decodeACL(raw)
	require.NoError(t, err)
	require.Len(t, acl, 2, "one entry per grantee/grantor pair")

	assert.Equal(t, "Weird Role", acl[0].Grantee)
	assert.Equal(t, []string{"SELECT", "INSERT"}, acl[0].Privileges)
	assert.True(t, acl[0].GrantOption)
	assert.Equal(t, []string{"SELECT"}, acl[0].GrantablePrivileges)

	assert.Equal(t, "", acl[1].Grantee, "PUBLIC decodes to an empty grantee")

	empty, err := decodeACL([]byte(`[]`))
	require.NoError(t, err)
	assert.Empty(t, empty)
}
