package xdr

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSignatureScope(t *testing.T) {
	s, err := NewSignatureScope(0, 7, 8, 100)
	require.NoError(t, err)
	assert.Equal(t, "81010000000000000000000010000000", hex.EncodeToString(s[:]))

	for _, c := range []uint32{0, 7, 8, 100} {
		assert.True(t, s.Has(c), c)
	}
	for _, c := range []uint32{1, 9, 127, 128} {
		assert.False(t, s.Has(c), c)
	}

	_, err = NewSignatureScope(128)
	assert.Error(t, err)
}
