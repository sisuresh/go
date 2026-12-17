package xdr

import (
	"encoding/base64"
	"testing"

	"github.com/stellar/go-stellar-sdk/gxdr"
	"github.com/stellar/go-stellar-sdk/randxdr"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLedgerKeyTrustLineBinaryMaxLength(t *testing.T) {
	key := &LedgerKey{}
	err := key.SetTrustline(
		MustAddress("GBFLTCDLOE6YQ74B66RH3S2UW5I2MKZ5VLTM75F4YMIWUIXRIFVNRNIF"),
		MustNewCreditAsset("123456789012", "GBFLTCDLOE6YQ74B66RH3S2UW5I2MKZ5VLTM75F4YMIWUIXRIFVNRNIF").ToTrustLineAsset(),
	)
	assert.NoError(t, err)

	compressed, err := key.MarshalBinary()
	assert.NoError(t, err)
	assert.Equal(t, len(compressed), 92)
	bcompressed := base64.StdEncoding.EncodeToString(compressed)
	assert.Equal(t, len(bcompressed), 124)
}

func TestTrimRightZeros(t *testing.T) {
	require.Equal(t, []byte(nil), trimRightZeros(nil))
	require.Equal(t, []byte{}, trimRightZeros([]byte{}))
	require.Equal(t, []byte{}, trimRightZeros([]byte{0x0}))
	require.Equal(t, []byte{}, trimRightZeros([]byte{0x0, 0x0}))
	require.Equal(t, []byte{0x1}, trimRightZeros([]byte{0x1}))
	require.Equal(t, []byte{0x1}, trimRightZeros([]byte{0x1, 0x0}))
	require.Equal(t, []byte{0x1}, trimRightZeros([]byte{0x1, 0x0, 0x0}))
	require.Equal(t, []byte{0x1}, trimRightZeros([]byte{0x1, 0x0, 0x0, 0x0}))
	require.Equal(t, []byte{0x1, 0x2}, trimRightZeros([]byte{0x1, 0x2}))
	require.Equal(t, []byte{0x1, 0x2}, trimRightZeros([]byte{0x1, 0x2, 0x0}))
	require.Equal(t, []byte{0x1, 0x2}, trimRightZeros([]byte{0x1, 0x2, 0x0, 0x0}))
	require.Equal(t, []byte{0x0, 0x2}, trimRightZeros([]byte{0x0, 0x2, 0x0, 0x0}))
	require.Equal(t, []byte{0x0, 0x2, 0x0, 0x1}, trimRightZeros([]byte{0x0, 0x2, 0x0, 0x1, 0x0}))
}

func TestLedgerKeyEqualsCoverage(t *testing.T) {
	gen := randxdr.NewGenerator()
	for i := 0; i < 10000; i++ {
		ledgerKey := LedgerKey{}

		shape := &gxdr.LedgerKey{}
		gen.Next(
			shape,
			[]randxdr.Preset{},
		)
		assert.NoError(t, gxdr.Convert(shape, &ledgerKey))

		clonedLedgerKey := LedgerKey{}
		assert.NoError(t, gxdr.Convert(shape, &clonedLedgerKey))
		assert.True(t, ledgerKey.Equals(clonedLedgerKey))
	}
}

func TestLedgerKeySignerPublicKey(t *testing.T) {
	a1 := MustAddress("GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H")
	a2 := MustAddress("GC3C4AKRBQLHOJ45U4XG35ESVWRDECWO5XLDGYADO6DPR3L7KIDVUMML")
	h1 := Hash{1}
	h2 := Hash{2}
	data := LedgerEntryData{Type: LedgerEntryTypeSignerPublicKey, SignerPublicKey: &SignerPublicKeyEntry{AccountId: a1, KeyId: h1}}

	key, err := data.LedgerKey()
	require.NoError(t, err)
	assert.Equal(t, LedgerEntryTypeSignerPublicKey, key.Type)
	assert.Equal(t, LedgerKeySignerPublicKey{AccountId: a1, KeyId: h1}, key.MustSignerPublicKey())

	var same, otherID, otherAccount LedgerKey
	require.NoError(t, same.SetSignerPublicKey(a1, h1))
	require.NoError(t, otherID.SetSignerPublicKey(a1, h2))
	require.NoError(t, otherAccount.SetSignerPublicKey(a2, h1))
	assert.True(t, key.Equals(same))
	assert.False(t, key.Equals(otherID))
	assert.False(t, key.Equals(otherAccount))

	e := NewEncodingBuffer()
	var encoded [][]byte
	for _, k := range []LedgerKey{key, otherID, otherAccount} {
		b, err := e.LedgerKeyUnsafeMarshalBinaryCompress(k)
		require.NoError(t, err)
		encoded = append(encoded, append([]byte(nil), b...))
	}
	assert.NotEqual(t, encoded[0], encoded[1])
	assert.NotEqual(t, encoded[0], encoded[2])
	assert.NotEqual(t, encoded[1], encoded[2])
}
