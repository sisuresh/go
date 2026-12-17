package xdr_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	. "github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignerKey_GetAddress(t *testing.T) {
	tests := []struct {
		name        string
		wantAddress string
	}{
		{
			"NilKey",
			"",
		},
		{
			"AccountID",
			"GA3D5KRYM6CB7OWQ6TWYRR3Z4T7GNZLKERYNZGGA5SOAOPIFY6YQHES5",
		},
		{
			"HashxX",
			"TBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHXL7",
		},
		{
			"HashX",
			"XBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWGTOG",
		},
		{
			"SignedPayload",
			"PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQCAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUAAAAFGBU",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := &SignerKey{}
			if tt.wantAddress != "" {
				err := key.SetAddress(tt.wantAddress)
				assert.NoError(t, err)
			} else {
				key = nil
			}

			gotAddress, err := key.GetAddress()
			assert.NoError(t, err)
			assert.Equal(t, tt.wantAddress, gotAddress)
		})
	}
}

func TestSignerKey_SetAddress(t *testing.T) {
	cases := []struct {
		Name    string
		Address string
	}{
		{
			Name:    "AccountID",
			Address: "GA3D5KRYM6CB7OWQ6TWYRR3Z4T7GNZLKERYNZGGA5SOAOPIFY6YQHES5",
		},
		{
			Name:    "HashTx",
			Address: "TBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHXL7",
		},
		{
			Name:    "HashX",
			Address: "XBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWGTOG",
		},
		{
			Name:    "SignedPayload",
			Address: "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQCAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUAAAAFGBU",
		},
	}

	for _, kase := range cases {
		var dest SignerKey

		err := dest.SetAddress(kase.Address)
		if assert.NoError(t, err, "error in case: %s", kase.Name) {
			assert.Equal(t, kase.Address, dest.Address(), "address set incorrectly")
		}
	}

	// setting a seed causes an error
	var dest SignerKey
	err := dest.SetAddress("SBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHOKR")
	assert.Error(t, err)
}

func TestSignerKey_PublicKeyHash(t *testing.T) {
	const address = "RAAAAAAAH4GDJP4TVUGZS4OQJTGJB5YFKEOIHCVNS42KJIX3BV5AH7D75CNHEFA"
	var keyID Hash
	b, err := hex.DecodeString("3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a")
	require.NoError(t, err)
	copy(keyID[:], b)

	key := MustSigner(address)
	assert.Equal(t, SignerKeyTypeSignerKeyTypePublicKeyHash, key.Type)
	assert.Equal(t, SignerPublicKeyHash{Type: SignerPublicKeyTypeSignerPublicKeyMlDsa65, KeyId: keyID}, key.MustPublicKeyHash())
	assert.Equal(t, address, key.Address())

	assert.True(t, key.Equals(MustSigner(address)))
	other := keyID
	other[0] ^= 0xff
	otherKey, err := NewSignerKey(SignerKeyTypeSignerKeyTypePublicKeyHash, SignerPublicKeyHash{Type: SignerPublicKeyTypeSignerPublicKeyMlDsa65, KeyId: other})
	require.NoError(t, err)
	assert.False(t, key.Equals(otherKey))

	var unknownType SignerKey
	assert.Error(t, unknownType.SetAddress("RAAAAAABH4GDJP4TVUGZS4OQJTGJB5YFKEOIHCVNS42KJIX3BV5AH7D75CNK5GI"))
}

func TestSignerKey_PublicKey(t *testing.T) {
	raw := make([]byte, 1952)
	for i := range raw {
		raw[i] = byte(i)
	}
	pk := SignerPublicKey{Type: SignerPublicKeyTypeSignerPublicKeyMlDsa65, MlDsa65: &raw}
	id, err := pk.KeyID()
	require.NoError(t, err)
	assert.Equal(t, Hash(sha256.Sum256(append([]byte{0, 0, 0, 0, 0, 0, 0x07, 0xa0}, raw...))), id)

	key, err := NewSignerKey(SignerKeyTypeSignerKeyTypePublicKey, pk)
	require.NoError(t, err)
	_, err = key.GetAddress()
	assert.Error(t, err)

	stored, err := key.StoredForm()
	require.NoError(t, err)
	want := SignerPublicKeyHash{Type: SignerPublicKeyTypeSignerPublicKeyMlDsa65, KeyId: id}
	assert.Equal(t, want, stored.MustPublicKeyHash())
	assert.Equal(t, want, MustSigner(stored.Address()).MustPublicKeyHash())

	same := append([]byte(nil), raw...)
	sameKey, err := NewSignerKey(SignerKeyTypeSignerKeyTypePublicKey, SignerPublicKey{Type: SignerPublicKeyTypeSignerPublicKeyMlDsa65, MlDsa65: &same})
	require.NoError(t, err)
	assert.True(t, key.Equals(sameKey))
	same[0] ^= 1
	assert.False(t, key.Equals(sameKey))

	ed := MustSigner("GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H")
	edStored, err := ed.StoredForm()
	require.NoError(t, err)
	assert.Equal(t, ed, edStored)
}
