package txnbuild

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Vectors shared with stellar-core and Rust ml-dsa 0.1.1.
func TestMlDsa65CrossImplVector(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	seeded := MlDsa65KeyPairFromSeed(seed)
	id := seeded.KeyID()
	assert.Equal(t, "1e6448a0cbf3738756b3b7b8ff9fd16f0606e5c9aed997db7a59ef308c002da1", hex.EncodeToString(id[:]))
	pk := seeded.PublicKey()
	assert.Equal(t, xdr.Hash(sha256.Sum256(append([]byte{0, 0, 0, 0, 0, 0, 0x07, 0xa0}, pk[:]...))), id)
	assert.Equal(t, seed, seeded.Seed())
	assert.Equal(t,
		xdr.SignerPublicKeyHash{Type: xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65, KeyId: id},
		xdr.MustSigner(seeded.SignerAddress()).MustPublicKeyHash())

	kp := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{})

	msg, err := hex.DecodeString("2e8c768c0e0bf53d3237a2892dd085453eb2ffdc54339593ebf236883fcd2516")
	require.NoError(t, err)
	sig := make([]byte, mldsa65.SignatureSize)
	require.NoError(t, mldsa65.SignTo(kp.sk, msg, nil, false, sig))
	sum := sha256.Sum256(sig)
	assert.Equal(t, "eeed261698672e488b439a7bac75b0e61a22d02d165496085a09a7acfd391917", hex.EncodeToString(sum[:]))
	assert.True(t, mldsa65.Verify(kp.pk, msg, nil, sig))
}

func verifyMlDsa65(t *testing.T, kp *MlDsa65KeyPair, txHash [32]byte, sig xdr.TransactionSignature) bool {
	t.Helper()
	m := sig.MustMlDsa65()
	msg, err := network.HashScopedTxSignature(txHash, m.Scope, network.TestNetworkPassphrase)
	require.NoError(t, err)
	return mldsa65.Verify(kp.pk, msg[:], nil, m.Signature[:])
}

func TestSignMlDsa65V2(t *testing.T) {
	kp, err := NewMlDsa65KeyPair()
	require.NoError(t, err)
	tx := newTestTx(t, true, &Payment{Destination: newKeypair1().Address(), Amount: "10", Asset: NativeAsset{}})
	scope, err := xdr.NewSignatureScope(0, 1)
	require.NoError(t, err)

	tx, err = tx.SignKeyed(network.TestNetworkPassphrase, newKeypair0())
	require.NoError(t, err)
	tx, err = tx.SignMlDsa65(network.TestNetworkPassphrase, scope, kp)
	require.NoError(t, err)

	sigs := tx.TransactionSignatures()
	require.Len(t, sigs, 2)
	assert.Equal(t, xdr.TransactionSignatureTypeTxSignatureEd25519, sigs[0].Type)
	require.Equal(t, xdr.TransactionSignatureTypeTxSignatureMlDsa65, sigs[1].Type)
	assert.Equal(t, kp.KeyID(), sigs[1].MlDsa65.KeyId)
	assert.Equal(t, scope, sigs[1].MlDsa65.Scope)

	txHash, err := tx.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)
	assert.True(t, verifyMlDsa65(t, kp, txHash, sigs[1]))

	changed := sigs[1]
	m := *changed.MlDsa65
	m.Scope, err = xdr.NewSignatureScope(0)
	require.NoError(t, err)
	changed.MlDsa65 = &m
	assert.False(t, verifyMlDsa65(t, kp, txHash, changed))

	b64, err := tx.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	assert.Equal(t, sigs, parsed.TransactionSignatures())
}

func TestSignMlDsa65RequiresV2(t *testing.T) {
	kp := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{1})
	scope, err := xdr.NewSignatureScope(0)
	require.NoError(t, err)

	v1 := newTestTx(t, false)
	_, err = v1.SignMlDsa65(network.TestNetworkPassphrase, scope, kp)
	assert.Error(t, err)

	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{Inner: v1, FeeAccount: newKeypair1().Address(), BaseFee: MinBaseFee})
	require.NoError(t, err)
	_, err = fb.SignMlDsa65(network.TestNetworkPassphrase, scope, kp)
	assert.Error(t, err)
}

func TestSignMlDsa65FeeBump(t *testing.T) {
	innerKey := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{1})
	outerKey := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{2})
	scope, err := xdr.NewSignatureScope(0)
	require.NoError(t, err)

	inner, err := newTestTx(t, true).SignMlDsa65(network.TestNetworkPassphrase, scope, innerKey)
	require.NoError(t, err)
	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{
		Inner: inner, FeeAccount: newKeypair1().Address(), BaseFee: 2 * MinBaseFee, V2Envelope: true,
	})
	require.NoError(t, err)
	fb, err = fb.SignMlDsa65(network.TestNetworkPassphrase, scope, outerKey)
	require.NoError(t, err)

	innerHash, err := inner.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)
	fbHash, err := fb.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)
	assert.True(t, verifyMlDsa65(t, outerKey, fbHash, fb.TransactionSignatures()[0]))
	assert.False(t, verifyMlDsa65(t, outerKey, innerHash, fb.TransactionSignatures()[0]))
	assert.True(t, verifyMlDsa65(t, innerKey, innerHash, fb.InnerTransaction().TransactionSignatures()[0]))

	b64, err := fb.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).FeeBump()
	require.True(t, ok)
	assert.Equal(t, fb.TransactionSignatures(), parsed.TransactionSignatures())
	assert.Equal(t, inner.TransactionSignatures(), parsed.InnerTransaction().TransactionSignatures())
}

func TestSetOptionsMlDsaSigner(t *testing.T) {
	kp := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{})
	pk := kp.SignerPublicKey()

	add := &SetOptions{Signer: &Signer{PublicKey: &pk, Weight: 1}}
	op, err := add.BuildXDR()
	require.NoError(t, err)
	signer := op.Body.MustSetOptionsOp().Signer
	require.NotNil(t, signer)
	assert.Equal(t, xdr.SignerKeyTypeSignerKeyTypePublicKey, signer.Key.Type)
	assert.Equal(t, pk, signer.Key.MustPublicKey())
	stored, err := signer.Key.StoredForm()
	require.NoError(t, err)
	assert.Equal(t, kp.SignerAddress(), stored.Address())

	var parsed SetOptions
	require.NoError(t, parsed.FromXDR(op))
	require.NotNil(t, parsed.Signer.PublicKey)
	assert.Equal(t, pk, *parsed.Signer.PublicKey)
	assert.Empty(t, parsed.Signer.Address)

	remove := SetOptions{Signer: &Signer{Address: kp.SignerAddress(), Weight: 0}}
	op, err = remove.BuildXDR()
	require.NoError(t, err)
	key := op.Body.MustSetOptionsOp().Signer.Key
	assert.Equal(t, xdr.SignerKeyTypeSignerKeyTypePublicKeyHash, key.Type)
	assert.Equal(t, kp.KeyID(), key.MustPublicKeyHash().KeyId)
	require.NoError(t, parsed.FromXDR(op))
	assert.Equal(t, kp.SignerAddress(), parsed.Signer.Address)
	assert.Nil(t, parsed.Signer.PublicKey)

	short := (*pk.MlDsa65)[:mldsa65.PublicKeySize-1]
	for _, s := range []*Signer{
		{PublicKey: &xdr.SignerPublicKey{Type: xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65, MlDsa65: &short}, Weight: 1},
		{PublicKey: &xdr.SignerPublicKey{Type: xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65}, Weight: 1},
		{PublicKey: &pk, Address: kp.SignerAddress(), Weight: 1},
	} {
		_, err = (&SetOptions{Signer: s}).BuildXDR()
		assert.Error(t, err)
	}

	tx, err := newTestTx(t, true, add).SignKeyed(network.TestNetworkPassphrase, newKeypair0())
	require.NoError(t, err)
	b64, err := tx.Base64()
	require.NoError(t, err)
	parsedTx, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	require.Len(t, parsedTx.Operations(), 1)
	assert.Equal(t, add, parsedTx.Operations()[0])
}
