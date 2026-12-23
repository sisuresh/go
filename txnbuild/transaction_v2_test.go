package txnbuild

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func newTestTx(t *testing.T, v2 bool, ops ...Operation) *Transaction {
	t.Helper()
	if len(ops) == 0 {
		ops = []Operation{&BumpSequence{BumpTo: 10}}
	}
	sourceAccount := NewSimpleAccount(newKeypair0().Address(), 1)
	tx, err := NewTransaction(TransactionParams{
		SourceAccount: &sourceAccount,
		Operations:    ops,
		BaseFee:       MinBaseFee,
		Memo:          MemoText("cap-0091"),
		Preconditions: Preconditions{TimeBounds: NewTimebounds(1, 2_000_000_000)},
		V2Envelope:    v2,
	})
	require.NoError(t, err)
	return tx
}

func rawKey(t *testing.T, kp *keypair.Full) xdr.Uint256 {
	t.Helper()
	key, err := strkey.Decode(strkey.VersionByteAccountID, kp.Address())
	require.NoError(t, err)
	var out xdr.Uint256
	copy(out[:], key)
	return out
}

func parseGeneric(t *testing.T, b64 string) *GenericTransaction {
	t.Helper()
	gtx, err := TransactionFromXDR(b64)
	require.NoError(t, err)
	return gtx
}

func TestNewTransactionV2Envelope(t *testing.T) {
	v1 := newTestTx(t, false)
	v2 := newTestTx(t, true)
	assert.Equal(t, xdr.EnvelopeTypeEnvelopeTypeTx, v1.ToXDR().Type)
	assert.Equal(t, xdr.EnvelopeTypeEnvelopeTypeTxV2, v2.ToXDR().Type)

	h1, err := v1.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)
	h2, err := v2.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)
	assert.Equal(t, h1, h2)

	b64, err := v2.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	parsedB64, err := parsed.Base64()
	require.NoError(t, err)
	assert.Equal(t, b64, parsedB64)
	assert.Equal(t, v2.Operations(), parsed.Operations())
	assert.Equal(t, v2.Memo(), parsed.Memo())
	assert.Equal(t, v2.Timebounds(), parsed.Timebounds())
	assert.Equal(t, v2.SequenceNumber(), parsed.SequenceNumber())
	assert.Equal(t, v2.MaxFee(), parsed.MaxFee())
}

func TestNewTransactionV2EnvelopeSoroban(t *testing.T) {
	ext := xdr.TransactionExt{V: 1, SorobanData: &xdr.SorobanTransactionData{ResourceFee: 1000}}
	op := &InvokeHostFunction{
		HostFunction: xdr.HostFunction{
			Type: xdr.HostFunctionTypeHostFunctionTypeInvokeContract,
			InvokeContract: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &xdr.ContractId{1}},
				FunctionName:    "foo",
			},
		},
		Ext: ext,
	}
	tx := newTestTx(t, true, op)
	assert.Equal(t, int64(MinBaseFee+1000), tx.MaxFee())

	b64, err := tx.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	require.Len(t, parsed.Operations(), 1)
	assert.Equal(t, ext, parsed.Operations()[0].(*InvokeHostFunction).Ext)

	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{
		Inner: tx, FeeAccount: newKeypair1().Address(), BaseFee: 2 * MinBaseFee, V2Envelope: true,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2*2*MinBaseFee+1000), fb.MaxFee())
}

func TestTransactionV2Sign(t *testing.T) {
	kp0, kp1 := newKeypair0(), newKeypair1()
	unsigned := newTestTx(t, true)
	hash, err := unsigned.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)

	tx, err := unsigned.SignKeyed(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	tx, err = tx.Sign(network.TestNetworkPassphrase, kp1)
	require.NoError(t, err)

	sigs := tx.TransactionSignatures()
	require.Len(t, sigs, 2)
	for i, kp := range []*keypair.Full{kp0, kp1} {
		require.Equal(t, xdr.TransactionSignatureTypeTxSignatureEd25519, sigs[i].Type)
		assert.Equal(t, rawKey(t, kp), sigs[i].Ed25519.Ed25519)
		assert.NoError(t, kp.Verify(hash[:], sigs[i].Ed25519.Signature[:]))
		assert.Equal(t, xdr.SignatureHint(kp.Hint()), tx.Signatures()[i].Hint)
	}

	b64, err := tx.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	assert.Equal(t, sigs, parsed.TransactionSignatures())

	preimage := []byte("preimage")
	tx, err = tx.SignHashX(preimage)
	require.NoError(t, err)
	_, err = tx.SignHashX(make([]byte, 65))
	assert.Error(t, err)
	extra, err := kp0.Sign(hash[:])
	require.NoError(t, err)
	tx, err = tx.AddSignatureBase64(network.TestNetworkPassphrase, kp0.Address(), base64.StdEncoding.EncodeToString(extra))
	require.NoError(t, err)
	_, err = tx.AddSignatureBase64(network.TestNetworkPassphrase, kp1.Address(), base64.StdEncoding.EncodeToString(extra))
	assert.Error(t, err)

	sigs = tx.TransactionSignatures()
	require.Len(t, sigs, 4)
	require.Equal(t, xdr.TransactionSignatureTypeTxSignatureHashX, sigs[2].Type)
	assert.Equal(t, preimage, *sigs[2].Preimage)
	assert.Equal(t, sigs[0], sigs[3], "the base64 signature becomes a keyed one")
	b64, err = tx.Base64()
	require.NoError(t, err)
	parsed, ok = parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	assert.Equal(t, sigs, parsed.TransactionSignatures())

	cleared, err := tx.ClearSignatures()
	require.NoError(t, err)
	assert.Empty(t, cleared.TransactionSignatures())
	assert.Len(t, tx.TransactionSignatures(), 4, "clearing must not modify the original")
	assert.Empty(t, unsigned.TransactionSignatures(), "signing must not modify the original")
}

// The hinted form of each V2 signature is the one a V1 envelope carries.
func TestV2SignaturesMatchV1(t *testing.T) {
	kp0 := newKeypair0()
	sign := func(tx *Transaction) *Transaction {
		tx, err := tx.Sign(network.TestNetworkPassphrase, kp0)
		require.NoError(t, err)
		tx, err = tx.SignHashX([]byte("preimage"))
		require.NoError(t, err)
		return tx
	}
	v1, v2 := sign(newTestTx(t, false)), sign(newTestTx(t, true))
	assert.Equal(t, v1.Signatures(), v2.Signatures())
	assert.Nil(t, v1.TransactionSignatures())

	copied, err := newTestTx(t, false).AddSignatureDecorated(v2.Signatures()...)
	require.NoError(t, err)
	assert.Equal(t, v1.ToXDR(), copied.ToXDR())

	keyed, err := xdr.NewEd25519TransactionSignature(rawKey(t, kp0), v1.Signatures()[0].Signature)
	require.NoError(t, err)
	assert.Equal(t, v2.TransactionSignatures()[0], keyed)
}

func TestSignatureTypeMustMatchEnvelope(t *testing.T) {
	kp0 := newKeypair0()
	decorated := xdr.DecoratedSignature{Hint: xdr.SignatureHint{1, 2, 3, 4}, Signature: xdr.Signature{5}}
	hashX, err := xdr.NewHashXTransactionSignature([]byte("x"))
	require.NoError(t, err)
	v1, v2 := newTestTx(t, false), newTestTx(t, true)

	_, err = v1.SignKeyed(network.TestNetworkPassphrase, kp0)
	assert.Error(t, err)
	_, err = v1.AddTransactionSignature(hashX)
	assert.Error(t, err)
	_, err = v2.AddSignatureDecorated(decorated)
	assert.Error(t, err)

	for _, outerV2 := range []bool{false, true} {
		fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{
			Inner: v1, FeeAccount: newKeypair1().Address(), BaseFee: MinBaseFee, V2Envelope: outerV2,
		})
		require.NoError(t, err)
		_, err = fb.SignKeyed(network.TestNetworkPassphrase, kp0)
		assert.Equal(t, outerV2, err == nil)
		_, err = fb.AddTransactionSignature(hashX)
		assert.Equal(t, outerV2, err == nil)
		_, err = fb.AddSignatureDecorated(decorated)
		assert.Equal(t, outerV2, err != nil)
	}
}

func TestFeeBumpV2Matrix(t *testing.T) {
	kp0, kp1 := newKeypair0(), newKeypair1()
	for _, outerV2 := range []bool{false, true} {
		for _, innerV2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("outerV2=%v/innerV2=%v", outerV2, innerV2), func(t *testing.T) {
				inner := newTestTx(t, innerV2)
				var err error
				if innerV2 {
					inner, err = inner.SignKeyed(network.TestNetworkPassphrase, kp0)
				} else {
					inner, err = inner.Sign(network.TestNetworkPassphrase, kp0)
				}
				require.NoError(t, err)

				fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{
					Inner: inner, FeeAccount: kp1.Address(), BaseFee: 2 * MinBaseFee, V2Envelope: outerV2,
				})
				require.NoError(t, err)
				env := fb.ToXDR()
				wantOuter, wantInner := xdr.EnvelopeTypeEnvelopeTypeTxFeeBump, xdr.EnvelopeTypeEnvelopeTypeTx
				if outerV2 {
					wantOuter = xdr.EnvelopeTypeEnvelopeTypeTxFeeBumpV2
				}
				if innerV2 {
					wantInner = xdr.EnvelopeTypeEnvelopeTypeTxV2
				}
				assert.Equal(t, wantOuter, env.Type)
				assert.Equal(t, wantInner, env.FeeBumpInnerEnvelope().Type)

				innerHash, err := inner.Hash(network.TestNetworkPassphrase)
				require.NoError(t, err)
				fbInnerHash, err := fb.InnerTransaction().Hash(network.TestNetworkPassphrase)
				require.NoError(t, err)
				assert.Equal(t, innerHash, fbInnerHash)

				var fbTx xdr.FeeBumpTransaction
				if outerV2 {
					fbTx = env.FeeBumpV2.Tx
				} else {
					fbTx = env.FeeBump.Tx
				}
				wantHash, err := network.HashFeeBumpTransaction(fbTx, network.TestNetworkPassphrase)
				require.NoError(t, err)
				gotHash, err := fb.Hash(network.TestNetworkPassphrase)
				require.NoError(t, err)
				assert.Equal(t, wantHash, gotHash)

				_, err = fb.SignKeyed(network.TestNetworkPassphrase, kp1)
				assert.Equal(t, outerV2, err == nil)
				fb, err = fb.Sign(network.TestNetworkPassphrase, kp1)
				require.NoError(t, err)
				assert.NoError(t, kp1.Verify(gotHash[:], fb.Signatures()[0].Signature))
				if outerV2 {
					assert.Equal(t, rawKey(t, kp1), fb.TransactionSignatures()[0].MustEd25519().Ed25519)
				}

				b64, err := fb.Base64()
				require.NoError(t, err)
				parsed, ok := parseGeneric(t, b64).FeeBump()
				require.True(t, ok)
				assert.Equal(t, env.Type, parsed.ToXDR().Type)
				assert.Equal(t, wantInner, parsed.InnerTransaction().ToXDR().Type)
				assert.Equal(t, inner.TransactionSignatures(), parsed.InnerTransaction().TransactionSignatures())
				assert.Equal(t, fb.TransactionSignatures(), parsed.TransactionSignatures())
				assert.Equal(t, inner.Signatures(), parsed.InnerTransaction().Signatures())
				assert.Equal(t, fb.Signatures(), parsed.Signatures())
				assert.Equal(t, fb.MaxFee(), parsed.MaxFee())
				assert.Equal(t, fb.FeeAccount(), parsed.FeeAccount())
				parsedB64, err := parsed.Base64()
				require.NoError(t, err)
				assert.Equal(t, b64, parsedB64)
			})
		}
	}
}

func TestFeeBumpV0InnerMarshals(t *testing.T) {
	tx := newTestTx(t, false)
	tx, err := tx.Sign(network.TestNetworkPassphrase, newKeypair0())
	require.NoError(t, err)
	convertToV0(tx)

	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{Inner: tx, FeeAccount: newKeypair1().Address(), BaseFee: MinBaseFee})
	require.NoError(t, err)
	_, err = fb.Base64()
	require.NoError(t, err)
	assert.Equal(t, tx.Signatures(), fb.ToXDR().Signatures())
}

func TestSignKeyedFeeBump(t *testing.T) {
	kp0, kp1 := newKeypair0(), newKeypair1()
	tx, err := newTestTx(t, true).SignKeyed(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	txHash, err := tx.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)

	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{
		Inner: tx, FeeAccount: kp1.Address(), BaseFee: 2 * MinBaseFee, V2Envelope: true,
	})
	require.NoError(t, err)
	fb, err = fb.SignKeyed(network.TestNetworkPassphrase, kp1)
	require.NoError(t, err)
	fbHash, err := fb.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)

	outer := fb.TransactionSignatures()
	require.Len(t, outer, 1)
	assert.NoError(t, kp1.Verify(fbHash[:], outer[0].Ed25519.Signature[:]))
	assert.Error(t, kp1.Verify(txHash[:], outer[0].Ed25519.Signature[:]))
	inner := fb.InnerTransaction().TransactionSignatures()
	require.Len(t, inner, 1)
	assert.NoError(t, kp0.Verify(txHash[:], inner[0].Ed25519.Signature[:]))

	b64, err := fb.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).FeeBump()
	require.True(t, ok)
	assert.Equal(t, outer, parsed.TransactionSignatures())
	assert.Equal(t, inner, parsed.InnerTransaction().TransactionSignatures())
}

// Signatures leaves out ML-DSA signatures, so what it returns fits a V1 envelope.
func TestSignaturesWithoutMlDsa(t *testing.T) {
	kp0 := newKeypair0()
	mk, err := NewMlDsa65KeyPair()
	require.NoError(t, err)
	signed, err := newTestTx(t, true).SignMlDsa65(network.TestNetworkPassphrase, mk)
	require.NoError(t, err)
	signed, err = signed.Sign(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)

	require.Len(t, signed.TransactionSignatures(), 2)
	require.Len(t, signed.Signatures(), 1)

	v1 := newTestTx(t, false)
	want, err := v1.Sign(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	copied, err := v1.AddSignatureDecorated(signed.Signatures()...)
	require.NoError(t, err)
	assert.Equal(t, want.ToXDR(), copied.ToXDR())
}
