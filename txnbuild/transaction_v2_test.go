package txnbuild

import (
	"crypto/sha256"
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

func TestTransactionV2SignKeyedAndLegacy(t *testing.T) {
	kp0, kp1 := newKeypair0(), newKeypair1()
	tx := newTestTx(t, true)
	hash, err := tx.Hash(network.TestNetworkPassphrase)
	require.NoError(t, err)

	tx, err = tx.SignKeyed(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	tx, err = tx.Sign(network.TestNetworkPassphrase, kp1)
	require.NoError(t, err)

	sigs := tx.TransactionSignatures()
	require.Len(t, sigs, 2)
	require.Equal(t, xdr.TransactionSignatureTypeTxSignatureEd25519, sigs[0].Type)
	require.Equal(t, xdr.TransactionSignatureTypeTxSignatureLegacy, sigs[1].Type)
	assert.Equal(t, rawKey(t, kp0), sigs[0].Ed25519.Ed25519)
	assert.NoError(t, kp0.Verify(hash[:], sigs[0].Ed25519.Signature[:]))
	legacy0, err := kp0.Sign(hash[:])
	require.NoError(t, err)
	assert.Equal(t, legacy0, sigs[0].Ed25519.Signature[:], "a keyed signature is the legacy signature rewrapped")
	assert.NoError(t, kp1.Verify(hash[:], sigs[1].Legacy.Signature))
	require.Len(t, tx.Signatures(), 1, "Signatures returns only legacy signatures")
	assert.Equal(t, xdr.SignatureHint(kp1.Hint()), tx.Signatures()[0].Hint)

	b64, err := tx.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	assert.Equal(t, sigs, parsed.TransactionSignatures())

	preimage := []byte("preimage")
	tx, err = tx.SignHashX(preimage)
	require.NoError(t, err)
	extra, err := kp0.Sign(hash[:])
	require.NoError(t, err)
	tx, err = tx.AddSignatureBase64(network.TestNetworkPassphrase, kp0.Address(), base64.StdEncoding.EncodeToString(extra))
	require.NoError(t, err)
	sigs = tx.TransactionSignatures()
	require.Len(t, sigs, 4)
	preimageHash := sha256.Sum256(preimage)
	assert.Equal(t, xdr.Signature(preimage), sigs[2].Legacy.Signature)
	assert.Equal(t, xdr.SignatureHint(preimageHash[28:]), sigs[2].Legacy.Hint)
	assert.Equal(t, xdr.TransactionSignatureTypeTxSignatureLegacy, sigs[3].Type)

	cleared, err := tx.ClearSignatures()
	require.NoError(t, err)
	assert.Empty(t, cleared.TransactionSignatures())
	assert.Len(t, tx.TransactionSignatures(), 4, "clearing must not modify the original")
}

func TestSignKeyedRequiresV2Envelope(t *testing.T) {
	kp0 := newKeypair0()
	v1 := newTestTx(t, false)
	_, err := v1.SignKeyed(network.TestNetworkPassphrase, kp0)
	assert.Error(t, err)

	fb, err := NewFeeBumpTransaction(FeeBumpTransactionParams{Inner: v1, FeeAccount: newKeypair1().Address(), BaseFee: MinBaseFee})
	require.NoError(t, err)
	_, err = fb.SignKeyed(network.TestNetworkPassphrase, kp0)
	assert.Error(t, err)

	keyedTx, err := newTestTx(t, true).SignKeyed(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	_, err = v1.AddTransactionSignature(keyedTx.TransactionSignatures()...)
	assert.Error(t, err)

	legacy := xdr.DecoratedSignature{Hint: xdr.SignatureHint{1, 2, 3, 4}, Signature: xdr.Signature{5}}
	viaTxSig, err := v1.AddTransactionSignature(xdr.NewLegacyTransactionSignature(legacy))
	require.NoError(t, err)
	viaDecorated, err := v1.AddSignatureDecorated(legacy)
	require.NoError(t, err)
	assert.Equal(t, viaDecorated.ToXDR(), viaTxSig.ToXDR())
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

				b64, err := fb.Base64()
				require.NoError(t, err)
				parsed, ok := parseGeneric(t, b64).FeeBump()
				require.True(t, ok)
				assert.Equal(t, env.Type, parsed.ToXDR().Type)
				assert.Equal(t, wantInner, parsed.InnerTransaction().ToXDR().Type)
				assert.Equal(t, inner.TransactionSignatures(), parsed.InnerTransaction().TransactionSignatures())
				assert.Equal(t, fb.TransactionSignatures(), parsed.TransactionSignatures())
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

func TestSignaturesRoundTripLegacyOnly(t *testing.T) {
	kp0, kp1 := newKeypair0(), newKeypair1()
	mk, err := NewMlDsa65KeyPair()
	require.NoError(t, err)
	tx := newTestTx(t, true)
	signed, err := tx.Sign(network.TestNetworkPassphrase, kp0)
	require.NoError(t, err)
	signed, err = signed.SignKeyed(network.TestNetworkPassphrase, kp1)
	require.NoError(t, err)
	signed, err = signed.SignMlDsa65(network.TestNetworkPassphrase, mk)
	require.NoError(t, err)

	require.Len(t, signed.TransactionSignatures(), 3)
	legacy := signed.Signatures()
	require.Len(t, legacy, 1)
	assert.Equal(t, signed.TransactionSignatures()[0].MustLegacy(), legacy[0])

	// Copying Signatures() onto another copy keeps them valid legacy signatures.
	merged, err := tx.AddSignatureDecorated(legacy...)
	require.NoError(t, err)
	_, err = merged.Base64()
	require.NoError(t, err)
}
