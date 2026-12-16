package network

import (
	"encoding/hex"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHashTransaction(t *testing.T) {
	var txe xdr.TransactionEnvelope
	err := xdr.SafeUnmarshalBase64("AAAAAGL8HQvQkbK2HA3WVjRrKmjX00fG8sLI7m0ERwJW/AX3AAAACgAAAAAAAAABAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAArqN6LeOagjxMaUP96Bzfs9e0corNZXzBWJkFoK7kvkwAAAAAO5rKAAAAAAAAAAABVvwF9wAAAEAKZ7IPj/46PuWU6ZOtyMosctNAkXRNX9WCAI5RnfRk+AyxDLoDZP/9l3NvsxQtWj9juQOuoBlFLnWu8intgxQA", &txe)

	require.NoError(t, err)

	expected := [32]byte{
		0xc4, 0x92, 0xd8, 0x7c, 0x46, 0x42, 0x81, 0x5d,
		0xfb, 0x3c, 0x7d, 0xcc, 0xe0, 0x1a, 0xf4, 0xef,
		0xfd, 0x16, 0x2b, 0x03, 0x10, 0x64, 0x09, 0x8a,
		0x0d, 0x78, 0x6b, 0x6e, 0x0a, 0x00, 0xfd, 0x74,
	}
	actual, err := HashTransactionV0(txe.V0.Tx, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	actual, err = HashTransactionInEnvelope(txe, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	_, err = HashTransactionV0(txe.V0.Tx, "")
	assert.Contains(t, err.Error(), "empty network passphrase")
	_, err = HashTransactionInEnvelope(txe, "")
	assert.Contains(t, err.Error(), "empty network passphrase")

	tx := xdr.Transaction{
		SourceAccount: txe.SourceAccount(),
		Fee:           xdr.Uint32(txe.Fee()),
		Memo:          txe.Memo(),
		Operations:    txe.Operations(),
		SeqNum:        xdr.SequenceNumber(txe.SeqNum()),
		Cond:          xdr.NewPreconditionsWithTimeBounds(txe.TimeBounds()),
	}

	actual, err = HashTransaction(tx, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	txe.Type = xdr.EnvelopeTypeEnvelopeTypeTx
	txe.V0 = nil
	txe.V1 = &xdr.TransactionV1Envelope{
		Tx: tx,
	}
	actual, err = HashTransactionInEnvelope(txe, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	// sadpath: empty passphrase
	_, err = HashTransaction(tx, "")
	assert.Contains(t, err.Error(), "empty network passphrase")
	_, err = HashTransactionInEnvelope(txe, "")
	assert.Contains(t, err.Error(), "empty network passphrase")

	sourceAID := xdr.MustAddress("GCLOMB72ODBFUGK4E2BK7VMR3RNZ5WSTMEOGNA2YUVHFR3WMH2XBAB6H")
	feeBumpTx := xdr.FeeBumpTransaction{
		Fee:       123456,
		FeeSource: sourceAID.ToMuxedAccount(),
		InnerTx: xdr.FeeBumpTransactionInnerTx{
			Type: xdr.EnvelopeTypeEnvelopeTypeTx,
			V1: &xdr.TransactionV1Envelope{
				Tx:         tx,
				Signatures: []xdr.DecoratedSignature{},
			},
		},
	}

	expected = [32]uint8{
		0x4d, 0x4c, 0xe9, 0x2, 0x63, 0x72, 0x27, 0xfb,
		0x8b, 0x52, 0x2a, 0xe4, 0x8c, 0xcd, 0xd6, 0x9d,
		0x32, 0x51, 0x72, 0x46, 0xd9, 0xfc, 0x23, 0xff,
		0x8b, 0x7a, 0x85, 0xdd, 0x4b, 0xbc, 0xef, 0x5f,
	}
	actual, err = HashFeeBumpTransaction(feeBumpTx, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	txe.Type = xdr.EnvelopeTypeEnvelopeTypeTxFeeBump
	txe.V1 = nil
	txe.FeeBump = &xdr.FeeBumpTransactionEnvelope{
		Tx: feeBumpTx,
	}
	actual, err = HashTransactionInEnvelope(txe, TestNetworkPassphrase)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	_, err = HashFeeBumpTransaction(feeBumpTx, "")
	assert.Contains(t, err.Error(), "empty network passphrase")
	_, err = HashTransactionInEnvelope(txe, "")
	assert.Contains(t, err.Error(), "empty network passphrase")
}

func TestHashTransactionInEnvelopeV2(t *testing.T) {
	tx := xdr.Transaction{
		SourceAccount: xdr.MustMuxedAddress("GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ"),
		Fee:           100,
		SeqNum:        7,
		Operations:    []xdr.Operation{{Body: xdr.OperationBody{Type: xdr.OperationTypeInflation}}},
	}
	keyed := xdr.TransactionSignature{Type: xdr.TransactionSignatureTypeTxSignatureEd25519, Ed25519: &xdr.Ed25519KeyedSignature{}}

	want, err := HashTransaction(tx, TestNetworkPassphrase)
	require.NoError(t, err)
	v1, err := HashTransactionInEnvelope(xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTx, V1: &xdr.TransactionV1Envelope{Tx: tx}}, TestNetworkPassphrase)
	require.NoError(t, err)
	v2, err := HashTransactionInEnvelope(xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTxV2, V2: &xdr.TransactionV2Envelope{
		Tx: tx, Signatures: []xdr.TransactionSignature{keyed},
	}}, TestNetworkPassphrase)
	require.NoError(t, err)
	assert.Equal(t, want, v1)
	assert.Equal(t, want, v2)

	fb := func(inner xdr.FeeBumpTransactionInnerTx) xdr.FeeBumpTransaction {
		return xdr.FeeBumpTransaction{FeeSource: tx.SourceAccount, Fee: 500, InnerTx: inner}
	}
	fbV1Inner := fb(xdr.FeeBumpTransactionInnerTx{Type: xdr.EnvelopeTypeEnvelopeTypeTx, V1: &xdr.TransactionV1Envelope{Tx: tx}})
	fbV2Inner := fb(xdr.FeeBumpTransactionInnerTx{Type: xdr.EnvelopeTypeEnvelopeTypeTxV2, V2: &xdr.TransactionV2Envelope{Tx: tx}})

	wantFb, err := HashFeeBumpTransaction(fbV1Inner, TestNetworkPassphrase)
	require.NoError(t, err)
	gotFb, err := HashTransactionInEnvelope(xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &xdr.FeeBumpTransactionV2Envelope{
		Tx: fbV1Inner, Signatures: []xdr.TransactionSignature{keyed},
	}}, TestNetworkPassphrase)
	require.NoError(t, err)
	assert.Equal(t, wantFb, gotFb)

	gotFbV2Inner, err := HashTransactionInEnvelope(xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &xdr.FeeBumpTransactionV2Envelope{Tx: fbV2Inner}}, TestNetworkPassphrase)
	require.NoError(t, err)
	assert.NotEqual(t, gotFb, gotFbV2Inner)
}

func TestHashScopedTxSignatureKAT(t *testing.T) {
	var txHash [32]byte
	for i := range txHash {
		txHash[i] = byte(i)
	}
	scope, err := xdr.NewSignatureScope(0, 7, 8, 100)
	require.NoError(t, err)

	got, err := HashScopedTxSignature(txHash, scope, TestNetworkPassphrase)
	require.NoError(t, err)
	assert.Equal(t, "2e8c768c0e0bf53d3237a2892dd085453eb2ffdc54339593ebf236883fcd2516", hex.EncodeToString(got[:]))

	preimage, err := xdr.HashIdPreimage{
		Type: xdr.EnvelopeTypeEnvelopeTypeScopedTxSignature,
		ScopedTxSignature: &xdr.HashIdPreimageScopedTxSignature{
			NetworkId: ID(TestNetworkPassphrase),
			TxHash:    txHash,
			Scope:     scope,
		},
	}.MarshalBinary()
	require.NoError(t, err)
	assert.Len(t, preimage, 84)
	assert.Equal(t, "0000000dcee0302d", hex.EncodeToString(preimage[:8]))

	_, err = HashScopedTxSignature(txHash, scope, "")
	assert.Error(t, err)
}
