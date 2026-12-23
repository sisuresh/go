package xdr

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type v2Fixture struct {
	tx       Transaction
	key      Uint256
	keyed    TransactionSignature
	hashX    TransactionSignature
	v1Sig    DecoratedSignature
	fbSource MuxedAccount
}

func newV2Fixture() v2Fixture {
	var f v2Fixture
	minSeq := SequenceNumber(3)
	f.tx = Transaction{
		SourceAccount: MustMuxedAddress("GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ"),
		Fee:           100,
		SeqNum:        7,
		Cond: Preconditions{Type: PreconditionTypePrecondV2, V2: &PreconditionsV2{
			TimeBounds: &TimeBounds{MinTime: 1, MaxTime: 2},
			MinSeqNum:  &minSeq,
		}},
		Memo:       MemoText("v2"),
		Operations: []Operation{{Body: OperationBody{Type: OperationTypeInflation}}},
	}
	for i := range f.key {
		f.key[i] = byte(i)
	}
	var keyed Ed25519KeyedSignature
	keyed.Ed25519 = f.key
	for i := range keyed.Signature {
		keyed.Signature[i] = 0xAB
	}
	f.keyed = TransactionSignature{Type: TransactionSignatureTypeTxSignatureEd25519, Ed25519: &keyed}
	preimage := []byte{1, 2, 3}
	f.hashX = TransactionSignature{Type: TransactionSignatureTypeTxSignatureHashX, Preimage: &preimage}
	f.v1Sig = DecoratedSignature{Hint: SignatureHint{9, 9, 9, 9}, Signature: Signature{1, 2, 3}}
	f.fbSource = MustMuxedAddress("GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H")
	return f
}

func TestTransactionEnvelopeV2Accessors(t *testing.T) {
	f := newV2Fixture()
	innerSigs := []TransactionSignature{f.hashX, f.keyed}
	decorated := []DecoratedSignature{f.hashX.Decorated(), f.keyed.Decorated()}
	v1Inner := FeeBumpTransactionInnerTx{Type: EnvelopeTypeEnvelopeTypeTx, V1: &TransactionV1Envelope{Tx: f.tx, Signatures: []DecoratedSignature{f.v1Sig}}}
	v2Inner := FeeBumpTransactionInnerTx{Type: EnvelopeTypeEnvelopeTypeTxV2, V2: &TransactionV2Envelope{Tx: f.tx, Signatures: innerSigs}}
	fbTx := func(inner FeeBumpTransactionInnerTx) FeeBumpTransaction {
		return FeeBumpTransaction{FeeSource: f.fbSource, Fee: 500, InnerTx: inner}
	}

	cases := []struct {
		name      string
		env       TransactionEnvelope
		innerType EnvelopeType
		innerSigs []TransactionSignature
		decorated []DecoratedSignature
	}{
		{
			name:      "v2",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxV2, V2: &TransactionV2Envelope{Tx: f.tx, Signatures: innerSigs}},
			innerSigs: innerSigs,
			decorated: decorated,
		},
		{
			name:      "fee-bump-v2-v1-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &FeeBumpTransactionV2Envelope{Tx: fbTx(v1Inner), Signatures: []TransactionSignature{f.keyed}}},
			innerType: EnvelopeTypeEnvelopeTypeTx,
			decorated: []DecoratedSignature{f.v1Sig},
		},
		{
			name:      "fee-bump-v2-v2-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &FeeBumpTransactionV2Envelope{Tx: fbTx(v2Inner), Signatures: []TransactionSignature{f.keyed}}},
			innerType: EnvelopeTypeEnvelopeTypeTxV2,
			innerSigs: innerSigs,
			decorated: decorated,
		},
		{
			name:      "fee-bump-v1-v2-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBump, FeeBump: &FeeBumpTransactionEnvelope{Tx: fbTx(v2Inner), Signatures: []DecoratedSignature{f.v1Sig}}},
			innerType: EnvelopeTypeEnvelopeTypeTxV2,
			innerSigs: innerSigs,
			decorated: decorated,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.env
			assert.Equal(t, f.tx.SourceAccount, e.SourceAccount())
			assert.Equal(t, uint32(f.tx.Fee), e.Fee())
			assert.Equal(t, int64(f.tx.SeqNum), e.SeqNum())
			assert.Equal(t, int64(3), *e.MinSeqNum())
			assert.Equal(t, f.tx.Operations, e.Operations())
			assert.Equal(t, f.tx.Memo, e.Memo())
			assert.Equal(t, f.tx.Cond, e.Preconditions())
			assert.Equal(t, f.tx.Cond.V2.TimeBounds, e.TimeBounds())
			tx, ok := e.Transaction()
			require.True(t, ok)
			assert.Equal(t, f.tx, tx)

			assert.Equal(t, tc.innerSigs, e.TransactionSignatures())
			assert.Equal(t, tc.decorated, e.Signatures())

			if tc.innerType == 0 {
				assert.False(t, e.IsFeeBump())
				assert.Equal(t, f.tx.SourceAccount, e.FeeAccount())
			} else {
				assert.True(t, e.IsFeeBump())
				assert.Equal(t, tc.innerType, e.FeeBumpInnerEnvelope().Type)
				assert.Equal(t, f.fbSource, e.FeeBumpAccount())
				assert.Equal(t, f.fbSource, e.FeeAccount())
				assert.Equal(t, int64(500), e.FeeBumpFee())
				if e.Type == EnvelopeTypeEnvelopeTypeTxFeeBumpV2 {
					assert.Equal(t, []TransactionSignature{f.keyed}, e.FeeBumpTransactionSignatures())
					assert.Equal(t, []DecoratedSignature{f.keyed.Decorated()}, e.FeeBumpSignatures())
				} else {
					assert.Nil(t, e.FeeBumpTransactionSignatures())
					assert.Equal(t, []DecoratedSignature{f.v1Sig}, e.FeeBumpSignatures())
				}
			}

			raw, err := e.MarshalBinary()
			require.NoError(t, err)
			var decoded TransactionEnvelope
			require.NoError(t, SafeUnmarshal(raw, &decoded))
			assert.Equal(t, e, decoded)

			assert.Contains(t, fmt.Sprintf("%#v", e), "xdr.TransactionSignatureTypeTxSignature")

			txView, err := TransactionEnvelopeView(raw).Transaction()
			require.NoError(t, err)
			txRaw, err := f.tx.MarshalBinary()
			require.NoError(t, err)
			assert.Equal(t, txRaw, txView.MustRaw())
		})
	}

	v0 := createLegacyTx()
	_, ok := v0.Transaction()
	assert.False(t, ok)
}

func TestTransactionSignatureDecorated(t *testing.T) {
	f := newV2Fixture()
	d := f.keyed.Decorated()
	assert.Equal(t, SignatureHint{28, 29, 30, 31}, d.Hint)
	assert.Equal(t, Signature(f.keyed.Ed25519.Signature[:]), d.Signature)

	d = f.hashX.Decorated()
	hash := sha256.Sum256([]byte{1, 2, 3})
	assert.Equal(t, SignatureHint(hash[28:]), d.Hint)
	assert.Equal(t, Signature{1, 2, 3}, d.Signature)
}

func TestNewTransactionSignature(t *testing.T) {
	f := newV2Fixture()
	keyed, err := NewEd25519TransactionSignature(f.key, f.keyed.Ed25519.Signature[:])
	require.NoError(t, err)
	assert.Equal(t, f.keyed, keyed)
	_, err = NewEd25519TransactionSignature(f.key, Signature{1, 2, 3})
	assert.Error(t, err)

	hashX, err := NewHashXTransactionSignature([]byte{1, 2, 3})
	require.NoError(t, err)
	assert.Equal(t, f.hashX, hashX)
	_, err = NewHashXTransactionSignature(make([]byte, 64))
	require.NoError(t, err)
	_, err = NewHashXTransactionSignature(make([]byte, 65))
	assert.Error(t, err)
}

func TestTransactionSignatureWireFormat(t *testing.T) {
	assert.Equal(t, int32(12), int32(EnvelopeTypeEnvelopeTypeTxV2))
	assert.Equal(t, int32(13), int32(EnvelopeTypeEnvelopeTypeTxFeeBumpV2))

	f := newV2Fixture()
	raw, err := f.hashX.MarshalBinary()
	require.NoError(t, err)
	assert.Equal(t, []byte{0, 0, 0, 1, 0, 0, 0, 3, 1, 2, 3, 0}, raw)
	raw, err = f.keyed.MarshalBinary()
	require.NoError(t, err)
	assert.Len(t, raw, 100)
	assert.Equal(t, []byte{0, 0, 0, 0}, raw[:4])
}
