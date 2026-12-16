package xdr

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type v2Fixture struct {
	tx       Transaction
	key      Uint256
	legacy   TransactionSignature
	keyed    TransactionSignature
	fbSource MuxedAccount
	fbSig    TransactionSignature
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
	f.legacy = NewLegacyTransactionSignature(DecoratedSignature{Hint: SignatureHint{9, 9, 9, 9}, Signature: Signature{1, 2, 3}})
	f.fbSource = MustMuxedAddress("GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H")
	f.fbSig = NewLegacyTransactionSignature(DecoratedSignature{Hint: SignatureHint{7, 7, 7, 7}, Signature: Signature{4, 5}})
	return f
}

func TestTransactionEnvelopeV2Accessors(t *testing.T) {
	f := newV2Fixture()
	innerSigs := []TransactionSignature{f.legacy, f.keyed}
	v1Inner := FeeBumpTransactionInnerTx{Type: EnvelopeTypeEnvelopeTypeTx, V1: &TransactionV1Envelope{Tx: f.tx, Signatures: []DecoratedSignature{*f.legacy.Legacy}}}
	v2Inner := FeeBumpTransactionInnerTx{Type: EnvelopeTypeEnvelopeTypeTxV2, V2: &TransactionV2Envelope{Tx: f.tx, Signatures: innerSigs}}
	fbTx := func(inner FeeBumpTransactionInnerTx) FeeBumpTransaction {
		return FeeBumpTransaction{FeeSource: f.fbSource, Fee: 500, InnerTx: inner}
	}

	cases := []struct {
		name      string
		env       TransactionEnvelope
		innerType EnvelopeType
		innerSigs []TransactionSignature
	}{
		{
			name:      "v2",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxV2, V2: &TransactionV2Envelope{Tx: f.tx, Signatures: innerSigs}},
			innerSigs: innerSigs,
		},
		{
			name:      "fee-bump-v2-v1-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &FeeBumpTransactionV2Envelope{Tx: fbTx(v1Inner), Signatures: []TransactionSignature{f.keyed}}},
			innerType: EnvelopeTypeEnvelopeTypeTx,
			innerSigs: []TransactionSignature{f.legacy},
		},
		{
			name:      "fee-bump-v2-v2-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &FeeBumpTransactionV2Envelope{Tx: fbTx(v2Inner), Signatures: []TransactionSignature{f.keyed}}},
			innerType: EnvelopeTypeEnvelopeTypeTxV2,
			innerSigs: innerSigs,
		},
		{
			name:      "fee-bump-v1-v2-inner",
			env:       TransactionEnvelope{Type: EnvelopeTypeEnvelopeTypeTxFeeBump, FeeBump: &FeeBumpTransactionEnvelope{Tx: fbTx(v2Inner), Signatures: []DecoratedSignature{*f.fbSig.Legacy}}},
			innerType: EnvelopeTypeEnvelopeTypeTxV2,
			innerSigs: innerSigs,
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
			sigs := e.Signatures()
			require.Len(t, sigs, len(tc.innerSigs))
			for i, s := range tc.innerSigs {
				assert.Equal(t, s.Decorated(), sigs[i])
			}

			if tc.innerType == 0 {
				assert.False(t, e.IsFeeBump())
				assert.Equal(t, f.tx.SourceAccount, e.FeeAccount())
			} else {
				assert.True(t, e.IsFeeBump())
				assert.Equal(t, tc.innerType, e.FeeBumpInnerEnvelope().Type)
				assert.Equal(t, f.fbSource, e.FeeBumpAccount())
				assert.Equal(t, f.fbSource, e.FeeAccount())
				assert.Equal(t, int64(500), e.FeeBumpFee())
				fbSigs := e.FeeBumpTransactionSignatures()
				require.Len(t, fbSigs, 1)
				assert.Equal(t, fbSigs[0].Decorated(), e.FeeBumpSignatures()[0])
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
	assert.Equal(t, *f.legacy.Legacy, f.legacy.Decorated())

	d := f.keyed.Decorated()
	assert.Equal(t, SignatureHint{28, 29, 30, 31}, d.Hint)
	assert.Equal(t, Signature(f.keyed.Ed25519.Signature[:]), d.Signature)
}
