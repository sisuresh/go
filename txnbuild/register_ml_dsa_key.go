package txnbuild

import (
	"github.com/stellar/go-stellar-sdk/support/errors"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// RegisterMlDsaKey represents the REGISTER_ML_DSA_KEY operation (CAP-0092 experiment, protocol 31).
type RegisterMlDsaKey struct {
	PublicKey     [1952]byte
	SourceAccount string
}

// BuildXDR for RegisterMlDsaKey returns a fully configured XDR Operation.
func (r *RegisterMlDsaKey) BuildXDR() (xdr.Operation, error) {
	body, err := xdr.NewOperationBody(xdr.OperationTypeRegisterMlDsaKey, xdr.RegisterMlDsaKeyOp{PublicKey: r.PublicKey})
	if err != nil {
		return xdr.Operation{}, errors.Wrap(err, "failed to build XDR Operation")
	}
	op := xdr.Operation{Body: body}
	if err = SetOpSourceAccount(&op, r.SourceAccount); err != nil {
		return xdr.Operation{}, err
	}
	return op, nil
}

// FromXDR for RegisterMlDsaKey initializes the txnbuild struct from the corresponding xdr Operation.
func (r *RegisterMlDsaKey) FromXDR(xdrOp xdr.Operation) error {
	op, ok := xdrOp.Body.GetRegisterMlDsaKeyOp()
	if !ok {
		return errors.New("error parsing register ml-dsa key operation from xdr")
	}
	r.PublicKey = op.PublicKey
	r.SourceAccount = accountFromXDR(xdrOp.SourceAccount)
	return nil
}

// Validate for RegisterMlDsaKey validates the required struct fields.
func (r *RegisterMlDsaKey) Validate() error {
	if r.SourceAccount != "" {
		_, err := xdr.AddressToMuxedAccount(r.SourceAccount)
		if err != nil {
			return NewValidationError("SourceAccount", err.Error())
		}
	}
	return nil
}

// GetSourceAccount returns the source account of the operation, or the empty string if not
// set.
func (r *RegisterMlDsaKey) GetSourceAccount() string {
	return r.SourceAccount
}
