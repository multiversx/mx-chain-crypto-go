package singlesig

import (
	"crypto/mldsa"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-crypto-go"
)

// MLDSA44Signer exposes the signing and verification functionalities of the ML-DSA-44 signature scheme
type MLDSA44Signer struct{}

// Sign will sign a message using the ML-DSA-44 signature scheme (hedged/randomized, empty context)
func (m *MLDSA44Signer) Sign(private crypto.PrivateKey, msg []byte) ([]byte, error) {
	if check.IfNil(private) {
		return nil, crypto.ErrNilPrivateKey
	}

	privateKey, ok := private.Scalar().GetUnderlyingObj().(*mldsa.PrivateKey)
	if !ok || privateKey == nil || privateKey.PublicKey().Parameters() != mldsa.MLDSA44() {
		return nil, crypto.ErrInvalidPrivateKey
	}

	return privateKey.Sign(nil, msg, nil)
}

// Verify verifies an ML-DSA-44 signature
func (m *MLDSA44Signer) Verify(public crypto.PublicKey, msg []byte, sig []byte) error {
	if check.IfNil(public) {
		return crypto.ErrNilPublicKey
	}

	publicKey, ok := public.Point().GetUnderlyingObj().(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters() != mldsa.MLDSA44() {
		return crypto.ErrInvalidPublicKey
	}

	if mldsa.Verify(publicKey, msg, sig, nil) != nil {
		return crypto.ErrSigNotValid
	}

	return nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (m *MLDSA44Signer) IsInterfaceNil() bool {
	return m == nil
}
