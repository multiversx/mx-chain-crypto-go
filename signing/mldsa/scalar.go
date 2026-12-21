package mldsa

import (
	"crypto/mldsa"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-crypto-go"
)

var _ crypto.Scalar = (*mldsaScalar)(nil)

// mldsaScalar is a mapping over the crypto/mldsa private key, serialized as its 32 bytes seed
type mldsaScalar struct {
	*mldsa.PrivateKey
}

// Equal checks if the underlying private keys are derived from the same seed
func (ms *mldsaScalar) Equal(s crypto.Scalar) (bool, error) {
	privateKey, err := getPrivateKeyFromScalar(s)
	if err != nil {
		return false, err
	}
	if ms.PrivateKey == nil {
		return false, crypto.ErrInvalidPrivateKey
	}

	return ms.PrivateKey.Equal(privateKey), nil
}

// Set sets the underlying private key inside the scalar to the private key of the provided scalar
func (ms *mldsaScalar) Set(s crypto.Scalar) error {
	privateKey, err := getPrivateKeyFromScalar(s)
	if err != nil {
		return err
	}

	ms.PrivateKey = privateKey
	return nil
}

// Clone creates a new Scalar with same value as receiver. The underlying key is immutable, so it can be shared
func (ms *mldsaScalar) Clone() crypto.Scalar {
	return &mldsaScalar{ms.PrivateKey}
}

// GetUnderlyingObj returns the object the implementation wraps
func (ms *mldsaScalar) GetUnderlyingObj() interface{} {
	return ms.PrivateKey
}

// MarshalBinary returns the 32 bytes seed of the private key
func (ms *mldsaScalar) MarshalBinary() ([]byte, error) {
	if ms.PrivateKey == nil {
		return nil, crypto.ErrInvalidPrivateKey
	}

	return ms.Bytes(), nil
}

// UnmarshalBinary decodes a private key from its 32 bytes seed and sets the receiver to this value
func (ms *mldsaScalar) UnmarshalBinary(s []byte) error {
	if len(s) != mldsa.PrivateKeySize {
		return crypto.ErrWrongPrivateKeySize
	}

	privateKey, err := mldsa.NewPrivateKey(params, s)
	if err != nil {
		return crypto.ErrInvalidPrivateKey
	}

	ms.PrivateKey = privateKey
	return nil
}

// SetInt64 is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) SetInt64(_ int64) {
	log.Error("mldsaScalar", "message", "SetInt64 for mldsaScalar is not implemented, should not be called")
}

// Zero is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Zero() crypto.Scalar {
	log.Error("mldsaScalar", "message", "Zero for mldsaScalar is not implemented, should not be called")
	return nil
}

// Add is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Add(_ crypto.Scalar) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Add for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Sub is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Sub(_ crypto.Scalar) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Sub for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Neg is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Neg() crypto.Scalar {
	log.Error("mldsaScalar", "message", "Neg for mldsaScalar is not implemented, should not be called")
	return nil
}

// One is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) One() crypto.Scalar {
	log.Error("mldsaScalar", "message", "One for mldsaScalar is not implemented, should not be called")
	return nil
}

// Mul is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Mul(_ crypto.Scalar) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Mul for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Div is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Div(_ crypto.Scalar) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Div for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Inv is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Inv(_ crypto.Scalar) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Inv for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Pick is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) Pick() (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "Pick for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// SetBytes is not needed for this use case, should be removed if possible
func (ms *mldsaScalar) SetBytes(_ []byte) (crypto.Scalar, error) {
	log.Error("mldsaScalar", "message", "SetBytes for mldsaScalar is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// IsInterfaceNil returns true if there is no value under the interface
func (ms *mldsaScalar) IsInterfaceNil() bool {
	return ms == nil
}

func getPrivateKeyFromScalar(s crypto.Scalar) (*mldsa.PrivateKey, error) {
	if check.IfNil(s) {
		return nil, crypto.ErrNilParam
	}

	privateKey, ok := s.GetUnderlyingObj().(*mldsa.PrivateKey)
	if !ok || privateKey == nil {
		return nil, crypto.ErrInvalidPrivateKey
	}

	return privateKey, nil
}
