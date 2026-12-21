package mldsa

import (
	"crypto/mldsa"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-crypto-go"
)

var _ crypto.Point = (*mldsaPoint)(nil)

// mldsaPoint is a mapping over the crypto/mldsa public key.
// The group operations are not implemented since ML-DSA is lattice based, not curve based
type mldsaPoint struct {
	*mldsa.PublicKey
}

// Equal tests if receiver is equal with the Point p given as parameter.
func (mp *mldsaPoint) Equal(p crypto.Point) (bool, error) {
	if check.IfNil(p) {
		return false, crypto.ErrNilParam
	}

	other, ok := p.(*mldsaPoint)
	if !ok || mp.PublicKey == nil || other.PublicKey == nil {
		return false, crypto.ErrInvalidPublicKey
	}

	return mp.PublicKey.Equal(other.PublicKey), nil
}

// GetUnderlyingObj returns the object the implementation wraps
func (mp *mldsaPoint) GetUnderlyingObj() interface{} {
	return mp.PublicKey
}

// MarshalBinary converts the point into its byte array representation
func (mp *mldsaPoint) MarshalBinary() ([]byte, error) {
	if mp.PublicKey == nil {
		return nil, crypto.ErrInvalidPublicKey
	}

	return mp.Bytes(), nil
}

// UnmarshalBinary reconstructs a point from its byte array representation
func (mp *mldsaPoint) UnmarshalBinary(point []byte) error {
	publicKey, err := mldsa.NewPublicKey(params, point)
	if err != nil {
		return crypto.ErrInvalidPublicKey
	}

	mp.PublicKey = publicKey
	return nil
}

// Set sets the receiver equal to another Point p.
func (mp *mldsaPoint) Set(p crypto.Point) error {
	if check.IfNil(p) {
		return crypto.ErrNilParam
	}

	point, ok := p.(*mldsaPoint)
	if !ok {
		return crypto.ErrInvalidPublicKey
	}

	mp.PublicKey = point.PublicKey
	return nil
}

// Clone returns a clone of the receiver. The underlying key is immutable, so it can be shared
func (mp *mldsaPoint) Clone() crypto.Point {
	return &mldsaPoint{mp.PublicKey}
}

// Null is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Null() crypto.Point {
	log.Error("mldsaPoint", "message", "Null for mldsaPoint is not implemented, should not be called")
	return nil
}

// Base is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Base() crypto.Point {
	log.Error("mldsaPoint", "message", "Base for mldsaPoint is not implemented, should not be called")
	return nil
}

// Add is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Add(_ crypto.Point) (crypto.Point, error) {
	log.Error("mldsaPoint", "message", "Add for mldsaPoint is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Sub is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Sub(_ crypto.Point) (crypto.Point, error) {
	log.Error("mldsaPoint", "message", "Sub for mldsaPoint is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Neg is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Neg() crypto.Point {
	log.Error("mldsaPoint", "message", "Neg for mldsaPoint is not implemented, should not be called")
	return nil
}

// Mul is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Mul(_ crypto.Scalar) (crypto.Point, error) {
	log.Error("mldsaPoint", "message", "Mul for mldsaPoint is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// Pick is not needed for this use case, should be removed if possible
func (mp *mldsaPoint) Pick() (crypto.Point, error) {
	log.Error("mldsaPoint", "message", "Pick for mldsaPoint is not implemented, should not be called")
	return nil, crypto.ErrNotImplemented
}

// IsInterfaceNil returns true if there is no value under the interface
func (mp *mldsaPoint) IsInterfaceNil() bool {
	return mp == nil
}
