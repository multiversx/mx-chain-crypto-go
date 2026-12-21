package mldsa

import (
	"testing"

	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSAScalarEqual(t *testing.T) {
	suite := NewMLDSA44()
	scalar := suite.CreateScalar()

	_, err := scalar.Equal(nil)
	assert.Equal(t, crypto.ErrNilParam, err)
	_, err = scalar.Equal(&mock.ScalarMock{GetUnderlyingObjStub: func() interface{} { return "not a key" }})
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)
	_, err = scalar.Equal(&mldsaScalar{})
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)
	_, err = (&mldsaScalar{}).Equal(scalar)
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)

	eq, err := scalar.Equal(scalar)
	assert.Nil(t, err)
	assert.True(t, eq)
	eq, _ = scalar.Equal(suite.CreateScalar())
	assert.False(t, eq)
}

func TestMLDSAScalarSetAndClone(t *testing.T) {
	suite := NewMLDSA44()
	scalar := suite.CreateScalar()
	scalar2 := suite.CreateScalar()

	assert.Equal(t, crypto.ErrNilParam, scalar.Set(nil))

	require.Nil(t, scalar.Set(scalar2))
	eq, _ := scalar.Equal(scalar2)
	assert.True(t, eq)

	clone := scalar.Clone()
	eq, _ = clone.Equal(scalar)
	assert.True(t, eq)

	// changing the original after cloning must not change the clone
	_ = scalar.Set(suite.CreateScalar())
	eq, _ = clone.Equal(scalar2)
	assert.True(t, eq)
}

func TestMLDSAScalarMarshalUnmarshal(t *testing.T) {
	suite := NewMLDSA44()
	scalar := suite.CreateScalar()

	seed, err := scalar.MarshalBinary()
	require.Nil(t, err)
	assert.Len(t, seed, suite.ScalarLen())

	scalar2 := &mldsaScalar{}
	require.Nil(t, scalar2.UnmarshalBinary(seed))
	eq, _ := scalar.Equal(scalar2)
	assert.True(t, eq)

	assert.Equal(t, crypto.ErrWrongPrivateKeySize, scalar2.UnmarshalBinary(seed[1:]))
	assert.Equal(t, crypto.ErrWrongPrivateKeySize, scalar2.UnmarshalBinary(nil))
	eq, _ = scalar.Equal(scalar2)
	assert.True(t, eq, "failed unmarshal must keep the previous value")

	_, err = (&mldsaScalar{}).MarshalBinary()
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)
}

func TestMLDSAScalarUnmarshal_SameSeedSameKey(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7

	scalar1, scalar2 := &mldsaScalar{}, &mldsaScalar{}
	require.Nil(t, scalar1.UnmarshalBinary(seed))
	require.Nil(t, scalar2.UnmarshalBinary(seed))

	pk1, _ := NewMLDSA44().CreatePointForScalar(scalar1)
	pk2, _ := NewMLDSA44().CreatePointForScalar(scalar2)
	eq, _ := pk1.Equal(pk2)
	assert.True(t, eq)
}

func TestMLDSAScalarNotImplementedOperations(t *testing.T) {
	scalar := NewMLDSA44().CreateScalar()

	scalar.SetInt64(1)
	assert.Nil(t, scalar.Zero())
	assert.Nil(t, scalar.Neg())
	assert.Nil(t, scalar.One())
	for _, op := range []func(crypto.Scalar) (crypto.Scalar, error){scalar.Add, scalar.Sub, scalar.Mul, scalar.Div, scalar.Inv} {
		_, err := op(scalar)
		assert.Equal(t, crypto.ErrNotImplemented, err)
	}
	_, err := scalar.Pick()
	assert.Equal(t, crypto.ErrNotImplemented, err)
	_, err = scalar.SetBytes(nil)
	assert.Equal(t, crypto.ErrNotImplemented, err)
}
