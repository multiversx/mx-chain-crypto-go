package mldsa

import (
	"testing"

	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSAPointEqual(t *testing.T) {
	suite := NewMLDSA44()
	point := suite.CreatePoint()

	_, err := point.Equal(nil)
	assert.Equal(t, crypto.ErrNilParam, err)
	_, err = point.Equal(&mock.PointMock{})
	assert.Equal(t, crypto.ErrInvalidPublicKey, err)
	_, err = point.Equal(&mldsaPoint{})
	assert.Equal(t, crypto.ErrInvalidPublicKey, err)

	eq, err := point.Equal(point)
	assert.Nil(t, err)
	assert.True(t, eq)
	eq, _ = point.Equal(suite.CreatePoint())
	assert.False(t, eq)
}

func TestMLDSAPointSetAndClone(t *testing.T) {
	suite := NewMLDSA44()
	point := suite.CreatePoint()
	point2 := suite.CreatePoint()

	assert.Equal(t, crypto.ErrNilParam, point.Set(nil))
	assert.Equal(t, crypto.ErrInvalidPublicKey, point.Set(&mock.PointMock{}))

	require.Nil(t, point.Set(point2))
	eq, _ := point.Equal(point2)
	assert.True(t, eq)

	clone := point.Clone()
	eq, _ = clone.Equal(point)
	assert.True(t, eq)

	// changing the original after cloning must not change the clone
	_ = point.Set(suite.CreatePoint())
	eq, _ = clone.Equal(point2)
	assert.True(t, eq)
}

func TestMLDSAPointMarshalUnmarshal(t *testing.T) {
	suite := NewMLDSA44()
	point := suite.CreatePoint()

	pointBytes, err := point.MarshalBinary()
	require.Nil(t, err)
	assert.Len(t, pointBytes, suite.PointLen())

	point2 := &mldsaPoint{}
	require.Nil(t, point2.UnmarshalBinary(pointBytes))
	eq, _ := point.Equal(point2)
	assert.True(t, eq)

	assert.Equal(t, crypto.ErrInvalidPublicKey, point2.UnmarshalBinary(pointBytes[:10]))
	eq, _ = point.Equal(point2)
	assert.True(t, eq, "failed unmarshal must keep the previous value")

	_, err = (&mldsaPoint{}).MarshalBinary()
	assert.Equal(t, crypto.ErrInvalidPublicKey, err)
}

func TestMLDSAPointNotImplementedOperations(t *testing.T) {
	point := NewMLDSA44().CreatePoint()

	assert.Nil(t, point.Null())
	assert.Nil(t, point.(*mldsaPoint).Base())
	assert.Nil(t, point.Neg())
	_, err := point.Add(point)
	assert.Equal(t, crypto.ErrNotImplemented, err)
	_, err = point.Sub(point)
	assert.Equal(t, crypto.ErrNotImplemented, err)
	_, err = point.Mul(nil)
	assert.Equal(t, crypto.ErrNotImplemented, err)
	_, err = point.Pick()
	assert.Equal(t, crypto.ErrNotImplemented, err)
}
