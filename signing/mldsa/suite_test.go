package mldsa

import (
	"crypto/mldsa"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewMLDSA44(t *testing.T) {
	suite := NewMLDSA44()
	assert.False(t, check.IfNil(suite))
	assert.Equal(t, MLDSA44, suite.String())
	assert.Equal(t, mldsa.PrivateKeySize, suite.ScalarLen())
	assert.Equal(t, mldsa.MLDSA44PublicKeySize, suite.PointLen())
	assert.Nil(t, suite.GetUnderlyingSuite())
	assert.Nil(t, suite.RandomStream())
}

func TestMLDSA44CreateKeyPair_ValidAndDifferentKeys(t *testing.T) {
	suite := NewMLDSA44()
	sk, pk := suite.CreateKeyPair()
	sk2, pk2 := suite.CreateKeyPair()

	assert.Equal(t, mldsa.MLDSA44(), pk.GetUnderlyingObj().(*mldsa.PublicKey).Parameters())
	eq, _ := sk.Equal(sk2)
	assert.False(t, eq)
	eq, _ = pk.Equal(pk2)
	assert.False(t, eq)

	assert.NotNil(t, suite.CreatePoint())
	assert.NotNil(t, suite.CreateScalar())
}

func TestMLDSA44CreatePointForScalar(t *testing.T) {
	suite := NewMLDSA44()
	sk, pk := suite.CreateKeyPair()

	derived, err := suite.CreatePointForScalar(sk)
	require.Nil(t, err)
	eq, _ := derived.Equal(pk)
	assert.True(t, eq)

	_, err = suite.CreatePointForScalar(&mock.ScalarMock{GetUnderlyingObjStub: func() interface{} { return "not a key" }})
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)
	_, err = suite.CreatePointForScalar(&mldsaScalar{})
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)
}

func TestMLDSA44CheckPointValid(t *testing.T) {
	suite := NewMLDSA44()
	pkBytes, _ := suite.CreatePoint().MarshalBinary()

	assert.Nil(t, suite.CheckPointValid(pkBytes))
	assert.Equal(t, crypto.ErrInvalidParam, suite.CheckPointValid(pkBytes[1:]))
	assert.Equal(t, crypto.ErrInvalidParam, suite.CheckPointValid(nil))

	sk65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	assert.Equal(t, crypto.ErrInvalidParam, suite.CheckPointValid(sk65.PublicKey().Bytes()))
}
