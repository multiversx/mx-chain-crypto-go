package singlesig_test

import (
	"crypto/mldsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/mock"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	mldsaSuite "github.com/multiversx/mx-chain-crypto-go/signing/mldsa"
	"github.com/multiversx/mx-chain-crypto-go/signing/mldsa/singlesig"
)

func TestMLDSA44Signer_SignVerifyAndSerialization(t *testing.T) {
	kg := signing.NewKeyGenerator(mldsaSuite.NewMLDSA44())
	sk, pk := kg.GeneratePair()
	signer := &singlesig.MLDSA44Signer{}
	msg := []byte("message to sign")

	sig, err := signer.Sign(sk, msg)
	require.Nil(t, err)
	assert.Len(t, sig, mldsa.MLDSA44SignatureSize)
	assert.Nil(t, signer.Verify(pk, msg, sig))
	assert.Equal(t, crypto.ErrSigNotValid, signer.Verify(pk, []byte("other message"), sig))

	_, otherPk := kg.GeneratePair()
	assert.Equal(t, crypto.ErrSigNotValid, signer.Verify(otherPk, msg, sig))

	// keys survive a bytes round trip and still verify
	skBytes, _ := sk.ToByteArray()
	pkBytes, _ := pk.ToByteArray()
	assert.Len(t, skBytes, mldsa.PrivateKeySize)
	assert.Len(t, pkBytes, mldsa.MLDSA44PublicKeySize)

	sk2, err := kg.PrivateKeyFromByteArray(skBytes)
	require.Nil(t, err)
	pk2, err := kg.PublicKeyFromByteArray(pkBytes)
	require.Nil(t, err)
	pk2Bytes, _ := sk2.GeneratePublic().ToByteArray()
	assert.Equal(t, pkBytes, pk2Bytes)

	sig2, err := signer.Sign(sk2, msg)
	require.Nil(t, err)
	assert.Nil(t, signer.Verify(pk2, msg, sig2))
	assert.Nil(t, kg.CheckPublicKeyValid(pkBytes))
}

func TestMLDSA44Signer_InvalidInputsShouldErr(t *testing.T) {
	kg := signing.NewKeyGenerator(mldsaSuite.NewMLDSA44())
	signer := &singlesig.MLDSA44Signer{}

	_, err := signer.Sign(nil, []byte("msg"))
	assert.Equal(t, crypto.ErrNilPrivateKey, err)
	assert.Equal(t, crypto.ErrNilPublicKey, signer.Verify(nil, []byte("msg"), nil))

	wrongScalar := &mock.ScalarMock{GetUnderlyingObjStub: func() interface{} { return "not a key" }}
	_, err = signer.Sign(&mock.PrivateKeyStub{ScalarStub: func() crypto.Scalar { return wrongScalar }}, []byte("msg"))
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)

	// an ML-DSA-65 key must not be accepted by the ML-DSA-44 signer
	sk65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	scalar65 := &mock.ScalarMock{GetUnderlyingObjStub: func() interface{} { return sk65 }}
	_, err = signer.Sign(&mock.PrivateKeyStub{ScalarStub: func() crypto.Scalar { return scalar65 }}, []byte("msg"))
	assert.Equal(t, crypto.ErrInvalidPrivateKey, err)

	_, err = kg.PrivateKeyFromByteArray([]byte("short"))
	assert.NotNil(t, err)
	_, err = kg.PublicKeyFromByteArray([]byte("short"))
	assert.NotNil(t, err)
	assert.NotNil(t, kg.CheckPublicKeyValid(make([]byte, 10)))
}
