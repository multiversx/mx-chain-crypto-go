package mldsa

import (
	"crypto/cipher"
	"crypto/mldsa"

	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-logger-go"
)

var log = logger.GetOrCreate("crypto/signing/mldsa")

var _ crypto.Group = (*suiteMLDSA44)(nil)
var _ crypto.Random = (*suiteMLDSA44)(nil)
var _ crypto.Suite = (*suiteMLDSA44)(nil)

// MLDSA44 is the string representation of the ML-DSA-44 scheme
const MLDSA44 = "ML-DSA-44"

var params = mldsa.MLDSA44()

type suiteMLDSA44 struct{}

// NewMLDSA44 returns a wrapper over the post-quantum ML-DSA-44 signature scheme (FIPS 204)
func NewMLDSA44() *suiteMLDSA44 {
	return &suiteMLDSA44{}
}

// CreateKeyPair returns a pair of ML-DSA-44 keys
func (s *suiteMLDSA44) CreateKeyPair() (crypto.Scalar, crypto.Point) {
	privateKey, err := mldsa.GenerateKey(params)
	if err != nil {
		panic("could not create ML-DSA-44 key pair: " + err.Error())
	}

	return &mldsaScalar{privateKey}, &mldsaPoint{privateKey.PublicKey()}
}

// CreatePoint returns a newly created ML-DSA-44 public key
func (s *suiteMLDSA44) CreatePoint() crypto.Point {
	_, publicKey := s.CreateKeyPair()
	return publicKey
}

// CreatePointForScalar returns the public key corresponding to the provided private key
func (s *suiteMLDSA44) CreatePointForScalar(scalar crypto.Scalar) (crypto.Point, error) {
	privateKey, ok := scalar.GetUnderlyingObj().(*mldsa.PrivateKey)
	if !ok || privateKey == nil {
		return nil, crypto.ErrInvalidPrivateKey
	}

	return &mldsaPoint{privateKey.PublicKey()}, nil
}

// String returns the string for the group
func (s *suiteMLDSA44) String() string {
	return MLDSA44
}

// ScalarLen returns the length of the ML-DSA private key seed
func (s *suiteMLDSA44) ScalarLen() int {
	return mldsa.PrivateKeySize
}

// CreateScalar creates a new Scalar which represents the ML-DSA-44 private key
func (s *suiteMLDSA44) CreateScalar() crypto.Scalar {
	privateKey, _ := s.CreateKeyPair()
	return privateKey
}

// PointLen returns the number of bytes of the ML-DSA-44 public key
func (s *suiteMLDSA44) PointLen() int {
	return mldsa.MLDSA44PublicKeySize
}

// GetUnderlyingSuite returns nothing because this is not a wrapper over another suite implementation
func (s *suiteMLDSA44) GetUnderlyingSuite() interface{} {
	log.Warn("suiteMLDSA44",
		"message", "calling GetUnderlyingSuite for suiteMLDSA44 which has no underlying suite")

	return nil
}

// CheckPointValid checks that the provided bytes are a valid ML-DSA-44 public key encoding
func (s *suiteMLDSA44) CheckPointValid(pointBytes []byte) error {
	if len(pointBytes) != s.PointLen() {
		return crypto.ErrInvalidParam
	}

	return (&mldsaPoint{}).UnmarshalBinary(pointBytes)
}

// RandomStream returns nothing
func (s *suiteMLDSA44) RandomStream() cipher.Stream {
	log.Debug("suiteMLDSA44",
		"message", "calling RandomStream for suiteMLDSA44 - this function should not be used")

	return nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (s *suiteMLDSA44) IsInterfaceNil() bool {
	return s == nil
}
