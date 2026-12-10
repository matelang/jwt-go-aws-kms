//go:build go1.27

package jwtkms

import (
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/golang-jwt/jwt/v5"
)

// The ML-DSA signing methods. They exist only when the package is built with
// Go 1.27 or later, because crypto/mldsa first shipped in Go 1.27.
//
// The alg names come from RFC 9964 (ML-DSA for JOSE and COSE).
var (
	SigningMethodMLDSA44 *MLDSASigningMethod
	SigningMethodMLDSA65 *MLDSASigningMethod
	SigningMethodMLDSA87 *MLDSASigningMethod
)

// kmsMaxRawMessageSize is the largest message that KMS accepts with
// MessageType RAW.
const kmsMaxRawMessageSize = 4096

// ErrSigningStringTooLong is returned when an ML-DSA signing string is longer
// than the 4096 bytes that KMS signs or verifies directly. Local verification
// with an *mldsa.PublicKey has no such limit.
var ErrSigningStringTooLong = errors.New("jwtkms: ML-DSA signing string is longer than the 4096-byte KMS limit")

func init() {
	SigningMethodMLDSA44 = registerMLDSASigningMethod("ML-DSA-44", mldsa.MLDSA44())
	SigningMethodMLDSA65 = registerMLDSASigningMethod("ML-DSA-65", mldsa.MLDSA65())
	SigningMethodMLDSA87 = registerMLDSASigningMethod("ML-DSA-87", mldsa.MLDSA87())
}

func registerMLDSASigningMethod(alg string, params mldsa.Parameters) *MLDSASigningMethod {
	m := &MLDSASigningMethod{alg: alg, params: params}
	jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod {
		return m
	})

	return m
}

// MLDSASigningMethod is a jwt.SigningMethod for the post-quantum ML-DSA
// signature scheme (FIPS 204, RFC 9964). It signs with an AWS KMS ML_DSA_*
// key.
//
// The keyConfig can be one of these:
//   - *Config signs and verifies with AWS KMS, like the other methods.
//   - *mldsa.PublicKey verifies locally, without KMS.
//   - *mldsa.PrivateKey signs locally, without KMS.
//
// KMS signs the signing string as it is (MessageType RAW), so the signing
// string must be at most 4096 bytes. A longer one gives
// ErrSigningStringTooLong.
//
// golang-jwt has no ML-DSA method yet (golang-jwt/jwt#508), so this type does
// the local work with crypto/mldsa directly. When golang-jwt adds one, the
// local paths will delegate to it, like the ES, RS and PS methods do.
type MLDSASigningMethod struct {
	alg    string
	params mldsa.Parameters
}

func (m *MLDSASigningMethod) Alg() string {
	return m.alg
}

func (m *MLDSASigningMethod) Sign(signingString string, keyConfig any) ([]byte, error) {
	switch key := keyConfig.(type) {
	case *Config:
		return m.signWithKMS(key, []byte(signingString))

	case *mldsa.PrivateKey:
		if key.PublicKey().Parameters() != m.params {
			return nil, jwt.ErrInvalidKey
		}
		return key.Sign(nil, []byte(signingString), nil)

	default:
		return nil, jwt.ErrInvalidKeyType
	}
}

func (m *MLDSASigningMethod) Verify(signingString string, sig []byte, keyConfig any) error {
	switch key := keyConfig.(type) {
	case *Config:
		if key.verifyWithKMS {
			return m.verifyWithKMS(key, []byte(signingString), sig)
		}

		pub, err := m.kmsPublicKey(key)
		if err != nil {
			return err
		}
		return m.verifyLocally(pub, []byte(signingString), sig)

	case *mldsa.PublicKey:
		return m.verifyLocally(key, []byte(signingString), sig)

	default:
		return jwt.ErrInvalidKeyType
	}
}

func (m *MLDSASigningMethod) verifyLocally(pub *mldsa.PublicKey, message, sig []byte) error {
	if pub.Parameters() != m.params {
		return jwt.ErrInvalidKey
	}
	if len(sig) != m.params.SignatureSize() {
		return jwt.ErrSignatureInvalid
	}
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}

	return nil
}

func (m *MLDSASigningMethod) signWithKMS(cfg *Config, message []byte) ([]byte, error) {
	if len(message) > kmsMaxRawMessageSize {
		return nil, ErrSigningStringTooLong
	}

	signOutput, err := cfg.kmsClient.Sign(cfg.ctx, &kms.SignInput{
		KeyId:            aws.String(cfg.kmsKeyID),
		Message:          message,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("kms sign: %w", err)
	}

	if len(signOutput.Signature) != m.params.SignatureSize() {
		return nil, fmt.Errorf("kms sign: got a %d-byte signature, want %d bytes for %s",
			len(signOutput.Signature), m.params.SignatureSize(), m.alg)
	}

	return signOutput.Signature, nil
}

func (m *MLDSASigningMethod) verifyWithKMS(cfg *Config, message, sig []byte) error {
	if len(message) > kmsMaxRawMessageSize {
		return ErrSigningStringTooLong
	}

	verifyOutput, err := cfg.kmsClient.Verify(cfg.ctx, &kms.VerifyInput{
		KeyId:            aws.String(cfg.kmsKeyID),
		Message:          message,
		MessageType:      types.MessageTypeRaw,
		Signature:        sig,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return fmt.Errorf("kms verify: %w", err)
	}

	if !verifyOutput.SignatureValid {
		return jwt.ErrSignatureInvalid
	}

	return nil
}

// kmsPublicKey returns the cached public key of the KMS key in cfg, and
// checks that it is an ML-DSA key with the parameter set of m.
func (m *MLDSASigningMethod) kmsPublicKey(cfg *Config) (*mldsa.PublicKey, error) {
	key, err := cachedPublicKey(cfg)
	if err != nil {
		return nil, err
	}

	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != m.params {
		return nil, fmt.Errorf("kms key %s is not an %s key: %w", cfg.kmsKeyID, m.alg, jwt.ErrInvalidKey)
	}

	return pub, nil
}
