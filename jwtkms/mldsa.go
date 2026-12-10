//go:build go1.27

package jwtkms

import (
	"crypto/mldsa"
	"crypto/sha3"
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
// The alg names come from the IETF JOSE/COSE ML-DSA draft
// (draft-ietf-cose-dilithium).
var (
	SigningMethodMLDSA44 *MLDSASigningMethod
	SigningMethodMLDSA65 *MLDSASigningMethod
	SigningMethodMLDSA87 *MLDSASigningMethod
)

const (
	// kmsMaxRawMessageSize is the largest message that KMS accepts with
	// MessageType RAW. Longer signing strings go to KMS as an external mu.
	kmsMaxRawMessageSize = 4096

	// mldsaMuSize is the size of the ML-DSA message representative mu and of
	// the public key hash tr, in bytes (FIPS 204).
	mldsaMuSize = 64
)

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
// signature scheme (FIPS 204). It signs with an AWS KMS ML_DSA_* key.
//
// The keyConfig can be one of these:
//   - *Config signs and verifies with AWS KMS, like the other methods.
//   - *mldsa.PublicKey verifies locally, without KMS.
//   - *mldsa.PrivateKey signs locally, without KMS.
//
// golang-jwt has no ML-DSA method of its own, so this type does the local
// work with crypto/mldsa directly.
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

// signWithKMS signs message with the KMS key in cfg.
//
// A message of up to 4096 bytes goes to KMS as it is (MessageType RAW). This
// covers almost every JWT, and the signer needs only kms:Sign.
//
// A longer message goes to KMS as an external mu (MessageType EXTERNAL_MU).
// To compute mu, the signer needs the public key, so it also needs
// kms:GetPublicKey. A cached public key can be stale, for example after an
// alias moves to a new key. A stale key gives a wrong mu and a signature that
// nobody can verify. So signWithKMS verifies each external mu signature
// locally. If that check fails, it fetches the public key again and signs one
// more time.
func (m *MLDSASigningMethod) signWithKMS(cfg *Config, message []byte) ([]byte, error) {
	if len(message) <= kmsMaxRawMessageSize {
		return m.kmsSign(cfg, message, types.MessageTypeRaw)
	}

	sig, err := m.signExternalMu(cfg, message)
	if !errors.Is(err, jwt.ErrSignatureInvalid) {
		return sig, err
	}

	pubkeyCache.Delete(cfg.kmsKeyID)

	sig, err = m.signExternalMu(cfg, message)
	if err != nil {
		return nil, fmt.Errorf("kms sign with external mu: %w", err)
	}

	return sig, nil
}

func (m *MLDSASigningMethod) signExternalMu(cfg *Config, message []byte) ([]byte, error) {
	pub, err := m.kmsPublicKey(cfg)
	if err != nil {
		return nil, err
	}

	sig, err := m.kmsSign(cfg, externalMu(pub, message), types.MessageTypeExternalMu)
	if err != nil {
		return nil, err
	}

	if err := m.verifyLocally(pub, message, sig); err != nil {
		return nil, err
	}

	return sig, nil
}

func (m *MLDSASigningMethod) kmsSign(cfg *Config, message []byte, messageType types.MessageType) ([]byte, error) {
	signOutput, err := cfg.kmsClient.Sign(cfg.ctx, &kms.SignInput{
		KeyId:            aws.String(cfg.kmsKeyID),
		Message:          message,
		MessageType:      messageType,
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

// verifyWithKMS sends the signature to KMS for verification. Like
// signWithKMS, it sends a long message as an external mu, and this needs
// the public key.
func (m *MLDSASigningMethod) verifyWithKMS(cfg *Config, message, sig []byte) error {
	messageType := types.MessageTypeRaw
	if len(message) > kmsMaxRawMessageSize {
		pub, err := m.kmsPublicKey(cfg)
		if err != nil {
			return err
		}
		message = externalMu(pub, message)
		messageType = types.MessageTypeExternalMu
	}

	verifyOutput, err := cfg.kmsClient.Verify(cfg.ctx, &kms.VerifyInput{
		KeyId:            aws.String(cfg.kmsKeyID),
		Message:          message,
		MessageType:      messageType,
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

// externalMu computes the ML-DSA message representative mu for message,
// with an empty context string, as FIPS 204 Algorithm 2 and Algorithm 7
// define it:
//
//	tr = SHAKE256(pk, 64)
//	mu = SHAKE256(tr || 0x00 || 0x00 || message, 64)
//
// The two zero bytes are the domain separator for pure ML-DSA and the length
// of the empty context string. JOSE uses an empty context.
func externalMu(pub *mldsa.PublicKey, message []byte) []byte {
	tr := sha3.SumSHAKE256(pub.Bytes(), mldsaMuSize)

	h := sha3.NewSHAKE256()
	h.Write(tr)                 //nolint:errcheck
	h.Write([]byte{0x00, 0x00}) //nolint:errcheck
	h.Write(message)            //nolint:errcheck

	mu := make([]byte, mldsaMuSize)
	h.Read(mu) //nolint:errcheck

	return mu
}
