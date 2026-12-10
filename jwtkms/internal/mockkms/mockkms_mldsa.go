//go:build go1.27

package mockkms

import (
	"crypto"
	"crypto/mldsa"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// maxRawMessageSize is the largest message that KMS accepts with
// MessageType RAW.
const maxRawMessageSize = 4096

// muSize is the size of an ML-DSA external mu, in bytes.
const muSize = 64

var keyTypeMLDSAParams = map[KeyType]mldsa.Parameters{
	KeyTypeMLDSA44: mldsa.MLDSA44(),
	KeyTypeMLDSA65: mldsa.MLDSA65(),
	KeyTypeMLDSA87: mldsa.MLDSA87(),
}

// generateMLDSAKey generates an ML-DSA key. It reports false if kt is not an
// ML-DSA key type.
func generateMLDSAKey(kt KeyType) (any, bool, error) {
	params, ok := keyTypeMLDSAParams[kt]
	if !ok {
		return nil, false, nil
	}

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, true, fmt.Errorf("generating key: %w", err)
	}

	return key, true, nil
}

// signMLDSA signs like KMS does for an ML_DSA_* key. It accepts a RAW message
// of up to 4096 bytes or a 64-byte EXTERNAL_MU, and rejects DIGEST. It
// reports false if key is not an ML-DSA key.
func signMLDSA(key any, in *kms.SignInput) (*kms.SignOutput, bool, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, false, nil
	}

	if in.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 {
		return nil, true, fmt.Errorf("unsupported signing algorithm %v for ML-DSA key", in.SigningAlgorithm)
	}

	var opts crypto.SignerOpts
	switch in.MessageType {
	case types.MessageTypeRaw:
		if len(in.Message) > maxRawMessageSize {
			return nil, true, fmt.Errorf("raw message is %d bytes, the limit is %d", len(in.Message), maxRawMessageSize)
		}

	case types.MessageTypeExternalMu:
		if len(in.Message) != muSize {
			return nil, true, fmt.Errorf("external mu is %d bytes, want %d", len(in.Message), muSize)
		}
		opts = crypto.MLDSAMu

	default:
		return nil, true, fmt.Errorf("unsupported message type %v for ML-DSA key", in.MessageType)
	}

	sig, err := sk.Sign(nil, in.Message, opts)
	if err != nil {
		return nil, true, fmt.Errorf("signing message: %w", err)
	}

	return &kms.SignOutput{Signature: sig}, true, nil
}

// verifyMLDSA verifies like KMS does for an ML_DSA_* key. crypto/mldsa cannot
// verify against an external mu, so the mock supports only RAW messages. It
// reports false if key is not an ML-DSA key.
func verifyMLDSA(key any, in *kms.VerifyInput) (*kms.VerifyOutput, bool, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, false, nil
	}

	if in.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 {
		return nil, true, fmt.Errorf("unsupported signing algorithm %v for ML-DSA key", in.SigningAlgorithm)
	}
	if in.MessageType != types.MessageTypeRaw {
		return nil, true, fmt.Errorf("mock supports only RAW verification for ML-DSA, got %v", in.MessageType)
	}
	if len(in.Message) > maxRawMessageSize {
		return nil, true, fmt.Errorf("raw message is %d bytes, the limit is %d", len(in.Message), maxRawMessageSize)
	}

	err := mldsa.Verify(sk.PublicKey(), in.Message, in.Signature, nil)

	return &kms.VerifyOutput{SignatureValid: err == nil}, true, nil
}

// mldsaPublicKey returns the public key of an ML-DSA key, or nil for any
// other key.
func mldsaPublicKey(key any) any {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil
	}

	return sk.PublicKey()
}
