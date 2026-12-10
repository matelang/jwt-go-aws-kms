//go:build go1.27

package mockkms

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func TestMLDSASignInput(t *testing.T) {
	tests := []struct {
		name        string
		message     []byte
		messageType types.MessageType
		algorithm   types.SigningAlgorithmSpec
		wantErr     string
	}{
		{"raw", []byte("message"), types.MessageTypeRaw, types.SigningAlgorithmSpecMlDsaShake256, ""},
		{"raw at limit", make([]byte, maxRawMessageSize), types.MessageTypeRaw, types.SigningAlgorithmSpecMlDsaShake256, ""},
		{"raw over limit", make([]byte, maxRawMessageSize+1), types.MessageTypeRaw, types.SigningAlgorithmSpecMlDsaShake256, "limit"},
		{"external mu", make([]byte, muSize), types.MessageTypeExternalMu, types.SigningAlgorithmSpecMlDsaShake256, ""},
		{"external mu wrong size", make([]byte, 32), types.MessageTypeExternalMu, types.SigningAlgorithmSpecMlDsaShake256, "external mu"},
		{"digest", make([]byte, 32), types.MessageTypeDigest, types.SigningAlgorithmSpecMlDsaShake256, "unsupported message type"},
		{"wrong algorithm", []byte("message"), types.MessageTypeRaw, types.SigningAlgorithmSpecEcdsaSha256, "unsupported signing algorithm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMockKMS()
			id, err := m.GenerateKey(KeyTypeMLDSA44)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}

			_, err = m.Sign(context.Background(), &kms.SignInput{
				KeyId:            aws.String(id),
				Message:          tt.message,
				MessageType:      tt.messageType,
				SigningAlgorithm: tt.algorithm,
			})
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestMLDSAKeyTypes(t *testing.T) {
	tests := []struct {
		name    string
		keyType KeyType
		sigSize int
	}{
		{"ML-DSA-44", KeyTypeMLDSA44, 2420},
		{"ML-DSA-65", KeyTypeMLDSA65, 3309},
		{"ML-DSA-87", KeyTypeMLDSA87, 4627},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMockKMS()
			id, err := m.GenerateKey(tt.keyType)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}

			ctx := context.Background()
			out, err := m.Sign(ctx, &kms.SignInput{
				KeyId:            aws.String(id),
				Message:          []byte("message"),
				MessageType:      types.MessageTypeRaw,
				SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
			})
			if err != nil {
				t.Fatalf("signing: %v", err)
			}
			if len(out.Signature) != tt.sigSize {
				t.Errorf("signature size = %d, want %d", len(out.Signature), tt.sigSize)
			}

			v, err := m.Verify(ctx, &kms.VerifyInput{
				KeyId:            aws.String(id),
				Message:          []byte("message"),
				MessageType:      types.MessageTypeRaw,
				Signature:        out.Signature,
				SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
			})
			if err != nil || !v.SignatureValid {
				t.Errorf("verify = %v, %v, want valid", v, err)
			}

			if _, err := m.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(id)}); err != nil {
				t.Errorf("getting public key: %v", err)
			}
		})
	}
}
