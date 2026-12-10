//go:build go1.27

package jwtkms

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/golang-jwt/jwt/v5"
	"github.com/matelang/jwt-go-aws-kms/v2/jwtkms/internal/mockkms"
)

// recordingKMS wraps a KMSClient and counts the calls that go to KMS.
type recordingKMS struct {
	KMSClient
	getPublicKeyCalls atomic.Int32
	signCalls         atomic.Int32
	verifyCalls       atomic.Int32
}

func (r *recordingKMS) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	r.getPublicKeyCalls.Add(1)
	return r.KMSClient.GetPublicKey(ctx, in, optFns...)
}

func (r *recordingKMS) Sign(ctx context.Context, in *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error) {
	r.signCalls.Add(1)
	return r.KMSClient.Sign(ctx, in, optFns...)
}

func (r *recordingKMS) Verify(ctx context.Context, in *kms.VerifyInput, optFns ...func(*kms.Options)) (*kms.VerifyOutput, error) {
	r.verifyCalls.Add(1)
	return r.KMSClient.Verify(ctx, in, optFns...)
}

// mockPublicKey returns the ML-DSA public key of a mock KMS key.
func mockPublicKey(t *testing.T, client KMSClient, keyID string) *mldsa.PublicKey {
	t.Helper()

	out, err := client.GetPublicKey(context.Background(), &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		t.Fatalf("getting public key: %v", err)
	}
	key, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		t.Fatalf("parsing public key: %v", err)
	}
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("public key is %T, want *mldsa.PublicKey", key)
	}

	return pub
}

func mustGenerate(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()

	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	return sk
}

func TestMLDSASigningMethod(t *testing.T) {
	tests := []struct {
		name          string
		keyType       mockkms.KeyType
		signingMethod *MLDSASigningMethod
	}{
		{"ML-DSA-44", mockkms.KeyTypeMLDSA44, SigningMethodMLDSA44},
		{"ML-DSA-65", mockkms.KeyTypeMLDSA65, SigningMethodMLDSA65},
		{"ML-DSA-87", mockkms.KeyTypeMLDSA87, SigningMethodMLDSA87},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := mockkms.NewMockKMS()
			id, err := mock.GenerateKey(tt.keyType)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}
			client := &recordingKMS{KMSClient: mock}

			signed, err := jwt.NewWithClaims(tt.signingMethod, jwt.MapClaims{"claim": "value"}).
				SignedString(NewKMSConfig(client, id, false))
			if err != nil {
				t.Fatalf("signing token: %v", err)
			}

			// Signing a token needs kms:Sign only, so existing signer IAM
			// policies keep working.
			if n := client.getPublicKeyCalls.Load(); n != 0 {
				t.Errorf("GetPublicKey calls while signing = %d, want 0", n)
			}

			token, err := jwt.Parse(signed, func(*jwt.Token) (any, error) {
				return NewKMSConfig(client, id, false), nil
			})
			if err != nil {
				t.Fatalf("verifying token with cached KMS public key: %v", err)
			}
			if token.Method.Alg() != tt.signingMethod.Alg() {
				t.Errorf("alg = %q, want %q", token.Method.Alg(), tt.signingMethod.Alg())
			}

			pub := mockPublicKey(t, mock, id)
			if _, err := jwt.Parse(signed, func(*jwt.Token) (any, error) { return pub, nil }); err != nil {
				t.Fatalf("verifying token with *mldsa.PublicKey: %v", err)
			}

			if _, err := jwt.Parse(signed, func(*jwt.Token) (any, error) {
				return NewKMSConfig(client, id, true), nil
			}); err != nil {
				t.Fatalf("verifying token with KMS: %v", err)
			}
		})
	}
}

func TestMLDSASigningStringLimit(t *testing.T) {
	mock := mockkms.NewMockKMS()
	id, err := mock.GenerateKey(mockkms.KeyTypeMLDSA44)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	atLimit := strings.Repeat("x", kmsMaxRawMessageSize)
	overLimit := strings.Repeat("x", kmsMaxRawMessageSize+1)

	tests := []struct {
		name          string
		signingString string
		wantErr       error
		wantKMSCalls  int32
	}{
		{"at limit", atLimit, nil, 1},
		{"over limit", overLimit, ErrSigningStringTooLong, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name+", sign", func(t *testing.T) {
			client := &recordingKMS{KMSClient: mock}

			_, err := SigningMethodMLDSA44.Sign(tt.signingString, NewKMSConfig(client, id, false))
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
			if n := client.signCalls.Load(); n != tt.wantKMSCalls {
				t.Errorf("KMS Sign calls = %d, want %d", n, tt.wantKMSCalls)
			}
		})

		t.Run(tt.name+", verify with KMS", func(t *testing.T) {
			client := &recordingKMS{KMSClient: mock}

			// A locally signed signature isolates the KMS Verify limit from
			// the KMS Sign limit.
			sig, err := mustGenerate(t, mldsa.MLDSA44()).Sign(nil, []byte(tt.signingString), nil)
			if err != nil {
				t.Fatalf("signing: %v", err)
			}

			err = SigningMethodMLDSA44.Verify(tt.signingString, sig, NewKMSConfig(client, id, true))
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
			if n := client.verifyCalls.Load(); n != tt.wantKMSCalls {
				t.Errorf("KMS Verify calls = %d, want %d", n, tt.wantKMSCalls)
			}
		})
	}

	// Local verification has no size limit.
	t.Run("over limit, verify locally", func(t *testing.T) {
		sk := mustGenerate(t, mldsa.MLDSA44())
		sig, err := SigningMethodMLDSA44.Sign(overLimit, sk)
		if err != nil {
			t.Fatalf("signing: %v", err)
		}
		if err := SigningMethodMLDSA44.Verify(overLimit, sig, sk.PublicKey()); err != nil {
			t.Errorf("verify: %v", err)
		}
	})
}

func TestMLDSALocalKeys(t *testing.T) {
	sk44 := mustGenerate(t, mldsa.MLDSA44())
	sk65 := mustGenerate(t, mldsa.MLDSA65())

	signed, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{"claim": "value"}).SignedString(sk44)
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}

	tests := []struct {
		name    string
		key     any
		wantErr error
	}{
		{"matching public key", sk44.PublicKey(), nil},
		{"other ML-DSA-44 key", mustGenerate(t, mldsa.MLDSA44()).PublicKey(), jwt.ErrSignatureInvalid},
		{"ML-DSA-65 key", sk65.PublicKey(), jwt.ErrInvalidKey},
		{"private key", sk44, jwt.ErrInvalidKeyType},
		{"string", "key", jwt.ErrInvalidKeyType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jwt.Parse(signed, func(*jwt.Token) (any, error) { return tt.key, nil })
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}

	if _, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{}).SignedString(sk65); !errors.Is(err, jwt.ErrInvalidKey) {
		t.Errorf("signing with an ML-DSA-65 key: err = %v, want %v", err, jwt.ErrInvalidKey)
	}
}

func TestMLDSAWrongKMSKey(t *testing.T) {
	tests := []struct {
		name    string
		keyType mockkms.KeyType
	}{
		{"ECC key", mockkms.KeyTypeECCNISTP256},
		{"RSA key", mockkms.KeyTypeRSA2048},
		{"ML-DSA-65 key", mockkms.KeyTypeMLDSA65},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := mockkms.NewMockKMS()
			id, err := mock.GenerateKey(tt.keyType)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}

			signed, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{"claim": "value"}).
				SignedString(mustGenerate(t, mldsa.MLDSA44()))
			if err != nil {
				t.Fatalf("signing token: %v", err)
			}

			_, err = jwt.Parse(signed, func(*jwt.Token) (any, error) {
				return NewKMSConfig(mock, id, false), nil
			})
			if !errors.Is(err, jwt.ErrInvalidKey) {
				t.Errorf("err = %v, want %v", err, jwt.ErrInvalidKey)
			}
		})
	}
}

func TestMLDSATamperedSignature(t *testing.T) {
	mock := mockkms.NewMockKMS()
	id, err := mock.GenerateKey(mockkms.KeyTypeMLDSA44)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	sig, err := SigningMethodMLDSA44.Sign("header.payload", NewKMSConfig(mock, id, false))
	if err != nil {
		t.Fatalf("signing: %v", err)
	}

	tests := []struct {
		name          string
		signingString string
		sig           []byte
		verifyWithKMS bool
	}{
		{"changed payload, local", "header.payload2", sig, false},
		{"changed payload, KMS", "header.payload2", sig, true},
		{"short signature, local", "header.payload", sig[:len(sig)-1], false},
		{"flipped bit, local", "header.payload", flipFirstBit(sig), false},
		{"flipped bit, KMS", "header.payload", flipFirstBit(sig), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := SigningMethodMLDSA44.Verify(tt.signingString, tt.sig, NewKMSConfig(mock, id, tt.verifyWithKMS))
			if !errors.Is(err, jwt.ErrSignatureInvalid) {
				t.Errorf("err = %v, want %v", err, jwt.ErrSignatureInvalid)
			}
		})
	}
}

func flipFirstBit(b []byte) []byte {
	c := slices.Clone(b)
	c[0] ^= 1

	return c
}
