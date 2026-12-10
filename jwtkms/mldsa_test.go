//go:build go1.27

package jwtkms

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/golang-jwt/jwt/v5"
	"github.com/matelang/jwt-go-aws-kms/v2/jwtkms/internal/mockkms"
)

// recordingKMS wraps a KMSClient. It counts GetPublicKey calls and records
// the message type of the last Sign call.
type recordingKMS struct {
	KMSClient
	getPublicKeyCalls atomic.Int32
	lastSignType      atomic.Value
}

func (r *recordingKMS) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	r.getPublicKeyCalls.Add(1)
	return r.KMSClient.GetPublicKey(ctx, in, optFns...)
}

func (r *recordingKMS) Sign(ctx context.Context, in *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error) {
	r.lastSignType.Store(in.MessageType)
	return r.KMSClient.Sign(ctx, in, optFns...)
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

func TestMLDSASigningMethod(t *testing.T) {
	small := jwt.MapClaims{"claim": "value"}
	large := jwt.MapClaims{"claim": strings.Repeat("x", 5000)}

	tests := []struct {
		name            string
		keyType         mockkms.KeyType
		signingMethod   *MLDSASigningMethod
		claims          jwt.MapClaims
		wantMessageType types.MessageType
	}{
		{"ML-DSA-44 raw", mockkms.KeyTypeMLDSA44, SigningMethodMLDSA44, small, types.MessageTypeRaw},
		{"ML-DSA-65 raw", mockkms.KeyTypeMLDSA65, SigningMethodMLDSA65, small, types.MessageTypeRaw},
		{"ML-DSA-87 raw", mockkms.KeyTypeMLDSA87, SigningMethodMLDSA87, small, types.MessageTypeRaw},
		{"ML-DSA-44 external mu", mockkms.KeyTypeMLDSA44, SigningMethodMLDSA44, large, types.MessageTypeExternalMu},
		{"ML-DSA-65 external mu", mockkms.KeyTypeMLDSA65, SigningMethodMLDSA65, large, types.MessageTypeExternalMu},
		{"ML-DSA-87 external mu", mockkms.KeyTypeMLDSA87, SigningMethodMLDSA87, large, types.MessageTypeExternalMu},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := mockkms.NewMockKMS()
			id, err := mock.GenerateKey(tt.keyType)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}
			client := &recordingKMS{KMSClient: mock}

			signed, err := jwt.NewWithClaims(tt.signingMethod, tt.claims).SignedString(NewKMSConfig(client, id, false))
			if err != nil {
				t.Fatalf("signing token: %v", err)
			}
			if got := client.lastSignType.Load(); got != tt.wantMessageType {
				t.Errorf("KMS Sign message type = %v, want %v", got, tt.wantMessageType)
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

			// The mock cannot verify an external mu, so only raw tokens go
			// to KMS here. TestMLDSAVerifyWithKMSExternalMu covers the rest.
			if tt.wantMessageType == types.MessageTypeRaw {
				if _, err := jwt.Parse(signed, func(*jwt.Token) (any, error) {
					return NewKMSConfig(client, id, true), nil
				}); err != nil {
					t.Fatalf("verifying token with KMS: %v", err)
				}
			}
		})
	}
}

// TestMLDSARawSignNeedsNoPublicKey checks that a short token is signed with
// kms:Sign alone, so existing signer IAM policies keep working.
func TestMLDSARawSignNeedsNoPublicKey(t *testing.T) {
	mock := mockkms.NewMockKMS()
	id, err := mock.GenerateKey(mockkms.KeyTypeMLDSA44)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	client := &recordingKMS{KMSClient: mock}

	if _, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{"claim": "value"}).SignedString(NewKMSConfig(client, id, false)); err != nil {
		t.Fatalf("signing token: %v", err)
	}
	if n := client.getPublicKeyCalls.Load(); n != 0 {
		t.Errorf("GetPublicKey calls = %d, want 0", n)
	}
}

// TestExternalMu checks externalMu against crypto/mldsa. A signature over our
// mu must verify as a signature over the message itself.
func TestExternalMu(t *testing.T) {
	tests := []struct {
		name    string
		params  mldsa.Parameters
		message []byte
	}{
		{"ML-DSA-44 empty", mldsa.MLDSA44(), nil},
		{"ML-DSA-44 short", mldsa.MLDSA44(), []byte("header.payload")},
		{"ML-DSA-65 long", mldsa.MLDSA65(), []byte(strings.Repeat("a", 10000))},
		{"ML-DSA-87 long", mldsa.MLDSA87(), []byte(strings.Repeat("b", 10000))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sk, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}

			mu := externalMu(sk.PublicKey(), tt.message)
			if len(mu) != mldsaMuSize {
				t.Fatalf("len(mu) = %d, want %d", len(mu), mldsaMuSize)
			}

			sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatalf("signing mu: %v", err)
			}
			if err := mldsa.Verify(sk.PublicKey(), tt.message, sig, nil); err != nil {
				t.Errorf("signature over mu does not verify over the message: %v", err)
			}
		})
	}
}

// verifyStubKMS answers Verify itself and records the input. All other calls
// go to the wrapped client.
type verifyStubKMS struct {
	KMSClient
	in *kms.VerifyInput
}

func (v *verifyStubKMS) Verify(_ context.Context, in *kms.VerifyInput, _ ...func(*kms.Options)) (*kms.VerifyOutput, error) {
	v.in = in
	return &kms.VerifyOutput{SignatureValid: true}, nil
}

func TestMLDSAVerifyWithKMSExternalMu(t *testing.T) {
	mock := mockkms.NewMockKMS()
	id, err := mock.GenerateKey(mockkms.KeyTypeMLDSA65)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	client := &verifyStubKMS{KMSClient: mock}

	message := strings.Repeat("x", kmsMaxRawMessageSize+1)
	if err := SigningMethodMLDSA65.Verify(message, []byte("sig"), NewKMSConfig(client, id, true)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	if client.in.MessageType != types.MessageTypeExternalMu {
		t.Errorf("message type = %v, want %v", client.in.MessageType, types.MessageTypeExternalMu)
	}
	want := externalMu(mockPublicKey(t, mock, id), []byte(message))
	if !slices.Equal(client.in.Message, want) {
		t.Errorf("KMS got message %x, want mu %x", client.in.Message, want)
	}
}

// TestMLDSAStaleCachedKey checks that a stale cached public key does not
// produce a bad signature. The signer must fetch the key again and re-sign.
func TestMLDSAStaleCachedKey(t *testing.T) {
	mock := mockkms.NewMockKMS()
	id, err := mock.GenerateKey(mockkms.KeyTypeMLDSA44)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	client := &recordingKMS{KMSClient: mock}

	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pubkeyCache.Add(id, other.PublicKey())
	t.Cleanup(func() { pubkeyCache.Delete(id) })

	signed, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{"claim": strings.Repeat("x", 5000)}).
		SignedString(NewKMSConfig(client, id, false))
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	if n := client.getPublicKeyCalls.Load(); n != 1 {
		t.Errorf("GetPublicKey calls = %d, want 1", n)
	}

	pub := mockPublicKey(t, mock, id)
	if _, err := jwt.Parse(signed, func(*jwt.Token) (any, error) { return pub, nil }); err != nil {
		t.Fatalf("verifying token: %v", err)
	}
}

func TestMLDSALocalKeys(t *testing.T) {
	sk44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	sk65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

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
		{"other ML-DSA-44 key", mustGenerate(t).PublicKey(), jwt.ErrSignatureInvalid},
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

func mustGenerate(t *testing.T) *mldsa.PrivateKey {
	t.Helper()

	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	return sk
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

			sk := mustGenerate(t)
			signed, err := jwt.NewWithClaims(SigningMethodMLDSA44, jwt.MapClaims{"claim": "value"}).SignedString(sk)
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
