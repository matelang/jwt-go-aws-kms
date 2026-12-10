//go:build !go1.27

package mockkms

import "github.com/aws/aws-sdk-go-v2/service/kms"

// Before Go 1.27 there is no crypto/mldsa, so the mock has no ML-DSA keys.

func generateMLDSAKey(KeyType) (any, bool, error) {
	return nil, false, nil
}

func signMLDSA(any, *kms.SignInput) (*kms.SignOutput, bool, error) {
	return nil, false, nil
}

func verifyMLDSA(any, *kms.VerifyInput) (*kms.VerifyOutput, bool, error) {
	return nil, false, nil
}

func mldsaPublicKey(any) any {
	return nil
}
