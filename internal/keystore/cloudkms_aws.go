// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha3"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// signAWS calls AWS KMS Sign API via aws-sdk-go-v2.
// The key URI stored in CloudKMSConfig is used as the KMS key ID (ARN, alias, or key ID).
func (s *CloudKMSSigner) signAWS(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cloudKMSCallTimeout)
	defer cancel()

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws kms: load config: %w", err)
	}

	client := kms.NewFromConfig(cfg)

	signingAlgo, err := awsSigningAlgorithm(s.publicKey, opts)
	if err != nil {
		return nil, fmt.Errorf("aws kms: unsupported key/hash combination: %w", err)
	}

	message, messageType := digest, types.MessageTypeDigest
	if pk, ok := s.publicKey.(*mldsa.PublicKey); ok {
		message, err = awsMLDSAMu(pk, digest, opts)
		if err != nil {
			return nil, fmt.Errorf("aws kms: %w", err)
		}
		messageType = types.MessageTypeExternalMu
	}

	out, err := client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.config.KeyURI,
		Message:          message,
		MessageType:      messageType,
		SigningAlgorithm: signingAlgo,
	})
	if err != nil {
		return nil, fmt.Errorf("aws kms: sign key %s: %w", s.keyID, err)
	}

	return out.Signature, nil
}

// awsSigningAlgorithm maps a Go public key + hash options to an AWS KMS signing algorithm.
func awsSigningAlgorithm(pub crypto.PublicKey, opts crypto.SignerOpts) (types.SigningAlgorithmSpec, error) {
	hash := opts.HashFunc()
	switch pub.(type) {
	case *mldsa.PublicKey:
		if hash == 0 || hash == crypto.MLDSAMu {
			return types.SigningAlgorithmSpecMlDsaShake256, nil
		}
	case *ecdsa.PublicKey:
		switch hash {
		case crypto.SHA256:
			return types.SigningAlgorithmSpecEcdsaSha256, nil
		case crypto.SHA384:
			return types.SigningAlgorithmSpecEcdsaSha384, nil
		case crypto.SHA512:
			return types.SigningAlgorithmSpecEcdsaSha512, nil
		}
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			_ = pss
			switch hash {
			case crypto.SHA256:
				return types.SigningAlgorithmSpecRsassaPssSha256, nil
			case crypto.SHA384:
				return types.SigningAlgorithmSpecRsassaPssSha384, nil
			case crypto.SHA512:
				return types.SigningAlgorithmSpecRsassaPssSha512, nil
			}
		}
		switch hash {
		case crypto.SHA256:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
		case crypto.SHA384:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
		case crypto.SHA512:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
		}
	}
	return "", fmt.Errorf("no matching algorithm for key type %T hash %v", pub, hash)
}

// awsMLDSAMu turns a whole message into the FIPS 204 external mu
// (Algorithm 7 lines 6-7, empty context): mu = SHAKE256(tr || 0 || 0 || M, 64)
// with tr = SHAKE256(pk, 64). KMS caps RAW messages at 4096 bytes and a
// certificate TBS can exceed that, so every ML-DSA sign goes as EXTERNAL_MU;
// the signature is identical to signing M directly (RFC 9881 section 8.1).
// A caller that already holds mu passes crypto.MLDSAMu and it goes through.
func awsMLDSAMu(pk *mldsa.PublicKey, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil {
		if _, ok := opts.(*mldsa.Options); ok {
			return nil, errors.New("ml-dsa context strings are not supported")
		}
		switch opts.HashFunc() {
		case 0:
		case crypto.MLDSAMu:
			if len(msg) != 64 {
				return nil, fmt.Errorf("ml-dsa mu must be 64 bytes, got %d", len(msg))
			}
			return msg, nil
		default:
			return nil, fmt.Errorf("ml-dsa signs whole messages, not %v digests", opts.HashFunc())
		}
	}
	tr := sha3.SumSHAKE256(pk.Bytes(), 64)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(tr)
	_, _ = h.Write([]byte{0, 0})
	_, _ = h.Write(msg)
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	return mu, nil
}
