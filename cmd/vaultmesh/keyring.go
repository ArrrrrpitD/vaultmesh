package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ArgonTime    = 1
	ArgonMemory  = 64 * 1024
	ArgonThreads = 4
	ArgonKeyLen  = 32
	SaltLen      = 16
)

type RawKeyBundle struct {
	Username    string `json:"username"`
	SignPriv    []byte `json:"sign_priv"`
	EncryptPriv []byte `json:"encrypt_priv"`
}

type VaultFile struct {
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func deriveKEK(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLen)
}

func SaveIdentity(user *User, password string) error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	vaultDir := filepath.Join(homeDir, ".vaultmesh")
	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		return err
	}

	bundle := RawKeyBundle{
		Username:    user.Name,
		SignPriv:    user.SignPriv,
		EncryptPriv: user.EncryptPriv.Bytes(),
	}
	plaintext, err := json.Marshal(bundle)
	if err != nil {
		return err
	}

	salt := secureRandomBytes(SaltLen)
	kek := deriveKEK(password, salt)

	cipher, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return err
	}
	nonce := secureRandomBytes(cipher.NonceSize())
	ciphertext := cipher.Seal(nil, nonce, plaintext, nil)

	vaultData := VaultFile{
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	fileBytes, err := json.MarshalIndent(vaultData, "", "  ")
	if err != nil {
		return err
	}

	vaultPath := filepath.Join(vaultDir, "identity.vault")
	return os.WriteFile(vaultPath, fileBytes, 0600)
}

func LoadIdentity(password string) (*User, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	vaultPath := filepath.Join(homeDir, ".vaultmesh", "identity.vault")

	fileBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read vault file (have you run 'vaultmesh init'?): %w", err)
	}

	var vault VaultFile
	if err := json.Unmarshal(fileBytes, &vault); err != nil {
		return nil, err
	}

	kek := deriveKEK(password, vault.Salt)
	cipher, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}

	plaintext, err := cipher.Open(nil, vault.Nonce, vault.Ciphertext, nil)
	if err != nil {
		return nil, errors.New("access denied: incorrect password or corrupted vault file")
	}

	var bundle RawKeyBundle
	if err := json.Unmarshal(plaintext, &bundle); err != nil {
		return nil, err
	}

	signPriv := ed25519.PrivateKey(bundle.SignPriv)
	signPub := signPriv.Public().(ed25519.PublicKey)

	encryptPriv, err := ecdh.X25519().NewPrivateKey(bundle.EncryptPriv)
	if err != nil {
		return nil, err
	}

	return &User{
		Name:        bundle.Username,
		SignPriv:    signPriv,
		SignPub:     signPub,
		EncryptPriv: encryptPriv,
		EncryptPub:  encryptPriv.PublicKey(),
	}, nil
}
