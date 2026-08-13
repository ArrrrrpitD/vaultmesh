package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MagicHeader = "VLT1"
	ChunkSize   = 4 * 1024 * 1024
)

type FileMetadata struct {
	OriginalName string `json:"original_name"`
	FileSize     int64  `json:"file_size"`
}

func EncryptFileToDiskStreams(sender *User, recipientPub *ecdh.PublicKey, inputPath string, outputPath string) error {
	inFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("failed to open input file: %w", err)
	}
	defer inFile.Close()

	fi, err := inFile.Stat()
	if err != nil {
		return err
	}

	dek := secureRandomBytes(32)

	meta := FileMetadata{
		OriginalName: fi.Name(),
		FileSize:     fi.Size(),
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	metaCipher, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	metaNonce := secureRandomBytes(metaCipher.NonceSize())
	encryptedMeta := metaCipher.Seal(nil, metaNonce, metaBytes, []byte("metadata"))

	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ephemeralPub := ephemeralPriv.PublicKey()

	sharedSecret, err := ephemeralPriv.ECDH(recipientPub)
	if err != nil {
		return err
	}

	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("vaultmesh-dek-wrap"))
	wrappingKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, wrappingKey); err != nil {
		return err
	}

	dekCipher, err := chacha20poly1305.NewX(wrappingKey)
	if err != nil {
		return err
	}
	dekNonce := secureRandomBytes(dekCipher.NonceSize())
	encryptedDEK := dekCipher.Seal(nil, dekNonce, dek, nil)

	outFile, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	metaLenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(metaLenBuf, uint32(len(encryptedMeta)))

	manifest := bytes.Join([][]byte{
		[]byte(MagicHeader),
		sender.SignPub,
		ephemeralPub.Bytes(),
		dekNonce,
		encryptedDEK,
		metaNonce,
		metaLenBuf,
		encryptedMeta,
	}, []byte{})
	signature := ed25519.Sign(sender.SignPriv, manifest)

	outFile.WriteString(MagicHeader)
	outFile.Write(signature)            // 64 bytes
	outFile.Write(sender.SignPub)       // 32 bytes
	outFile.Write(ephemeralPub.Bytes()) // 32 bytes
	outFile.Write(dekNonce)             // 24 bytes
	outFile.Write(encryptedDEK)         // 48 bytes
	outFile.Write(metaNonce)            // 24 bytes
	outFile.Write(metaLenBuf)           // 4 bytes
	outFile.Write(encryptedMeta)

	chunkCipher, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}

	buffer := make([]byte, ChunkSize)
	var chunkIndex uint64 = 0

	for {
		bytesRead, err := inFile.Read(buffer)
		if bytesRead > 0 {
			chunkNonce := secureRandomBytes(chunkCipher.NonceSize())

			aad := make([]byte, 8)
			binary.BigEndian.PutUint64(aad, chunkIndex)

			encryptedChunk := chunkCipher.Seal(nil, chunkNonce, buffer[:bytesRead], aad)

			chunkLenBuf := make([]byte, 4)
			binary.BigEndian.PutUint32(chunkLenBuf, uint32(len(encryptedChunk)))

			if _, err := outFile.Write(chunkLenBuf); err != nil {
				return err
			}
			if _, err := outFile.Write(chunkNonce); err != nil {
				return err
			}
			if _, err := outFile.Write(encryptedChunk); err != nil {
				return err
			}

			chunkIndex++
		}

		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("error reading chunk %d: %w", chunkIndex, err)
		}
	}

	return nil
}

func DecryptFileFromDiskStreams(recipient *User, vaultPath string, outputDir string) (string, error) {
	inFile, err := os.Open(vaultPath)
	if err != nil {
		return "", fmt.Errorf("failed to open vault file: %w", err)
	}
	defer inFile.Close()

	magic := make([]byte, 4)
	if _, err := io.ReadFull(inFile, magic); err != nil || string(magic) != MagicHeader {
		return "", errors.New("invalid or unreadable header")
	}

	signature := make([]byte, 64)
	io.ReadFull(inFile, signature)

	senderSignPub := make([]byte, 32)
	io.ReadFull(inFile, senderSignPub)

	ephemeralPubBytes := make([]byte, 32)
	io.ReadFull(inFile, ephemeralPubBytes)

	dekNonce := make([]byte, 24)
	io.ReadFull(inFile, dekNonce)

	encryptedDEK := make([]byte, 48)
	io.ReadFull(inFile, encryptedDEK)

	metaNonce := make([]byte, 24)
	io.ReadFull(inFile, metaNonce)

	metaLenBuf := make([]byte, 4)
	io.ReadFull(inFile, metaLenBuf)
	metaLen := binary.BigEndian.Uint32(metaLenBuf)

	encryptedMeta := make([]byte, metaLen)
	io.ReadFull(inFile, encryptedMeta)

	manifest := bytes.Join([][]byte{
		[]byte(MagicHeader),
		senderSignPub,
		ephemeralPubBytes,
		dekNonce,
		encryptedDEK,
		metaNonce,
		metaLenBuf,
		encryptedMeta,
	}, []byte{})

	if !ed25519.Verify(ed25519.PublicKey(senderSignPub), manifest, signature) {
		return "", errors.New("security alert: signature verification failed")
	}

	ephemeralPub, err := ecdh.X25519().NewPublicKey(ephemeralPubBytes)
	if err != nil {
		return "", err
	}

	sharedSecret, err := recipient.EncryptPriv.ECDH(ephemeralPub)
	if err != nil {
		return "", err
	}

	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("vaultmesh-dek-wrap"))
	wrappingKey := make([]byte, 32)
	io.ReadFull(kdf, wrappingKey)

	dekCipher, err := chacha20poly1305.NewX(wrappingKey)
	if err != nil {
		return "", err
	}

	dek, err := dekCipher.Open(nil, dekNonce, encryptedDEK, nil)
	if err != nil {
		return "", errors.New("failed to decrypt DEK")
	}

	metaCipher, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return "", err
	}

	metaBytes, err := metaCipher.Open(nil, metaNonce, encryptedMeta, []byte("metadata"))
	if err != nil {
		return "", errors.New("failed to decrypt metadata")
	}

	var meta FileMetadata
	json.Unmarshal(metaBytes, &meta)

	restoredPath := fmt.Sprintf("%s/restored_%s", outputDir, meta.OriginalName)
	outFile, err := os.Create(restoredPath)
	if err != nil {
		return "", err
	}
	defer outFile.Close()

	chunkCipher, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return "", err
	}

	var chunkIndex uint64 = 0

	for {
		chunkLenBuf := make([]byte, 4)
		_, err := io.ReadFull(inFile, chunkLenBuf)
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("corrupted vault stream at chunk %d: %w", chunkIndex, err)
		}

		chunkLen := binary.BigEndian.Uint32(chunkLenBuf)
		chunkNonce := make([]byte, 24)
		io.ReadFull(inFile, chunkNonce)

		encryptedChunk := make([]byte, chunkLen)
		io.ReadFull(inFile, encryptedChunk)

		aad := make([]byte, 8)
		binary.BigEndian.PutUint64(aad, chunkIndex)

		plaintextChunk, err := chunkCipher.Open(nil, chunkNonce, encryptedChunk, aad)
		if err != nil {
			return "", fmt.Errorf("security alert: chunk %d is corrupted or out of order", chunkIndex)
		}

		outFile.Write(plaintextChunk)
		chunkIndex++
	}

	return restoredPath, nil
}
