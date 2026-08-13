# VaultMesh

VaultMesh is a zero-knowledge, end-to-end encrypted file exchange protocol and command-line interface. It is designed to facilitate secure data transfer over untrusted networks and relay infrastructure. 

By enforcing strict local-only cryptographic execution, VaultMesh guarantees confidentiality, integrity, and non-repudiation. The central relay server operates completely blind; it possesses no capability to decrypt payloads, forge identities, or access local key material.

## Abstract

Traditional file-sharing architectures often rely on transport-layer security (TLS) coupled with server-side encryption, requiring absolute trust in the hosting infrastructure. VaultMesh eliminates this trust requirement by utilizing a zero-knowledge envelope encryption model. Files are chunk-encrypted locally using symmetric authenticated encryption with associated data (AEAD), with keys derived via elliptic-curve Diffie-Hellman (ECDH) key exchange. Network transit authorization is handled purely via cryptographic request signing, removing the need for password-based server sessions.

## Cryptographic Primitives

VaultMesh relies on modern, standardized cryptographic primitives to ensure theoretical and practical security.

| Function | Algorithm | Purpose |
| :--- | :--- | :--- |
| **Symmetric Encryption** | XChaCha20-Poly1305 | Authenticated encryption with associated data (AEAD) for file payloads. |
| **Key Agreement** | X25519 | Elliptic-curve Diffie-Hellman (ECDH) for secure shared secret generation. |
| **Digital Signatures** | Ed25519 | High-speed, high-security request authentication to the relay server. |
| **Key Derivation** | HKDF (RFC 5869) | Expanding the X25519 shared secret into cryptographically secure symmetric keys. |
| **Local Key Sealing** | Argon2id (RFC 9106) | Memory-hard, side-channel resistant password hashing for local keyring protection. |

## Architecture & Security Model

The VaultMesh protocol strictly isolates cryptographic operations from network transit. The relay server acts solely as a blind broker.

```text
                      +-----------------------------+
                      |    Local Identity Vault     |
                      |   (Argon2id Encrypted)      |
                      +--------------+--------------+
                                     |
+------------------------+           |           +------------------------+
|     Sender (Client)    | <---------+---------> |   Recipient (Client)   |
+-----------+------------+                       +-----------+------------+
            |                                                |
            | 1. Derives shared secret via                   | 3. Retrieves payload & 
            |    recipient's X25519 public key               |    decrypts locally
            v                                                v
+-------------------------------------------------------------------------+
|                        VaultMesh Relay Server                           |
|                       (PostgreSQL + Storage)                            |
|                                                                         |
|  * Verifies Ed25519 signatures on all incoming requests                 |
|  * Persists blind AEAD ciphertext packages                              |
|  * Executes immediate deletion upon recipient retrieval                 |
+-------------------------------------------------------------------------+
```

### Security Guarantees
* **Untrusted Server Mitigation:** The relay server only stores public keys and AEAD ciphertexts. A full compromise of the server yields no plaintext data and no private key material.
* **Forward Secrecy:** Ephemeral nonces and salt structures ensure that individual payloads remain secure even if long-term statistical analysis is attempted.
* **Memory Exhaustion Resistance:** Encryption and network transit are implemented via fixed-size `io.Reader` and `io.Writer` stream buffers, ensuring stable memory consumption $O(1)$ regardless of file size $O(n)$.

## Security Guarantee Matrix

This matrix defines the visibility and state of cryptographic elements across the VaultMesh operational lifecycle.

| Cryptographic Element | Local Client Environment | Network Transit | Relay Server State |
| :--- | :--- | :--- | :--- |
| **Passphrase / KEK Material** | Ephemeral memory only | Not transmitted | Zero visibility |
| **Private Keying Material** | Encrypted at rest (Argon2id) | Not transmitted | Zero visibility |
| **Payload (File Content)** | Plaintext prior to encryption | Ciphertext (AEAD) | Ciphertext only |
| **Public Key Infrastructure** | Accessible | Transmitted in plaintext | Persisted in registry |

## Installation

### Option 1: Pre-compiled Binaries (Recommended)
Compiled binaries for Linux, macOS (Apple Silicon and Intel), and Windows are generated via automated CI/CD pipelines.

Download the latest release target for your architecture from the **[Releases Page](https://github.com/ArrrrrpitD/vaultmesh/releases)**.

```bash
# Example installation for Linux / macOS
chmod +x vaultmesh
sudo mv vaultmesh /usr/local/bin/
```

### Option 2: Compilation via Go Toolchain
If you have the Go environment configured, you can install the binary directly to your system path.

```bash
go install github.com/ArrrrrpitD/vaultmesh/cmd/vaultmesh@latest
```

### Option 3: Source Compilation
To audit and compile the source code manually:

```bash
git clone https://github.com/ArrrrrpitD/vaultmesh.git
cd vaultmesh/cmd/vaultmesh

go build -ldflags="-s -w" -o vaultmesh .
sudo mv vaultmesh /usr/local/bin/
```

## Protocol Usage

### Identity Initialization
Initialize a local cryptographic identity. This generates the necessary asymmetric keypairs, requests a passphrase for Argon2id derivation, and registers the public keys with the relay server.

```bash
vaultmesh init <username>
```

### Polling the Inbox
Query the relay server for pending encrypted payloads. The request is authorized via an Ed25519 signature.

```bash
vaultmesh inbox
```

### Encrypting and Transmitting
Encrypt a local file targeting a specific recipient's public key. The ciphertext is streamed to the relay server.

```bash
vaultmesh send <filepath> <recipient_username>
```

### Receiving and Decrypting
Download a ciphertext package from the relay server and decrypt it locally using the recipient's private X25519 key.

```bash
vaultmesh receive <package_id>
```

## Infrastructure Configuration

VaultMesh is configured by default to utilize a public relay server. For enterprise or strict-privacy environments, the relay server can be self-hosted.

### Deploying the Relay Server
1. Navigate to the `server/` directory.
2. Provision a PostgreSQL instance.
3. Configure the environment variables and execute the binary:
   ```bash
   export DATABASE_URL="postgres://user:password@localhost:5432/vaultmesh?sslmode=disable"
   export PORT="8080"
   
   go run main.go
   ```

### Overriding the Client Endpoint
To direct the VaultMesh client to communicate with a self-hosted relay server, define the following environment variable on the host machine:

```bash
export VAULTMESH_SERVER="https://your-private-relay.internal"
```

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.