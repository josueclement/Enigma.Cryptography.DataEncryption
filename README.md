# Enigma.Cryptography.DataEncryption

[![NuGet](https://img.shields.io/nuget/v/Enigma.Cryptography.DataEncryption.svg)](https://www.nuget.org/packages/Enigma.Cryptography.DataEncryption)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A .NET library built on top of [`Enigma.Cryptography`](https://www.nuget.org/packages/Enigma.Cryptography) that provides stream-based encryption and decryption services.

All services share the same `Stream`-in / `Stream`-out API with optional `IProgress<int>` and `CancellationToken` support. Every encrypted blob starts with a binary header that embeds all parameters needed for decryption (cipher, KDF settings, nonce, etc.), so no out-of-band metadata is required.

> **What's new in 1.3** — upgraded to `Enigma.Cryptography` 5.0.0 and added a `net10.0` target (backward-compatible with data produced by earlier versions). See the [release notes](RELEASENOTES.md).

## Target frameworks

`netstandard2.0`, `net8.0`, `net10.0`

## Available services

| Service | Key derivation / exchange |
|---|---|
| `Pbkdf2DataEncryptionService` | PBKDF2 (password as `string`) |
| `Argon2DataEncryptionService` | Argon2id (password as `byte[]`) |
| `RsaDataEncryptionService` | RSA public/private key pair |
| `MLKemDataEncryptionService` | ML-KEM-1024 (post-quantum KEM) |

## Ciphers

All services support the following symmetric ciphers operating in GCM mode:

| `Cipher` enum value | Identifier byte |
|---|---|
| `Aes256Gcm` | `0x01` |
| `Twofish256Gcm` | `0x02` |
| `Serpent256Gcm` | `0x03` |
| `Camellia256Gcm` | `0x04` |

---

## Pbkdf2DataEncryptionService

Password-based encryption using PBKDF2-HMAC-SHA256.

### Encryption process

1. Generate a random 16-byte salt and a random 12-byte nonce.
2. Derive a 32-byte key with PBKDF2 from the password, salt, and iteration count.
3. Write the header to the output stream.
4. Encrypt the input stream into the output stream using the selected cipher in GCM mode.
5. Clear the key from memory.

### Decryption process

1. Read and validate the common prefix (identifier, type, version) from the input stream.
2. Dispatch to the version-specific decryption handler based on the version byte.
3. Read the version-specific header fields (cipher, nonce, salt, iteration count).
4. Derive the 32-byte key with PBKDF2 using the password, salt, and iteration count from the header.
5. Decrypt the input stream into the output stream.
6. Clear the key from memory.

### Usage

```csharp
var service = new Pbkdf2DataEncryptionService();

// Encrypt
await service.EncryptAsync(inputStream, outputStream, Cipher.Aes256Gcm, "password", iterations: 100_000);

// Decrypt
await service.DecryptAsync(inputStream, outputStream, "password");
```

### Binary format

| Field | Size (bytes) | Description |
|---|---|---|
| Identifier | 2 | `0xec 0xde` — library magic bytes |
| Encryption type | 1 | `0x01` — PBKDF2 |
| Version | 1 | `0x01` |
| Cipher | 1 | Cipher identifier |
| Nonce | 12 | Random nonce for GCM |
| Salt | 16 | Random salt for PBKDF2 |
| Iterations | 4 (Int32) | PBKDF2 iteration count |
| Encrypted data | variable | GCM-encrypted payload |

---

## Argon2DataEncryptionService

Password-based encryption using Argon2id.

### Encryption process

1. Generate a random 16-byte salt and a random 12-byte nonce.
2. Derive a 32-byte key with Argon2id from the password, salt, and cost parameters.
3. Write the header to the output stream.
4. Encrypt the input stream into the output stream using the selected cipher in GCM mode.
5. Clear the key from memory.

### Decryption process

1. Read and validate the common prefix (identifier, type, version) from the input stream.
2. Dispatch to the version-specific decryption handler based on the version byte.
3. Read the version-specific header fields (cipher, nonce, salt, cost parameters).
4. Derive the 32-byte key with Argon2id using the password and cost parameters from the header.
5. Decrypt the input stream into the output stream.
6. Clear the key from memory.

### Usage

```csharp
var service = new Argon2DataEncryptionService();

// Encrypt
await service.EncryptAsync(inputStream, outputStream, Cipher.Aes256Gcm, passwordBytes);

// Decrypt
await service.DecryptAsync(inputStream, outputStream, passwordBytes);
```

### Binary format

| Field | Size (bytes) | Description |
|---|---|---|
| Identifier | 2 | `0xec 0xde` — library magic bytes |
| Encryption type | 1 | `0x02` — Argon2id |
| Version | 1 | `0x01` |
| Cipher | 1 | Cipher identifier |
| Nonce | 12 | Random nonce for GCM |
| Salt | 16 | Random salt for Argon2id |
| Iterations | 4 (Int32) | Argon2id iteration count |
| Parallelism | 4 (Int32) | Argon2id parallelism factor |
| Memory pow2 | 4 (Int32) | Argon2id memory cost (power of two) |
| Encrypted data | variable | GCM-encrypted payload |

---

## RsaDataEncryptionService

Hybrid encryption using an RSA public/private key pair to protect a random symmetric key.

### Encryption process

1. Generate a random 32-byte symmetric key and a random 12-byte nonce.
2. Compute a 16-byte key fingerprint: first 16 bytes of SHA-256 over the public key's SubjectPublicKeyInfo DER encoding.
3. Encrypt the symmetric key with the RSA public key.
4. Write the header to the output stream.
5. Encrypt the input stream into the output stream using the selected cipher in GCM mode.
6. Clear the symmetric key from memory.

### Decryption process

1. Read and validate the common prefix (identifier, type, version) from the input stream.
2. Dispatch to the version-specific decryption handler based on the version byte.
3. Read the version-specific header fields (cipher, key fingerprint, nonce, encrypted key).
4. Validate that the supplied private key matches the fingerprint stored in the header. Throws `InvalidOperationException` if they do not match.
5. Decrypt the encrypted symmetric key with the RSA private key.
6. Decrypt the input stream into the output stream.
7. Clear the symmetric key from memory.

### Usage

```csharp
var rsa = new PublicKeyServiceFactory().CreateRsaService();
var keyPair = rsa.GenerateKeyPair(4096);

var service = new RsaDataEncryptionService();

// Encrypt
await service.EncryptAsync(inputStream, outputStream, Cipher.Aes256Gcm, keyPair.Public);

// Decrypt — throws InvalidOperationException if the wrong private key is supplied
await service.DecryptAsync(inputStream, outputStream, keyPair.Private);
```

### Binary format

| Field | Size (bytes) | Description |
|---|---|---|
| Identifier | 2 | `0xec 0xde` — library magic bytes |
| Encryption type | 1 | `0x03` — RSA |
| Version | 1 | `0x02` |
| Cipher | 1 | Cipher identifier |
| Key fingerprint | 16 | First 16 bytes of SHA-256 of the RSA public key's SPKI DER encoding |
| Nonce | 12 | Random nonce for GCM |
| Encrypted key length | 4 (Int32) | Length of the RSA-encrypted symmetric key |
| Encrypted key | variable | RSA-encrypted symmetric key |
| Encrypted data | variable | GCM-encrypted payload |

---

## MLKemDataEncryptionService

Post-quantum hybrid encryption using ML-KEM-1024 (NIST FIPS 203) for key encapsulation, combined with a symmetric block cipher for data encryption.

### Encryption process

1. Generate a random 12-byte nonce.
2. Compute a 16-byte key fingerprint: first 16 bytes of SHA-256 over the public key's encoded bytes.
3. Encapsulate a shared secret from the ML-KEM-1024 public key, producing an encapsulation and a 32-byte secret.
4. Write the header to the output stream.
5. Encrypt the input stream into the output stream using the selected cipher in GCM mode with the shared secret as the key.
6. Clear the secret from memory.

### Decryption process

1. Read and validate the common prefix (identifier, type, version) from the input stream.
2. Dispatch to the version-specific decryption handler based on the version byte.
3. Read the version-specific header fields (cipher, key fingerprint, nonce, encapsulation).
4. Validate that the supplied private key matches the fingerprint stored in the header. Throws `InvalidOperationException` if they do not match.
5. Decapsulate the shared secret from the encapsulation using the ML-KEM-1024 private key.
6. Decrypt the input stream into the output stream.
7. Clear the secret from memory.

### Usage

```csharp
var mlKem = new MLKemServiceFactory().CreateKem1024Service();
var keyPair = mlKem.GenerateKeyPair();

var service = new MLKemDataEncryptionService();

// Encrypt
await service.EncryptAsync(inputStream, outputStream, Cipher.Aes256Gcm, keyPair.Public);

// Decrypt — throws InvalidOperationException if the wrong private key is supplied
await service.DecryptAsync(inputStream, outputStream, keyPair.Private);
```

### Binary format

| Field | Size (bytes) | Description |
|---|---|---|
| Identifier | 2 | `0xec 0xde` — library magic bytes |
| Encryption type | 1 | `0x04` — ML-KEM |
| Version | 1 | `0x02` |
| Cipher | 1 | Cipher identifier |
| Key fingerprint | 16 | First 16 bytes of SHA-256 of the ML-KEM public key's encoded bytes |
| Nonce | 12 | Random nonce for GCM |
| Encapsulation length | 4 (Int32) | Length of the ML-KEM encapsulation |
| Encapsulation | variable | ML-KEM encapsulation |
| Encrypted data | variable | GCM-encrypted payload |

---

## Command line (`enigma-encrypt`)

A cross-platform command-line front end (assembly `enigma-encrypt`) that exposes key generation, encryption, and decryption from the shell. It is a thin adapter over the library — the CLI only parses arguments, prints output, and maps results to script-friendly exit codes — so the binary format above is exactly what it reads and writes.

### Commands

**`keygen`** — generate an RSA or ML-KEM key pair and save it as PEM.

| Option | Required | Description |
|---|---|---|
| `--algorithm` / `-a` | yes | `rsa` or `ml-kem` |
| `--rsa-size` | no | RSA key size in bits: `2048`, `3072` (default), `4096`, `8192`. Ignored for `ml-kem`. |
| `--public` | yes | output path for the public key (PEM, unencrypted) |
| `--private` | yes | output path for the private key (PEM) |
| `--password` | no | when set, the private key is encrypted (AES-256-CBC) |

**`encrypt`** — encrypt a file.

| Option | Required | Description |
|---|---|---|
| `--method` | yes | `pbkdf2`, `argon2`, `rsa`, or `ml-kem` |
| `--cipher` | no | `aes` (default), `twofish`, `serpent`, or `camellia` (all GCM) |
| `--in` | yes | input file path |
| `--out` | yes | output file path (created/overwritten) |
| `--password` | for `pbkdf2`/`argon2` | password to derive the key from |
| `--iterations` | no | PBKDF2 iteration count (**PBKDF2 only**; ignored for other methods). Defaults to the library default. |
| `--key` | for `rsa`/`ml-kem` | public key PEM path |

**`decrypt`** — decrypt a file. The method and cipher are read from the file header, so there are no `--method`/`--cipher` options.

| Option | Required | Description |
|---|---|---|
| `--in` | yes | input file path |
| `--out` | yes | output file path (created/overwritten) |
| `--password` | for password-based files | password (PBKDF2/Argon2) |
| `--key` | for RSA/ML-KEM files | private key PEM path |
| `--key-password` | no | password protecting an encrypted private key PEM |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | decryption/authentication failure — wrong password, wrong private key, or tampered ciphertext |
| `2` | usage error, missing/unreadable file, corrupt or unsupported header, or any other failure |

### Example

```bash
# Password-based (PBKDF2)
enigma-encrypt encrypt --method pbkdf2 --in secret.txt --out secret.enc --password "s3cret"
enigma-encrypt decrypt --in secret.enc --out secret.dec --password "s3cret"

# Hybrid public-key (RSA)
enigma-encrypt keygen --algorithm rsa --rsa-size 3072 --public pub.pem --private priv.pem
enigma-encrypt encrypt --method rsa --key pub.pem --in secret.txt --out secret.enc
enigma-encrypt decrypt --key priv.pem --in secret.enc --out secret.dec
```

### Building a native binary

The CLI is published per runtime identifier (RID) as a self-contained executable:

```bash
dotnet publish src/Enigma.Cryptography.DataEncryption.Cli -c Release -r win-x64   --self-contained
dotnet publish src/Enigma.Cryptography.DataEncryption.Cli -c Release -r linux-x64 --self-contained
dotnet publish src/Enigma.Cryptography.DataEncryption.Cli -c Release -r osx-arm64 --self-contained
```

The produced `enigma-encrypt` (or `enigma-encrypt.exe` on Windows) is found under the project's `bin/Release/net10.0/<rid>/publish/` directory.

---

## Desktop application (Enigma Data Encryption)

A graphical desktop front end (Avalonia) that exposes key generation, encryption, and decryption in a windowed UI. Like the CLI, it is a thin front end over the library — it reads and writes exactly the binary format documented above.

### Installing (Windows)

A Windows installer is produced from the WixSharp MSI profile under `msiProfiles/` (`EnigmaDataEncryption.msiprofile.1.3.0.json`). The MSI is **framework-dependent**, so the target machine needs the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) installed. It installs per-machine and adds **Enigma Data Encryption** shortcuts to the Desktop and the Start menu.

### Running from source

```bash
dotnet run --project src/Enigma.Cryptography.DataEncryption.Desktop
```

The build output executable is `EnigmaDataEncryption.exe`.
