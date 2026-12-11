# File-Encryption

# File Protection Utility

A command-line tool that encrypts a file with a password and restores it later.

## How it works

- The password is turned into a 256-bit key with PBKDF2-HMAC-SHA256, using a random 16-byte salt and 600,000 iterations.
- The file is encrypted with Fernet from the `cryptography` library (AES-128-CBC with HMAC-SHA256 for authentication).
- The encrypted file is the 16-byte salt followed by the Fernet token. The salt is needed to rebuild the key, and it is not secret.
- A wrong password fails Fernet's authentication check (`InvalidToken`). The program then prints an error and does not create an output file.
- No password or key is stored on disk or in the code.

## Setup

```bash
pip install cryptography
```

## Usage

```bash
python protect.py encrypt FILE [-o OUTPUT]
python protect.py decrypt FILE.enc [-o OUTPUT]
```

- `encrypt` asks for a password twice. Default output: `FILE.enc`.
- `decrypt` asks for the password once. Default output: the original name plus `.restored`.

Example (Windows PowerShell):

```powershell
python protect.py encrypt test_files\notes.txt -o test_files\notes.txt.enc
python protect.py decrypt test_files\notes.txt.enc -o test_files\notes_restored.txt
```

## Verification (SHA-256)

Test files are in `test_files/`, with expected hashes in `SHA256SUMS.txt`. The test files were created for this project and contain no personal data.

Compare hashes with:

| Platform | Command |
|---|---|
| Linux | `sha256sum notes.txt notes_restored.txt` |
| macOS | `shasum -a 256 notes.txt notes_restored.txt` |
| Windows (PowerShell) | `Get-FileHash notes_restored.txt -Algorithm SHA256` |

Results (Windows, Python 3.15, cryptography 51.0.1):

| File | Original SHA-256 | Restored SHA-256 | Match |
|---|---|---|---|
| notes.txt | 4388FAA8C6F6B17B399A316DA40080DD257AD4F8A54E2812165784D36F726994 | 4388FAA8C6F6B17B399A316DA40080DD257AD4F8A54E2812165784D36F726994 | Yes |
| image.png | 384006AB51C7C6B4BF96BD02436CC37E14A85CEBD49DA11EF24678B60FF84E3B | 384006AB51C7C6B4BF96BD02436CC37E14A85CEBD49DA11EF24678B60FF84E3B | Yes |
| data.csv | 221B9A6549D6CD07A76EA2C71A139B0417B087E4ADDC2F02377AF2351ECE7245 | 221B9A6549D6CD07A76EA2C71A139B0417B087E4ADDC2F02377AF2351ECE7245 | Yes |

Wrong password test: decrypting `notes.txt.enc` with an incorrect password printed
`Error: wrong password, or the file is damaged. No output file was created.`
No `wrong.txt` file was created.

## Security notes

- Use a strong, unique password. Anyone who knows it can decrypt the file.
- If the password is forgotten, the file cannot be recovered.
- Do not commit real passwords, private files, or `.enc` files of private data to the repository.
