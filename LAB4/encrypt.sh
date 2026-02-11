#!/bin/bash

# Check input file
PLAINTEXT="message.txt"
if [ ! -f "$PLAINTEXT" ]; then
    echo "[-] ERROR: $PLAINTEXT not found."
    exit 1
fi

echo "[+] Starting encryption..."

# 1) Generate ephemeral private key
openssl genpkey -paramfile param.pem -out ephpkey.pem
echo "[+] Generated ephemeral private key: ephpkey.pem"

# 2) Extract ephemeral public key
openssl pkey -in ephpkey.pem -pubout -out ephpubkey.pem
echo "[+] Generated ephemeral public key: ephpubkey.pem"

# 3) Derive shared secret
openssl pkeyutl -inkey ephpkey.pem -peerkey jorge_pubkey.pem -derive -out secret.bin
echo "[+] Derived shared secret: secret.bin"

# 4) Hash secret -> hash.bin
openssl dgst -sha256 -binary secret.bin > hash.bin
echo "[+] Hashed secret: hash.bin"

# 5) Split into k1 (AES) and k2 (HMAC)
head -c 16 hash.bin > k1.bin
tail -c 16 hash.bin > k2.bin
echo "[+] Created k1.bin (AES) and k2.bin (HMAC)"

# Convert keys to hex
K1HEX=$(xxd -p -c 256 k1.bin)
echo "[+] AES key (hex): $K1HEX"

# 6) Generate IV
openssl rand 16 > iv.bin
IVHEX=$(xxd -p -c 256 iv.bin)
echo "[+] Generated IV: iv.bin"

# 7) AES-128-CBC encryption
openssl enc -aes-128-cbc -K "$K1HEX" -iv "$IVHEX" -in "$PLAINTEXT" -out ciphertext.bin
echo "[+] Encrypted ciphertext: ciphertext.bin"

# 8) Prepare mac input
cat iv.bin ciphertext.bin > data_mac.bin

# 9) Compute HMAC-SHA256 using k2
K2HEX=$(xxd -p -c 256 k2.bin)
cat data_mac.bin | openssl dgst -sha256 -mac HMAC -macopt hexkey:$K2HEX -binary > tag.bin
echo "[+] Generated HMAC tag: tag.bin"

# 10) Convert binary components to base64
openssl enc -a -in iv.bin -out iv.b64
openssl enc -a -in ciphertext.bin -out ciphertext.b64
openssl enc -a -in tag.bin -out tag.b64
echo "[+] Converted IV, ciphertext and tag to base64."

# 11) Build final PEM
OUTPUT="final_cipher.pem"
cat ephpubkey.pem > "$OUTPUT"

echo "-----BEGIN AES-128-CBC IV-----" >> "$OUTPUT"
cat iv.b64 >> "$OUTPUT"
echo "-----END AES-128-CBC IV-----" >> "$OUTPUT"

echo "-----BEGIN AES-128-CBC CIPHERTEXT-----" >> "$OUTPUT"
cat ciphertext.b64 >> "$OUTPUT"
echo "-----END AES-128-CBC CIPHERTEXT-----" >> "$OUTPUT"

echo "-----BEGIN SHA256-HMAC TAG-----" >> "$OUTPUT"
cat tag.b64 >> "$OUTPUT"
echo "-----END SHA256-HMAC TAG-----" >> "$OUTPUT"

echo "[+] Created final ciphertext file: $OUTPUT"
echo "[✓] Encryption FINISHED."

