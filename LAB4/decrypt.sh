#!/bin/bash

# Usage: ./decrypt.sh CIPHER PRIVKEY OUTPUT

if [ $# -ne 3 ]; then
    echo "Usage: $0 <cipher> <private_key> <output>"
    exit 1
fi

INPUT="$1"
PRIVKEY="$2"
OUTFILE="$3"

if [ ! -f "$INPUT" ]; then
    echo "[-] ERROR: Ciphertext file $INPUT not found."
    exit 1
fi

if [ ! -f "$PRIVKEY" ]; then
    echo "[-] ERROR: Private key file $PRIVKEY not found."
    exit 1
fi

echo "[+] Starting decryption of $INPUT using $PRIVKEY ..."

# Limpieza de restos anteriores
rm -f ephpub.pem iv.b64 ciphertext.b64 tag.b64 iv.bin ciphertext.bin tag.bin \
      secret.bin hash.bin k1.bin k2.bin data_mac.bin tag_verify.bin 2>/dev/null

# Extraer clave pública efímera (todo lo que va antes del bloque IV)
csplit -s -f part_ "$INPUT" "/-----BEGIN AES-128-CBC IV-----/"
mv part_00 ephpub.pem

# Extraer IV en base64
sed -n '/BEGIN AES-128-CBC IV/,/END AES-128-CBC IV/p' "$INPUT" \
    | sed '1d;$d' > iv.b64

# Extraer ciphertext en base64
sed -n '/BEGIN AES-128-CBC CIPHERTEXT/,/END AES-128-CBC CIPHERTEXT/p' "$INPUT" \
    | sed '1d;$d' > ciphertext.b64

# Extraer tag en base64
sed -n '/BEGIN SHA256-HMAC TAG/,/END SHA256-HMAC TAG/p' "$INPUT" \
    | sed '1d;$d' > tag.b64

# Convertir base64 -> binario
openssl enc -a -d -in iv.b64 -out iv.bin
openssl enc -a -d -in ciphertext.b64 -out ciphertext.bin
openssl enc -a -d -in tag.b64 -out tag.bin
echo "[+] Extracted IV, ciphertext and tag (binary)."

# Derivar secreto compartido con la clave privada dada y la pública efímera
openssl pkeyutl -inkey "$PRIVKEY" -peerkey ephpub.pem -derive -out secret.bin

# Hash del secreto -> k1/k2
openssl dgst -sha256 -binary secret.bin > hash.bin
head -c 16 hash.bin > k1.bin
tail -c 16 hash.bin > k2.bin

K1HEX=$(xxd -p -c 256 k1.bin)
K2HEX=$(xxd -p -c 256 k2.bin)
IVHEX=$(xxd -p -c 256 iv.bin)

# Verificar HMAC
cat iv.bin ciphertext.bin > data_mac.bin
cat data_mac.bin | openssl dgst -sha256 -mac HMAC -macopt hexkey:$K2HEX -binary > tag_verify.bin

if cmp -s tag_verify.bin tag.bin; then
    echo "[✓] HMAC verified: TAG OK"
else
    echo "[-] ERROR: HMAC verification FAILED"
    exit 1
fi

# Descifrar con AES-128-CBC
openssl enc -d -aes-128-cbc -K "$K1HEX" -iv "$IVHEX" -in ciphertext.bin -out "$OUTFILE"

echo "[+] Decrypted file: $OUTFILE"
echo "[✓] Decryption FINISHED."

