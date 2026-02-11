#!/bin/bash
echo "======================================================================"
echo "ONE-PASS HMAC LENGTH EXTENSION ATTACK"
echo "----------------------------------------------------------------------"

echo "======================================================================"
echo "[PHASE 1] PREPARATION"
echo "----------------------------------------------------------------------"

# 1. Generate secret key (unknown to attacker)
KEY_LENGTH=16
echo -n "MySuperSecretKey" > key.dat

# 2. Create legitimate message
echo -n "Hello world!" > message1.dat

# 3. Compute valid HMAC-MD5 tag (attacker only sees this)
TAG=$(cat key.dat message1.dat | openssl dgst -md5 | cut -d' ' -f2)
echo "Original tag: $TAG"

# 4. Convert message1 to hexadecimal
MSG_HEX=$(xxd -p message1.dat | tr -d '\n')

#echo "======================================================================"
#echo "[PHASE 2] ATTACK"
#echo "----------------------------------------------------------------------"

# 5. Execute the attack (length extension)
./hmac_attack $KEY_LENGTH "$MSG_HEX" "$TAG" "This is appended!"

#echo "======================================================================"
#echo "[PHASE 3] VERIFICATION"
#echo "----------------------------------------------------------------------"
# 6. Verify the forged tag
echo "Verifying forged tag..."
FORGED_TAG=$(cat key.dat forged_message.dat | openssl dgst -md5 | cut -d' ' -f2)
EXPECTED_TAG=$(xxd -p forged_tag.dat | tr -d '\n')

echo "Expected: $EXPECTED_TAG"
echo "Got: $FORGED_TAG"

if [ "$FORGED_TAG" = "$EXPECTED_TAG" ]; then
    echo "Attack successful!"
else
    echo "Attack failed :("
fi

echo "======================================================================"
echo "CONCLUSION"
echo "----------------------------------------------------------------------"
echo "This demonstrates the length extension vulnerability in MD5-based HMACs."
echo "An attacker can extend the message and compute a valid tag without the key."
echo "----------------------------------------------------------------------"