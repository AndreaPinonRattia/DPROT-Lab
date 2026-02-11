#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Suppress OpenSSL deprecated warnings for OpenSSL 3.0+
#define OPENSSL_API_COMPAT 0x10100000L
#define OPENSSL_SUPPRESS_DEPRECATED

#include <openssl/md5.h>

// Reads a 32-bit little-endian word from a hexadecimal string
MD5_LONG gethexword32(const char *hexstr) {
    MD5_LONG result = 0;
    unsigned int byte;
    
    // Process 8 hex characters (4 bytes) in little-endian
    for (int i = 0; i < 4; i++) {
        sscanf(hexstr + (i * 2), "%2x", &byte);
        result |= (byte << (i * 8));
    }
    return result;
}

// Initializes an MD5 context, simulates continuing the Merkle–Damgård chain from a previous state
void set_ctx(MD5_CTX *pctx, const char *digest_hex, unsigned long nblocks) {
    // Reconstruct MD5 internal registers (A, B, C, D)
    pctx->A = gethexword32(digest_hex);
    pctx->B = gethexword32(digest_hex + 8);
    pctx->C = gethexword32(digest_hex + 16);
    pctx->D = gethexword32(digest_hex + 24);
    
    // Convert block count into bits, each block has 512 bits
    unsigned long long nbits = nblocks << 9; 
    pctx->Nh = (nbits >> 32) & 0xFFFFFFFF;
    pctx->Nl = nbits & 0xFFFFFFFF;
    
    // Ensure no partial block is pending
    pctx->num = 0;
}

// Builds the MD5 padding
int create_md5_padding(unsigned char *padding, size_t orig_len, size_t *padding_len) {
    // Padding = 0x80 + zeroes + 8-byte little-endian length (in bits)
    size_t bits = orig_len * 8;
    size_t mod = orig_len % 64;
    size_t pad_len;

    // Compute padding size
    if (mod < 56) {
        pad_len = 56 - mod;
    } else {
        pad_len = 120 - mod; // 64 + 56 - mod
    }

    // Padding starts with 0x80 followed by zeroes
    padding[0] = 0x80;
    for (size_t i = 1; i < pad_len; i++) {
        padding[i] = 0x00;
    }
    
    // Append message length in bits (8 bytes, little-endian)
    for (int i = 0; i < 8; i++) {
        padding[pad_len + i] = (bits >> (i * 8)) & 0xFF;
    }
    
    *padding_len = pad_len + 8;
    return 0;
}

// Print data in hexadecimal
void print_hex(const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

// Perform the one-pass HMAC length extension attack
int main(int argc, char *argv[]) {
    //printf ("======================================================================\n");
    //printf ("ONE-PASS HMAC LENGTH EXTENSION ATTACK\n");
    //printf ("----------------------------------------------------------------------\n");
    if (argc < 5) {
        printf("Usage: %s <key_length> <message1_hex> <tag1_hex> <message2>\n", argv[0]);
        printf("Example: %s 16 48656c6c6f20776f726c6421 ae1754c6805394235e1961add54f4499 \"This is appended!\"\n", argv[0]);
        return 1;
    }

    //printf ("======================================================================\n");
    //printf ("[PHASE 1] PREPARATION\n");
    //printf ("----------------------------------------------------------------------\n");

    // Parse input parameters
    size_t key_len = atoi(argv[1]);
    const char *message1_hex = argv[2];
    const char *tag1_hex = argv[3];
    const char *message2 = argv[4];
    
    // Compute mensaje1 lenght
    size_t message1_len = strlen(message1_hex) / 2;
    
    // Convert message1 from hex to bytes
    unsigned char *message1 = malloc(message1_len);
    for (size_t i = 0; i < message1_len; i++) {
        sscanf(message1_hex + (i * 2), "%2hhx", &message1[i]);
    }
    
    printf("Key length: %zu bytes\n", key_len);
    printf("Message1 length: %zu bytes\n", message1_len);
    printf("Message1 (hex): %s\n", message1_hex);
    printf("Tag1 (MD5): %s\n\n", tag1_hex);
    
    // Compute MD5 padding for (key || message1)
    size_t orig_len = key_len + message1_len;
    unsigned char padding[128];
    size_t padding_len;
    create_md5_padding(padding, orig_len, &padding_len);

    printf ("======================================================================\n");
    printf ("[PHASE 2] ATTACK\n");
    printf ("----------------------------------------------------------------------\n");
    
    printf("Padding for (key || message1): ");
    print_hex(padding, padding_len);
    printf("Padding length: %zu bytes\n\n", padding_len);
    
    // Calculate how many 512-bit blocks have been processed (key || message1 || padding)
    unsigned long nblocks = (orig_len + padding_len) / 64;
    printf("Number of 512-bit blocks processed: %lu\n\n", nblocks);
    
    // Restore MD5 internal state to continue hashing from tag1
    MD5_CTX ctx;
    MD5_Init(&ctx);
    set_ctx(&ctx, tag1_hex, nblocks);
    
    // Extend the hash with message2
    printf("Appending message2: %s\n", message2);
    MD5_Update(&ctx, message2, strlen(message2));
    
    // Compute the final forged tag
    unsigned char forged_tag[MD5_DIGEST_LENGTH];
    MD5_Final(forged_tag, &ctx);
    
    printf("Forged tag (MD5): ");
    print_hex(forged_tag, MD5_DIGEST_LENGTH);
    printf("\n");
    
    // Show forged message composition
    printf("Forged message structure = message1 || padding || message2\n\n");
    
    printf("Message1: ");
    print_hex(message1, message1_len);
    printf("Padding: ");
    print_hex(padding, padding_len);
    printf("Message2: %s\n\n", message2);
    
    // Save forged message
    FILE *f = fopen("forged_message.dat", "wb");
    if (f) {
        fwrite(message1, 1, message1_len, f);
        fwrite(padding, 1, padding_len, f);
        fwrite(message2, 1, strlen(message2), f);
        fclose(f);
        printf("Forged message saved to: forged_message.dat\n");
    }
    
    // Save forged tag
    f = fopen("forged_tag.dat", "wb");
    if (f) {
        fwrite(forged_tag, 1, MD5_DIGEST_LENGTH, f);
        fclose(f);
        printf("Forged tag saved to: forged_tag.dat\n");
    }
    
    free(message1);
    
    printf ("======================================================================\n");
    printf ("[PHASE 3] VERIFICATION\n");
    printf ("----------------------------------------------------------------------\n");

    printf("To verify, compute: cat key.dat forged_message.dat | openssl dgst -md5\n");
    printf("It should match the forged tag.\n");
    
    return 0;
}