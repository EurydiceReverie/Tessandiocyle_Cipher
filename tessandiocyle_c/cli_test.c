/**
 * TessanDioCyle Cipher - C CLI Test
 * 
 * Compile: gcc -o cli_test tessandiocyle.c cli_test.c
 * Run: ./cli_test "your message here"
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "tessandiocyle.h"

int main(int argc, char *argv[]) {
    const char *message = argc > 1 ? argv[1] : "Hello, TessanDioCyle Cipher!";
    
    printf("=== TessanDioCyle Cipher - C Test ===\n\n");
    
    // Random key
    TessanKey key;
    srand((unsigned int)time(NULL));
    for (int i = 0; i < TESSAN_KEY_SIZE; i++) key.bytes[i] = (uint8_t)(rand() & 0xFF);
    
    printf("Key:       ");
    for (int i = 0; i < 16; i++) printf("%02x", key.bytes[i]);
    printf("...\n");
    printf("Plaintext: %s\n", message);
    
    TessanCipher cipher;
    tessan_init(&cipher, &key);
    
    int msg_len = strlen(message);
    int ct_len = msg_len + TESSAN_BLOCK_SIZE;
    uint8_t *ciphertext = (uint8_t *)malloc(ct_len);
    ct_len = tessan_ecb_encrypt(ciphertext, (const uint8_t *)message, msg_len, &cipher);
    
    printf("Encrypted: ");
    for (int i = 0; i < ct_len && i < 32; i++) printf("%02x", ciphertext[i]);
    printf("...\n");
    
    uint8_t *decrypted = (uint8_t *)malloc(ct_len + 1);
    int pt_len = tessan_ecb_decrypt(decrypted, ciphertext, ct_len, &cipher);
    decrypted[pt_len] = '\0';
    
    printf("Decrypted: %s\n", (char *)decrypted);
    printf("\nMatch: %s\n", strcmp((char *)decrypted, message) == 0 ? "YES" : "NO");
    
    uint8_t iv[TESSAN_BLOCK_SIZE];
    for (int i = 0; i < TESSAN_BLOCK_SIZE; i++) iv[i] = (uint8_t)(rand() & 0xFF);
    ct_len = tessan_cbc_encrypt(ciphertext, (const uint8_t *)message, msg_len, iv, &cipher);
    pt_len = tessan_cbc_decrypt(decrypted, ciphertext, ct_len, iv, &cipher);
    decrypted[pt_len] = '\0';
    printf("CBC mode: %s\n", strcmp((char *)decrypted, message) == 0 ? "PASS" : "FAIL");
    
    free(ciphertext);
    free(decrypted);
    return 0;
}
