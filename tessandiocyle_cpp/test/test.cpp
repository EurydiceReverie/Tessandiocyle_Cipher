#include "../include/tessandiocyle.hpp"
#include <iostream>
#include <cassert>

int main() {
    // Test 1: Basic encrypt/decrypt
    tessandiocyle::Key key{};
    for (int i = 0; i < 64; i++) key[i] = 0x42;
    
    tessandiocyle::Cipher cipher(key);
    
    tessandiocyle::Block plaintext{};
    for (int i = 0; i < 32; i++) plaintext[i] = 0x01;
    
    auto ciphertext = cipher.encrypt(plaintext);
    auto decrypted = cipher.decrypt(ciphertext);
    
    assert(plaintext == decrypted && "Basic encrypt/decrypt failed");
    std::cout << "[OK] Basic encrypt/decrypt" << std::endl;
    
    // Test 2: Different keys
    tessandiocyle::Key key2{};
    for (int i = 0; i < 64; i++) key2[i] = 0xFF;
    tessandiocyle::Cipher cipher2(key2);
    
    auto ct2 = cipher2.encrypt(plaintext);
    assert(ciphertext != ct2 && "Different keys should differ");
    std::cout << "[OK] Different keys" << std::endl;
    
    // Test 3: CBC mode
    std::vector<uint8_t> data = {0x48, 0x65, 0x6C, 0x6C, 0x6F}; // "Hello"
    tessandiocyle::Block iv{};
    auto ct_cbc = cipher.encrypt_cbc(data, iv);
    auto pt_cbc = cipher.decrypt_cbc(ct_cbc, iv);
    assert(data == pt_cbc && "CBC mode failed");
    std::cout << "[OK] CBC mode" << std::endl;
    
    std::cout << "\n[OK] All tests passed!" << std::endl;
    return 0;
}
