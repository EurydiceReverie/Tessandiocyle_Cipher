/**
 * TessanDioCyle Cipher - C++ CLI Test
 * 
 * Compile: g++ -std=c++17 -I include -o cli_test src/tessandiocyle.cpp cli_test.cpp
 * Run: ./cli_test "your message here"
 */

#include "tessandiocyle.hpp"
#include <iostream>
#include <string>
#include <random>
#include <cstdio>

int main(int argc, char *argv[]) {
    std::string message = argc > 1 ? argv[1] : "Hello, TessanDioCyle Cipher!";
    
    std::cout << "=== TessanDioCyle Cipher - C++ Test ===" << std::endl << std::endl;
    
    tessandiocyle::Key key{};
    std::random_device rd;
    for (int i = 0; i < 64; i++) key[i] = static_cast<uint8_t>(rd() & 0xFF);
    
    std::cout << "Key:       ";
    for (int i = 0; i < 16; i++) printf("%02x", key[i]);
    std::cout << "..." << std::endl;
    std::cout << "Plaintext: " << message << std::endl;
    
    tessandiocyle::Cipher cipher(key);
    
    std::vector<uint8_t> plaintext(message.begin(), message.end());
    auto ciphertext = cipher.encrypt(plaintext);
    
    std::cout << "Encrypted: ";
    for (size_t i = 0; i < ciphertext.size() && i < 32; i++) printf("%02x", ciphertext[i]);
    std::cout << "..." << std::endl;
    
    auto decrypted = cipher.decrypt(ciphertext);
    std::string decrypted_str(decrypted.begin(), decrypted.end());
    
    std::cout << "Decrypted: " << decrypted_str << std::endl;
    std::cout << std::endl << "Match: " << (decrypted_str == message ? "YES" : "NO") << std::endl;
    
    tessandiocyle::Block iv{};
    for (int i = 0; i < 32; i++) iv[i] = static_cast<uint8_t>(rd() & 0xFF);
    auto ct_cbc = cipher.encrypt_cbc(plaintext, iv);
    auto pt_cbc = cipher.decrypt_cbc(ct_cbc, iv);
    std::string pt_cbc_str(pt_cbc.begin(), pt_cbc.end());
    
    std::cout << "CBC mode: " << (pt_cbc_str == message ? "PASS" : "FAIL") << std::endl;
    
    return 0;
}
