use std::env;
/// TessanDioCyle Cipher — Rust CLI Test
///
/// Usage: cargo run --bin cli_test "your message here"
use tessandiocyle_cipher::{
    cbc_decrypt, cbc_encrypt, ecb_decrypt, ecb_encrypt, Block, Key, TessanDioCyle, BLOCK_SIZE,
    KEY_SIZE,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    let message = if args.len() > 1 {
        args[1].clone()
    } else {
        "Hello, TessanDioCyle Cipher!".to_string()
    };

    println!("=== TessanDioCyle Cipher - Rust Test ===\n");

    // Random-ish key (from system time)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut key_bytes = [0u8; KEY_SIZE];
    for i in 0..KEY_SIZE {
        key_bytes[i] = ((now >> (i % 16 * 8)) & 0xFF) as u8 ^ (i as u8).wrapping_mul(0x37);
    }
    let key = Key::from_bytes(&key_bytes);

    print!("Key:       ");
    for i in 0..16 {
        print!("{:02x}", key.as_bytes()[i]);
    }
    println!("...");

    println!("Plaintext: {}", message);

    // ECB mode
    let plaintext = message.as_bytes();
    let ciphertext = ecb_encrypt(&key, plaintext);

    print!("Encrypted: ");
    for i in 0..ciphertext.len().min(32) {
        print!("{:02x}", ciphertext[i]);
    }
    println!("...");

    let decrypted = ecb_decrypt(&key, &ciphertext).unwrap();
    let decrypted_str = String::from_utf8(decrypted.clone()).unwrap();

    println!("Decrypted: {}", decrypted_str);
    println!(
        "\nMatch: {}",
        if decrypted == plaintext { "YES" } else { "NO" }
    );

    // CBC mode
    let iv = Block::from_bytes(&[0x42u8; BLOCK_SIZE]);
    let ct_cbc = cbc_encrypt(&key, &iv, plaintext);
    let pt_cbc = cbc_decrypt(&key, &iv, &ct_cbc).unwrap();

    println!(
        "CBC mode: {}",
        if pt_cbc == plaintext { "PASS" } else { "FAIL" }
    );
}
