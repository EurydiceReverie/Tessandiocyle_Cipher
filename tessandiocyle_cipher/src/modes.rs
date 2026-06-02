/// Block cipher modes of operation for TessanDioCyle Cipher.
///
/// Provides:
/// - ECB (Electronic Codebook) - simple, parallelizable, not recommended for most uses
/// - CBC (Cipher Block Chaining) - sequential, requires padding
/// - CTR (Counter) - parallelizable, turns block cipher into stream cipher
///
/// All modes handle padding internally using PKCS#7 style padding for block-aligned modes.
use crate::cipher::{Block, Key, TessanDioCyle, BLOCK_SIZE};

/// Encrypt a single block (convenience function).
pub fn encrypt_block(key: &Key, plaintext: &Block) -> Block {
    let cipher = TessanDioCyle::new(key);
    cipher.encrypt_block(plaintext)
}

/// Decrypt a single block (convenience function).
pub fn decrypt_block(key: &Key, ciphertext: &Block) -> Block {
    let cipher = TessanDioCyle::new(key);
    cipher.decrypt_block(ciphertext)
}

// ============================================================================
// ECB Mode
// ============================================================================

/// Encrypt data using ECB mode.
///
/// Input is padded with PKCS#7 to a multiple of BLOCK_SIZE.
/// WARNING: ECB mode is NOT semantically secure. Use CBC or CTR instead.
pub fn ecb_encrypt(key: &Key, plaintext: &[u8]) -> Vec<u8> {
    let cipher = TessanDioCyle::new(key);
    let padded = pkcs7_pad(plaintext, BLOCK_SIZE);

    let mut ciphertext = Vec::with_capacity(padded.len());

    for chunk in padded.chunks(BLOCK_SIZE) {
        let block = Block::from_bytes(chunk.try_into().unwrap());
        let ct_block = cipher.encrypt_block(&block);
        ciphertext.extend_from_slice(ct_block.as_bytes());
    }

    ciphertext
}

/// Decrypt data using ECB mode.
///
/// Returns Err if padding is invalid.
pub fn ecb_decrypt(key: &Key, ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
    if ciphertext.len() % BLOCK_SIZE != 0 {
        return Err("Ciphertext length must be a multiple of block size");
    }

    let cipher = TessanDioCyle::new(key);
    let mut plaintext = Vec::with_capacity(ciphertext.len());

    for chunk in ciphertext.chunks(BLOCK_SIZE) {
        let block = Block::from_bytes(chunk.try_into().unwrap());
        let pt_block = cipher.decrypt_block(&block);
        plaintext.extend_from_slice(pt_block.as_bytes());
    }

    pkcs7_unpad(&plaintext)
}

// ============================================================================
// CBC Mode
// ============================================================================

/// Encrypt data using CBC mode.
///
/// Requires an initialization vector (IV) of BLOCK_SIZE bytes.
/// Input is padded with PKCS#7.
pub fn cbc_encrypt(key: &Key, iv: &Block, plaintext: &[u8]) -> Vec<u8> {
    let cipher = TessanDioCyle::new(key);
    let padded = pkcs7_pad(plaintext, BLOCK_SIZE);

    let mut ciphertext = Vec::with_capacity(padded.len());
    let mut prev_ct = *iv;

    for chunk in padded.chunks(BLOCK_SIZE) {
        let block = Block::from_bytes(chunk.try_into().unwrap());
        let xored = block.xor(&prev_ct);
        let ct_block = cipher.encrypt_block(&xored);
        prev_ct = ct_block;
        ciphertext.extend_from_slice(ct_block.as_bytes());
    }

    ciphertext
}

/// Decrypt data using CBC mode.
///
/// Requires the same IV used for encryption.
pub fn cbc_decrypt(key: &Key, iv: &Block, ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
    if ciphertext.len() % BLOCK_SIZE != 0 {
        return Err("Ciphertext length must be a multiple of block size");
    }

    let cipher = TessanDioCyle::new(key);
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut prev_ct = *iv;

    for chunk in ciphertext.chunks(BLOCK_SIZE) {
        let ct_block = Block::from_bytes(chunk.try_into().unwrap());
        let decrypted = cipher.decrypt_block(&ct_block);
        let pt_block = decrypted.xor(&prev_ct);
        prev_ct = ct_block;
        plaintext.extend_from_slice(pt_block.as_bytes());
    }

    pkcs7_unpad(&plaintext)
}

// ============================================================================
// CTR Mode
// ============================================================================

/// Encrypt/decrypt data using CTR (Counter) mode.
///
/// CTR mode turns the block cipher into a stream cipher.
/// Encryption and decryption are the same operation (XOR with keystream).
///
/// The counter starts at `nonce` and increments for each block.
/// No padding is required.
pub fn ctr_process(key: &Key, nonce: &Block, data: &[u8]) -> Vec<u8> {
    let cipher = TessanDioCyle::new(key);
    let mut output = Vec::with_capacity(data.len());
    let mut counter = *nonce;

    for chunk in data.chunks(BLOCK_SIZE) {
        // Generate keystream block
        let keystream = cipher.encrypt_block(&counter);

        // XOR data with keystream
        for (i, &byte) in chunk.iter().enumerate() {
            output.push(byte ^ keystream.as_bytes()[i]);
        }

        // Increment counter (big-endian)
        increment_counter(&mut counter);
    }

    output
}

/// Encrypt data using CTR mode (convenience wrapper).
pub fn ctr_encrypt(key: &Key, nonce: &Block, plaintext: &[u8]) -> Vec<u8> {
    ctr_process(key, nonce, plaintext)
}

/// Decrypt data using CTR mode (convenience wrapper).
pub fn ctr_decrypt(key: &Key, nonce: &Block, ciphertext: &[u8]) -> Vec<u8> {
    ctr_process(key, nonce, ciphertext)
}

// ============================================================================
// Padding
// ============================================================================

/// PKCS#7 padding: pad data to a multiple of `block_size`.
fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let padding_len = block_size - (data.len() % block_size);
    let mut padded = Vec::with_capacity(data.len() + padding_len);
    padded.extend_from_slice(data);
    for _ in 0..padding_len {
        padded.push(padding_len as u8);
    }
    padded
}

/// Remove PKCS#7 padding.
fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.is_empty() {
        return Err("Cannot unpad empty data");
    }

    let padding_len = *data.last().unwrap() as usize;

    if padding_len == 0 || padding_len > BLOCK_SIZE || padding_len > data.len() {
        return Err("Invalid padding");
    }

    // Verify all padding bytes
    for &byte in &data[data.len() - padding_len..] {
        if byte as usize != padding_len {
            return Err("Invalid padding bytes");
        }
    }

    Ok(data[..data.len() - padding_len].to_vec())
}

/// Increment a block-sized counter (big-endian).
fn increment_counter(counter: &mut Block) {
    let bytes = counter.as_mut();
    for i in (0..BLOCK_SIZE).rev() {
        bytes[i] = bytes[i].wrapping_add(1);
        if bytes[i] != 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecb_encrypt_decrypt() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let plaintext = b"Hello, TessanDioCyle Cipher! This is a test message.";

        let ciphertext = ecb_encrypt(&key, plaintext);
        let decrypted = ecb_decrypt(&key, &ciphertext).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_cbc_encrypt_decrypt() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let iv = Block::from_bytes(&[0x33u8; 32]);
        let plaintext = b"Hello, TessanDioCyle Cipher! CBC mode test.";

        let ciphertext = cbc_encrypt(&key, &iv, plaintext);
        let decrypted = cbc_decrypt(&key, &iv, &ciphertext).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_ctr_encrypt_decrypt() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let nonce = Block::from_bytes(&[0x01u8; 32]);
        let plaintext = b"Hello, TessanDioCyle Cipher! CTR mode is cool!";

        let ciphertext = ctr_encrypt(&key, &nonce, plaintext);
        let decrypted = ctr_decrypt(&key, &nonce, &ciphertext);

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_ecb_empty_input() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let plaintext = b"";

        let ciphertext = ecb_encrypt(&key, plaintext);
        let decrypted = ecb_decrypt(&key, &ciphertext).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_ctr_no_padding_needed() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let nonce = Block::from_bytes(&[0x01u8; 32]);

        // Exact block size
        let plaintext = [0x42u8; 32];
        let ciphertext = ctr_encrypt(&key, &nonce, &plaintext);
        let decrypted = ctr_decrypt(&key, &nonce, &ciphertext);

        assert_eq!(plaintext.to_vec(), decrypted);
        assert_eq!(ciphertext.len(), 32); // No padding
    }

    #[test]
    fn test_cbc_different_iv_produces_different_ciphertext() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let iv1 = Block::from_bytes(&[0x00u8; 32]);
        let iv2 = Block::from_bytes(&[0xFFu8; 32]);
        let plaintext = b"Same message, different IVs";

        let ct1 = cbc_encrypt(&key, &iv1, plaintext);
        let ct2 = cbc_encrypt(&key, &iv2, plaintext);

        assert_ne!(ct1, ct2);
    }
}
