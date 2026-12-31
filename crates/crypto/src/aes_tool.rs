use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};
use forge_encoding::codec::unhex;

/// AES ECB and CBC decryption.
pub struct AesDecrypt;

impl Tool for AesDecrypt {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "aes-decrypt", name: "AES decrypt", description: "Input is raw ciphertext (decode hex/Base64 first)",
            params: &[
                ParamSpec { id: "mode", label: "Mode", default: "cbc", choices: &["cbc", "ecb"] },
                ParamSpec { id: "key", label: "Key (hex)", default: "", choices: &[] },
                ParamSpec { id: "iv", label: "IV (hex, blank = first block)", default: "", choices: &[] },
                ParamSpec { id: "padding", label: "Padding", default: "pkcs7", choices: &["pkcs7", "none"] },
            ],
        }
    }
    fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
        let cbc = param(p, "mode", "cbc") == "cbc";
        let strip = param(p, "padding", "pkcs7") == "pkcs7";
        let key = unhex(param(p, "key", ""))?;
        let iv = unhex(param(p, "iv", ""))?;
        Ok(buffered(move |input| {
            let cipher: Box<dyn Fn(&mut [u8])> = match key.len() {
                16 => block::<Aes128>(&key)?,
                24 => block::<Aes192>(&key)?,
                32 => block::<Aes256>(&key)?,
                _ => return Err("Key must be 16, 24 or 32 bytes (32, 48 or 64 hex digits)".into()),
            };
            let (mut previous, body) = match (cbc, iv.len()) {
                (false, _) => ([0u8; 16], &input[..]),
                (true, 16) => (iv[..].try_into().map_err(|_| "Bad IV")?, &input[..]),
                (true, 0) if input.len() >= 16 => (input[..16].try_into().map_err(|_| "Bad IV")?, &input[16..]),
                _ => return Err("IV must be 16 bytes, or blank with the IV at the start of the ciphertext".into()),
            };
            if body.is_empty() || body.len() % 16 != 0 {
                return Err("Ciphertext length must be a multiple of 16 bytes".into());
            }
            let mut data = body.to_vec();
            for (plain, encrypted) in data.chunks_mut(16).zip(body.chunks(16)) {
                cipher(plain);
                if cbc {
                    plain.iter_mut().zip(previous).for_each(|(a, b)| *a ^= b);
                    previous.copy_from_slice(encrypted);
                }
            }
            if strip {
                let n = *data.last().unwrap_or(&0) as usize;
                if n == 0 || n > 16 || !data[data.len() - n..].iter().all(|&b| b as usize == n) {
                    return Err("Bad PKCS7 padding: wrong key, IV or mode (or choose padding: none)".into());
                }
                data.truncate(data.len() - n);
            }
            Ok(Output { report: vec![Field::new("Decrypted", format!("{} bytes", data.len()))], data: Some(data), text: None })
        }))
    }
}

fn block<C: KeyInit + BlockDecrypt + 'static>(key: &[u8]) -> Result<Box<dyn Fn(&mut [u8])>, String> {
    let cipher = C::new_from_slice(key).map_err(|_| "Bad key length")?;
    Ok(Box::new(move |b: &mut [u8]| cipher.decrypt_block(GenericArray::from_mut_slice(b))))
}
