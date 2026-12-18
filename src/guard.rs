use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

pub struct KeyLocked;

pub fn seal(pem: &[u8]) -> Result<Vec<u8>, String> {
    let mut sealed = b"LDDP".to_vec();
    sealed.extend(dpapi(pem)?);
    Ok(sealed)
}

pub fn open_secret(blob: &[u8]) -> Result<Vec<u8>, KeyLocked> {
    if blob.starts_with(b"-----BEGIN") {
        return Ok(blob.to_vec());
    }
    if blob.starts_with(b"LDTP") {
        return Err(KeyLocked);
    }
    if blob.starts_with(b"LDDP") {
        return dpapi_open(&blob[4..]).map_err(|_| KeyLocked);
    }
    if blob.starts_with(b"LDPP") {
        return Err(KeyLocked);
    }
    Err(KeyLocked)
}

pub fn aes_seal(pem: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|err| err.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|err| err.to_string())?;
    let key = derive(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|err| err.to_string())?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), aes_gcm::aead::Payload { msg: pem, aad: b"localdrop-key" })
        .map_err(|err| err.to_string())?;
    let mut out = salt.to_vec();
    out.extend(nonce);
    out.extend(encrypted);
    Ok(out)
}

pub fn aes_open(blob: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 28 {
        return Err("short".into());
    }
    let salt = &blob[..16];
    let nonce = &blob[16..28];
    let key = derive(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|err| err.to_string())?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload {
                msg: &blob[28..],
                aad: b"localdrop-key",
            },
        )
        .map_err(|err| err.to_string())
}

fn derive(passphrase: &str, salt: &[u8]) -> Result<Vec<u8>, String> {
    let params = scrypt::Params::new(14, 8, 1, 32).map_err(|err| err.to_string())?;
    let mut key = vec![0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut key).map_err(|err| err.to_string())?;
    Ok(key)
}

fn dpapi(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN};

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        if CryptProtectData(
            &mut input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .is_err()
        {
            return Err("DPAPI".into());
        }
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let owned = slice.to_vec();
        let _ = LocalFree(windows::Win32::Foundation::HLOCAL(output.pbData as _));
        Ok(owned)
    }
}

fn dpapi_open(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN};

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        if CryptUnprotectData(
            &mut input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .is_err()
        {
            return Err("DPAPI".into());
        }
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let owned = slice.to_vec();
        let _ = LocalFree(windows::Win32::Foundation::HLOCAL(output.pbData as _));
        Ok(owned)
    }
}
