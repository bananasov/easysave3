#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![warn(clippy::nursery)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::undocumented_unsafe_blocks
)]

use std::path::Path;

use aes::cipher::{
    BlockDecryptMut, BlockEncryptMut, KeyIvInit,
    block_padding::{Pkcs7, UnpadError},
    inout::PadError,
};
use pbkdf2::pbkdf2_hmac;
use rand::RngExt;
use sha1::Sha1;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

pub struct EasySave3File {
    data: Box<[u8]>,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Failed to read bytes from the save file")]
    ReadBytesFailed,

    #[error("Failed to decrypt EasySave3 file: {0}")]
    DecryptionFailed(UnpadError),

    #[error("Failed to encrypt EasySave3 file: {0}")]
    EncryptionFailed(PadError),

    #[error("Failed to convert data into UTF-8")]
    Utf8Conversion,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EncryptionType {
    None,
    AES,
}

impl<'a> EasySave3File {
    /// Reads an EasySave 3 file from the given path and optionally decrypts it.
    ///
    /// This function loads a save file from the specified path and processes it based on the
    /// encryption type. If the encryption type is AES, the file will be decrypted using the
    /// provided password (or a default password if none is supplied).
    ///
    /// # Arguments
    ///
    /// * `path` - The file path to the EasySave 3 save file
    /// * `password` - Optional password for decryption. If not provided and encryption is enabled, a default will be used
    /// * `encryption_type` - Specifies whether the file is encrypted and what type of encryption is used
    ///
    /// # Returns
    ///
    /// * `Ok(ES3SaveFile)` - The loaded save file if successful
    /// * `Err(Error)` - If reading or decryption fails
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or if decryption fails.
    pub fn from_path<P: AsRef<Path>>(
        path: P,
        password: Option<&str>,
        encryption_type: EncryptionType,
    ) -> Result<Self, Error> {
        let bytes = std::fs::read(path).map_err(|_| Error::ReadBytesFailed)?;
        let original_data = Self::decrypt_data(bytes.as_slice(), password, encryption_type)?;

        Ok(Self {
            data: original_data.into_boxed_slice(),
        })
    }

    /// Decrypts EasySave3 files based on the specified encryption type.
    ///
    /// This function takes the raw binary data from an EasySave3 file, an optional password,
    /// and the encryption type to use for decryption.
    ///
    /// # Arguments
    ///
    /// * `data` - The raw byte data from the EasySave3 file
    /// * `password` - Optional password for decryption. If not provided, the default password will be used
    /// * `encryption_type` - The type of encryption used (None or AES)
    ///
    /// # Returns
    ///
    /// * `Ok(Vec<u8>)` - The decrypted data if successful
    /// * `Err(Error)` - If decryption fails
    pub fn decrypt_data(
        data: &'a [u8],
        password: Option<&str>,
        encryption_type: EncryptionType,
    ) -> Result<Vec<u8>, Error> {
        match encryption_type {
            EncryptionType::None => Ok(data[0..].to_vec()),
            EncryptionType::AES => {
                // `password` is the default encryption password for EasySave3
                let password = password.unwrap_or("password");

                let iv = &data[..16];
                Self::decrypt_internal(data, password, iv)
            }
        }
    }

    /// Encrypts data using the specified encryption type and password.
    ///
    /// This function takes plaintext data and encrypts it according to the
    /// encryption type. If AES encryption is selected, it will use the provided
    /// password or a default one.
    pub fn encrypt_data(
        data: &'a [u8],
        password: Option<&str>,
        encryption_type: EncryptionType,
    ) -> Result<Vec<u8>, Error> {
        match encryption_type {
            EncryptionType::None => todo!(),
            EncryptionType::AES => {
                // `password` is the default encryption password for EasySave3
                let password = password.unwrap_or("password");

                let mut iv = [0u8; 16];
                rand::rng().fill(&mut iv[..]);

                Self::encrypt_internal(data, password, &iv)
            }
        }
    }

    /// Wrapper function for the process of decrypting an ES3 file
    fn decrypt_internal(
        encrypted_data: &'a [u8],
        password: &str,
        iv: &'a [u8],
    ) -> Result<Vec<u8>, Error> {
        let mut key = [0u8; 16];
        pbkdf2_hmac::<Sha1>(password.as_bytes(), iv, 100, &mut key);

        let buf_size = encrypted_data.len() - 16;
        let mut buf: Vec<u8> = vec![0; buf_size];
        buf[..buf_size].copy_from_slice(&encrypted_data[16..]);

        let decrypted_data = Aes128CbcDec::new(&key.into(), iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(Error::DecryptionFailed)?;

        Ok(decrypted_data.to_vec())
    }

    /// Wrapper function for the process of encrypting an ES3 file
    fn encrypt_internal(data: &'a [u8], password: &str, iv: &'a [u8]) -> Result<Vec<u8>, Error> {
        let buf_size = data.len();
        let mut buf: Vec<u8> = vec![0; buf_size];
        buf[..buf_size].copy_from_slice(&data[0..]);

        let mut key = [0u8; 16];
        pbkdf2_hmac::<Sha1>(password.as_bytes(), iv, 100, &mut key);

        let encrypted_data =
            Aes128CbcEnc::new(&key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(&mut buf);

        let mut full_encrypted = Vec::with_capacity(16 + encrypted_data.len());
        full_encrypted.extend_from_slice(iv);
        full_encrypted.extend_from_slice(&encrypted_data);

        Ok(full_encrypted)
    }

    /// Gets the decrypted data for the EasySave3 file
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}
