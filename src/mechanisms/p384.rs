use p384::{
    ecdh::diffie_hellman,
    ecdsa::{
        signature::{hazmat::RandomizedPrehashSigner, RandomizedSigner, Verifier},
        SigningKey, VerifyingKey,
    },
    elliptic_curve::{common::Generate, sec1::ToSec1Point},
    SecretKey,
};
use trussed_core::{
    api::{reply, request},
    types::{Bytes, KeyId, KeySerialization, SerializedKey, Signature, SignatureSerialization},
    Error,
};

use super::{rng::RngWrapper, P384Prehashed, P384};
use crate::{key, service::MechanismImpl, store::Keystore};

const SCALAR_SIZE: usize = 48;

#[inline(never)]
fn load_secret_key(keystore: &mut impl Keystore, key_id: &KeyId) -> Result<p384::SecretKey, Error> {
    // info_now!("loading keypair");
    let secret_scalar: [u8; SCALAR_SIZE] = keystore
        .load_key(key::Secrecy::Secret, Some(key::Kind::P384), key_id)?
        .material
        .as_slice()
        .try_into()
        .map_err(|_| Error::InternalError)?;

    let secret_key =
        p384::SecretKey::from_bytes((&secret_scalar).into()).map_err(|_| Error::InternalError)?;
    Ok(secret_key)
}

#[inline(never)]
fn load_public_key(keystore: &mut impl Keystore, key_id: &KeyId) -> Result<p384::PublicKey, Error> {
    let compressed_public_key = keystore
        .load_key(key::Secrecy::Public, Some(key::Kind::P384), key_id)?
        .material;

    p384::PublicKey::from_sec1_bytes(&compressed_public_key).map_err(|_| Error::InternalError)
}

fn to_sec1_bytes(public_key: &p384::PublicKey) -> Bytes<{ SCALAR_SIZE * 2 + 1 }> {
    p384::Sec1Point::from(public_key)
        .as_bytes()
        .try_into()
        .unwrap()
}

impl MechanismImpl for P384 {
    fn agree(
        &self,
        keystore: &mut impl Keystore,
        request: &request::Agree,
    ) -> Result<reply::Agree, Error> {
        let secret_key = load_secret_key(keystore, &request.private_key)?;
        let public_key = load_public_key(keystore, &request.public_key)?;
        let shared_secret: [u8; SCALAR_SIZE] =
            (*diffie_hellman(secret_key.to_nonzero_scalar(), public_key.as_affine())
                .raw_secret_bytes())
            .into();
        let flags = if request.attributes.serializable {
            key::Flags::SERIALIZABLE
        } else {
            key::Flags::empty()
        };
        let info = key::Info {
            kind: key::Kind::Shared(shared_secret.len()),
            flags,
        };

        let key_id = keystore.store_key(
            request.attributes.persistence,
            key::Secrecy::Secret,
            info,
            &shared_secret,
        )?;

        // return handle
        Ok(reply::Agree {
            shared_secret: key_id,
        })
    }

    #[inline(never)]
    fn derive_key(
        &self,
        keystore: &mut impl Keystore,
        request: &request::DeriveKey,
    ) -> Result<reply::DeriveKey, Error> {
        let base_id = request.base_key;

        let secret_key = load_secret_key(keystore, &base_id)?;
        let public_key = secret_key.public_key();

        let public_id = keystore.store_key(
            request.attributes.persistence,
            key::Secrecy::Public,
            key::Kind::P384,
            &to_sec1_bytes(&public_key),
        )?;

        Ok(reply::DeriveKey { key: public_id })
    }

    #[inline(never)]
    fn deserialize_key(
        &self,
        keystore: &mut impl Keystore,
        request: &request::DeserializeKey,
    ) -> Result<reply::DeserializeKey, Error> {
        // - mechanism: Mechanism
        // - serialized_key: Message
        // - attributes: StorageAttributes

        let public_key = match request.format {
            KeySerialization::Cose => {
                let cose_public_key: cosey::P384PublicKey =
                    cbor_smol::cbor_deserialize(&request.serialized_key)
                        .map_err(|_| Error::CborError)?;

                if cose_public_key.x.len() != SCALAR_SIZE || cose_public_key.y.len() != SCALAR_SIZE
                {
                    return Err(Error::InvalidSerializedKey);
                }

                let mut serialized_key = [4u8; 2 * SCALAR_SIZE + 1];

                serialized_key[1..SCALAR_SIZE + 1].copy_from_slice(&cose_public_key.x);

                serialized_key[SCALAR_SIZE + 1..].copy_from_slice(&cose_public_key.y);

                p384::PublicKey::from_sec1_bytes(&serialized_key)
                    .map_err(|_| Error::InvalidSerializedKey)?
            }
            KeySerialization::Raw => {
                if request.serialized_key.len() != 2 * SCALAR_SIZE {
                    return Err(Error::InvalidSerializedKey);
                }

                let mut serialized_key = [4; 2 * SCALAR_SIZE + 1];
                serialized_key[1..].copy_from_slice(&request.serialized_key[..2 * SCALAR_SIZE]);

                p384::PublicKey::from_sec1_bytes(&serialized_key)
                    .map_err(|_| Error::InvalidSerializedKey)?
            }

            _ => {
                return Err(Error::InternalError);
            }
        };

        let public_id = keystore.store_key(
            request.attributes.persistence,
            key::Secrecy::Public,
            key::Kind::P384,
            &to_sec1_bytes(&public_key),
        )?;

        Ok(reply::DeserializeKey { key: public_id })
    }

    #[inline(never)]
    fn serialize_key(
        &self,
        keystore: &mut impl Keystore,
        request: &request::SerializeKey,
    ) -> Result<reply::SerializeKey, Error> {
        let key_id = request.key;

        let public_key = load_public_key(keystore, &key_id)?;

        let serialized_key = match request.format {
            KeySerialization::Cose => {
                let affine_point = public_key.as_affine().to_sec1_point(false);

                let cose_pk = cosey::P384PublicKey {
                    x: cosey::Bytes::try_from(
                        affine_point.x().ok_or(Error::InternalError)?.as_slice(),
                    )
                    .map_err(|_| Error::InternalError)?,
                    y: cosey::Bytes::try_from(
                        affine_point.y().ok_or(Error::InternalError)?.as_slice(),
                    )
                    .map_err(|_| Error::InternalError)?,
                };
                crate::cbor_serialize_bytes(&cose_pk).map_err(|_| Error::CborError)?
            }
            KeySerialization::Raw => {
                let mut serialized_key = SerializedKey::new();
                let affine_point = public_key.as_affine().to_sec1_point(false);
                serialized_key
                    .extend_from_slice(affine_point.x().ok_or(Error::InternalError)?)
                    .map_err(|_| Error::InternalError)?;
                serialized_key
                    .extend_from_slice(affine_point.y().ok_or(Error::InternalError)?)
                    .map_err(|_| Error::InternalError)?;
                serialized_key
            }
            KeySerialization::Sec1 => {
                let mut serialized_key = SerializedKey::new();
                serialized_key
                    .extend_from_slice(&to_sec1_bytes(&public_key))
                    .map_err(|_| Error::InternalError)?;
                serialized_key
            }
            _ => return Err(Error::InvalidSerializationFormat),
        };

        Ok(reply::SerializeKey { serialized_key })
    }

    #[inline(never)]
    fn exists(
        &self,
        keystore: &mut impl Keystore,
        request: &request::Exists,
    ) -> Result<reply::Exists, Error> {
        let key_id = request.key;
        let exists = keystore.exists_key(key::Secrecy::Secret, Some(key::Kind::P384), &key_id);
        Ok(reply::Exists { exists })
    }

    #[inline(never)]
    fn sign(
        &self,
        keystore: &mut impl Keystore,
        request: &request::Sign,
    ) -> Result<reply::Sign, Error> {
        let key_id = request.key;

        let secret_key = load_secret_key(keystore, &key_id)?;
        let signing_key = SigningKey::from(secret_key);
        let signature: p384::ecdsa::Signature =
            signing_key.sign_with_rng(&mut RngWrapper(keystore.rng()), &request.message);

        // debug_now!("making signature");
        let serialized_signature = match request.format {
            SignatureSerialization::Asn1Der => {
                let der = signature.to_der();
                Signature::try_from(der.as_bytes()).unwrap()
            }
            SignatureSerialization::Raw => Signature::try_from(&*signature.to_bytes()).unwrap(),
            _ => {
                return Err(Error::InvalidSerializationFormat);
            }
        };

        // return signature
        Ok(reply::Sign {
            signature: serialized_signature,
        })
    }

    fn unsafe_inject_key(
        &self,
        keystore: &mut impl Keystore,
        request: &request::UnsafeInjectKey,
    ) -> Result<reply::UnsafeInjectKey, Error> {
        if request.format != KeySerialization::Raw {
            return Err(Error::InvalidSerializationFormat);
        }

        let sk = request
            .raw_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidSerializedKey)?;
        let sk = p384::SecretKey::from_bytes(sk).map_err(|_| Error::InvalidSerializedKey)?;

        let info = key::Info {
            flags: key::Flags::SENSITIVE,
            kind: key::Kind::P384,
        };

        keystore
            .store_key(
                request.attributes.persistence,
                key::Secrecy::Secret,
                info,
                &sk.to_bytes(),
            )
            .map(|key| reply::UnsafeInjectKey { key })
    }

    #[inline(never)]
    fn verify(
        &self,
        keystore: &mut impl Keystore,
        request: &request::Verify,
    ) -> Result<reply::Verify, Error> {
        let key_id = request.key;

        let public_key = load_public_key(keystore, &key_id)?;
        let verifying_key: VerifyingKey = public_key.into();

        if let SignatureSerialization::Raw = request.format {
        } else {
            // well more TODO
            return Err(Error::InvalidSerializationFormat);
        }

        let signature = p384::ecdsa::Signature::from_slice(&request.signature)
            .map_err(|_| Error::InvalidSerializedRequest)?;

        let valid = verifying_key.verify(&request.message, &signature).is_ok();
        Ok(reply::Verify { valid })
    }

    fn generate_key(
        &self,
        keystore: &mut impl Keystore,
        request: &request::GenerateKey,
    ) -> Result<reply::GenerateKey, Error> {
        let private_key = SecretKey::generate_from_rng(&mut RngWrapper(keystore.rng()));
        // store keys
        let key_id = keystore.store_key(
            request.attributes.persistence,
            key::Secrecy::Secret,
            key::Info::from(key::Kind::P384).with_local_flag(),
            &private_key.to_bytes(),
        )?;

        // return handle
        Ok(reply::GenerateKey { key: key_id })
    }
}

impl MechanismImpl for P384Prehashed {
    #[inline(never)]
    fn sign(
        &self,
        keystore: &mut impl Keystore,
        request: &request::Sign,
    ) -> Result<reply::Sign, Error> {
        let key_id = request.key;

        let secret_key = load_secret_key(keystore, &key_id)?;
        let signing_key = SigningKey::from(secret_key);
        let signature: p384::ecdsa::Signature = signing_key
            .sign_prehash_with_rng(&mut RngWrapper(keystore.rng()), &request.message)
            .map_err(|_| Error::InvalidSerializedRequest)?;

        // debug_now!("making signature");
        let serialized_signature = match request.format {
            SignatureSerialization::Asn1Der => {
                let der = signature.to_der();
                Signature::try_from(der.as_bytes()).unwrap()
            }
            SignatureSerialization::Raw => Signature::try_from(&*signature.to_bytes()).unwrap(),
            _ => {
                return Err(Error::InvalidSerializationFormat);
            }
        };

        // return signature
        Ok(reply::Sign {
            signature: serialized_signature,
        })
    }
}
