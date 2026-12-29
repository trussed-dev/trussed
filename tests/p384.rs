mod client;

use trussed_core::{
    syscall,
    types::{KeySerialization, Location::*, Mechanism, SignatureSerialization, StorageAttributes},
    CryptoClient,
};

#[test]
fn p384_cose() {
    client::get(|client| {
        let sk = syscall!(client.generate_key(
            Mechanism::P384,
            StorageAttributes::new().set_persistence(Internal)
        ))
        .key;

        let pk = syscall!(client.derive_key(
            Mechanism::P384,
            sk,
            None,
            StorageAttributes::new().set_persistence(Volatile)
        ))
        .key;

        let cose = syscall!(client.serialize_key(Mechanism::P384, pk, KeySerialization::Cose))
            .serialized_key;

        assert_eq!(cose.len(), 110);

        let imported_pk = syscall!(client.deserialize_key(
            Mechanism::P384,
            &cose,
            KeySerialization::Cose,
            StorageAttributes::new().set_persistence(Volatile)
        ))
        .key;

        let original = syscall!(client.serialize_key(Mechanism::P384, pk, KeySerialization::Raw))
            .serialized_key;

        let imported =
            syscall!(client.serialize_key(Mechanism::P384, imported_pk, KeySerialization::Raw))
                .serialized_key;

        assert_eq!(original.len(), 96);
        assert_eq!(original, imported);
    })
}

#[test]
fn p384_sign_verify() {
    client::get(|client| {
        let sk = syscall!(client.generate_key(
            Mechanism::P384,
            StorageAttributes::new().set_persistence(Internal)
        ))
        .key;

        let pk = syscall!(client.derive_key(
            Mechanism::P384,
            sk,
            None,
            StorageAttributes::new().set_persistence(Volatile)
        ))
        .key;

        let message = b"P384 signature test";

        let signature =
            syscall!(client.sign(Mechanism::P384, sk, message, SignatureSerialization::Raw))
                .signature;

        assert_eq!(signature.len(), 96);

        let result = syscall!(client.verify(
            Mechanism::P384,
            pk,
            message,
            &signature,
            SignatureSerialization::Raw
        ));

        assert!(result.valid);

        let result = syscall!(client.verify(
            Mechanism::P384,
            pk,
            b"Modified message",
            &signature,
            SignatureSerialization::Raw
        ));

        assert!(!result.valid);

        let der = syscall!(client.sign(
            Mechanism::P384,
            sk,
            message,
            SignatureSerialization::Asn1Der
        ))
        .signature;

        assert!(der.len() >= 8 && der.len() <= 104);
        assert_eq!(der[0], 0x30);
        assert_eq!(der[1] as usize, der.len() - 2);
    })
}

#[test]
fn p384_wrap_unwrap() {
    client::get(|client| {
        for mechanism in [Mechanism::Chacha8Poly1305, Mechanism::Aes256Gcm] {
            let wrapping_key = syscall!(client.generate_key(
                mechanism,
                StorageAttributes::new().set_persistence(Internal)
            ))
            .key;

            let sk = syscall!(client.generate_key(
                Mechanism::P384,
                StorageAttributes::new().set_persistence(Volatile)
            ))
            .key;

            let pk = syscall!(client.derive_key(
                Mechanism::P384,
                sk,
                None,
                StorageAttributes::new().set_persistence(Volatile)
            ))
            .key;

            let wrapped =
                syscall!(client.wrap_key(mechanism, wrapping_key, sk, &[], None)).wrapped_key;

            assert!(wrapped.len() <= 128);

            let unwrapped = syscall!(client.unwrap_key(
                mechanism,
                wrapping_key,
                wrapped,
                &[],
                &[],
                StorageAttributes::new().set_persistence(Volatile)
            ))
            .key
            .unwrap();
            let message = b"P384 wrapped key test";

            let signature = syscall!(client.sign(
                Mechanism::P384,
                unwrapped,
                message,
                SignatureSerialization::Raw
            ))
            .signature;

            let result = syscall!(client.verify(
                Mechanism::P384,
                pk,
                message,
                &signature,
                SignatureSerialization::Raw
            ));

            assert!(result.valid);
        }
    })
}
