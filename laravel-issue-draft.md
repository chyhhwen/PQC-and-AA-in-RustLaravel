# Let `APP_CIPHER` change without losing existing ciphertext

I'm studying how a Laravel Rust application can replace its cryptographic algorithms over time, using a mock trading site as the example. Rotating the key works well: `APP_PREVIOUS_KEYS` keeps old values readable, and `uses_previous_key()` finds the rows to rewrite. Changing the cipher has no equivalent. As the encryption guide says, it makes existing ciphertext unreadable, even with the old key in `APP_PREVIOUS_KEYS`.

So an application that has data in `Encrypted<T>` columns can't move from the default `AES-256-CBC` to `AES-256-GCM` gradually. Changing `APP_CIPHER` also invalidates every encrypted cookie, which logs everyone out.

## Example

With `laravel-rust` 0.4.0 and Rust 1.99.1:

```rust
use laravel::config::app::App;
use laravel::crypt::{Cipher, Encrypter};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = Encrypter::generate_key(Cipher::Aes256Cbc);

    // APP_CIPHER=AES-256-CBC, the default
    let before = Encrypter::from_config(&App {
        key: Some(key.clone()),
        ..App::default()
    })?;
    let stored = before.encrypt_string("secret")?;

    // APP_CIPHER=AES-256-GCM, with the same key, also listed in APP_PREVIOUS_KEYS
    let after = Encrypter::from_config(&App {
        key: Some(key.clone()),
        previous_keys: vec![key],
        cipher: Cipher::Aes256Gcm,
        ..App::default()
    })?;

    println!("{:?}", after.decrypt_string(&stored)); // Err(InvalidPayload)
    Ok(())
}
```

Moving from AES-128 to AES-256 fails earlier: the old key is refused in `APP_PREVIOUS_KEYS`, because it has the wrong length for the new cipher.

An application can work around this for its own columns by building one `Encrypter` per cipher. It can't do that for cookies, sessions, or `Encrypted<T>`, because the framework builds their encrypter from the configuration at startup and there is no way to replace it.

## What I'd like to write

Previous ciphers could work the way previous keys do:

```ini
APP_CIPHER=AES-256-GCM
APP_PREVIOUS_CIPHERS=AES-256-CBC
```

Laravel would always encrypt with `APP_CIPHER`. To decrypt, it would try the current cipher first, then each previous one, with every key that fits it. Ciphers that aren't listed would still be refused.

The re-encryption command in the guide would then need one method that covers both cases, whatever its name:

```rust
if token.needs_reencryption() {
    update!(user { github_token: token.into_inner() }).await?;
}
```

This needs no change to the payload format. The four current ciphers can already be told apart by the key's length and whether the payload has a tag. That would stop being true if you ever add a cipher such as ChaCha20-Poly1305, whose key, nonce, and tag are the same sizes as AES-256-GCM's, so naming the cipher in new payloads might be worth considering at the same time.
