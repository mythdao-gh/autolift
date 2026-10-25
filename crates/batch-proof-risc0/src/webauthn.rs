//! Minimal WebAuthn (passkey) verification for the zkVM guest.
//!
//! The `caden` crate previously used here pulls `ring`, which cannot build for
//! riscv32im-risc0-zkvm-elf — so this module implements exactly the assertion checks
//! the funding flow needs (plan §5.3), using pure-RustCrypto primitives:
//!
//! - `clientDataJSON`: type == "webauthn.get", challenge (base64url) == the derived
//!   challenge, origin == https://<rpId>
//! - `authenticatorData`: rpIdHash == sha256(rpId), user-presence flag set
//! - signature: P-256 ECDSA over `authenticatorData ‖ sha256(clientDataJSON)`
//!   (DER-encoded as returned by authenticators)
//! - credential id / user handle binding
//!
//! Attestation-object (create-ceremony) verification is NOT done here — the RA checks
//! that off-chain at enrollment and its signature is verified on-chain (CheckSig).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::EncodedPoint;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use serde::{Deserialize, Serialize};

use statement_v2::sha256;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasskeyCredential {
    pub id: Vec<u8>,
    pub user_id: Vec<u8>,
    pub pubkey_x: [u8; 32],
    pub pubkey_y: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasskeyAssertion {
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// ASN.1 DER ECDSA signature, as authenticators return it.
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub credential_id: Vec<u8>,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
}

/// Verify a WebAuthn authentication assertion for `rp_id` against `challenge`.
pub fn verify_authentication(
    cred: &PasskeyCredential,
    rp_id: &str,
    challenge: &[u8; 32],
    resp: &PasskeyAssertion,
) -> Result<(), &'static str> {
    let client: ClientData =
        serde_json::from_slice(&resp.client_data_json).map_err(|_| "bad clientDataJSON")?;
    if client.ty != "webauthn.get" {
        return Err("clientData type mismatch");
    }
    let got_challenge = URL_SAFE_NO_PAD
        .decode(client.challenge.as_bytes())
        .map_err(|_| "bad challenge base64url")?;
    if got_challenge.as_slice() != challenge {
        return Err("challenge mismatch");
    }
    if client.origin != format!("https://{rp_id}") {
        return Err("origin mismatch");
    }
    if resp.credential_id != cred.id {
        return Err("credential id mismatch");
    }
    if let Some(uh) = &resp.user_handle {
        if *uh != cred.user_id {
            return Err("user handle mismatch");
        }
    }
    let ad = &resp.authenticator_data;
    if ad.len() < 37 {
        return Err("authenticatorData too short");
    }
    if ad[0..32] != sha256(rp_id.as_bytes()) {
        return Err("rpIdHash mismatch");
    }
    if ad[32] & 0x01 == 0 {
        return Err("user presence flag unset");
    }
    let mut signed = ad.clone();
    signed.extend_from_slice(&sha256(&resp.client_data_json));
    let point = EncodedPoint::from_affine_coordinates(
        (&cred.pubkey_x).into(),
        (&cred.pubkey_y).into(),
        false,
    );
    let key = VerifyingKey::from_encoded_point(&point).map_err(|_| "bad credential key")?;
    let sig = Signature::from_der(&resp.signature).map_err(|_| "bad DER signature")?;
    key.verify(&signed, &sig).map_err(|_| "bad passkey signature")
}
