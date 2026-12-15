//! Request and response models for the API.
//!
//! All models use serde for serialization/deserialization.
//! Storage models represent Valkey data structures.

use serde::{Deserialize, Serialize};

// ============================================================================
// Paste Type
// ============================================================================

/// Paste content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PasteType {
    #[default]
    Text,
    File,
}

// ============================================================================
// Paste Models
// ============================================================================

/// Metadata for paste creation (sent as JSON in multipart form).
#[derive(Debug, Deserialize)]
pub struct PasteMetadata {
    /// Paste ID issued by `POST /api/paste/reserve` (nanoid, 12 chars). The
    /// browser uses it as AES-GCM AAD.
    pub paste_id: String,
    /// Encrypted filename + content_type blob (base64). Server stores opaquely.
    pub encrypted_metadata: String,
    /// Paste type: text or file. Public users restricted to text.
    pub paste_type: PasteType,
    /// TTL in seconds. If omitted, uses server config DEFAULT_TTL_SECS.
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub burn_after_reading: bool,
    #[serde(default)]
    pub has_pin: bool,
    /// HMAC-SHA256(derived_key, paste_id) — server-side PIN verifier (base64).
    /// Required when has_pin is true.
    pub pin_verifier: Option<String>,
}

/// Response to a paste ID reservation.
#[derive(Debug, Serialize)]
pub struct ReservePasteResponse {
    pub id: String,
}

/// Response after creating a paste.
#[derive(Debug, Serialize)]
pub struct CreatePasteResponse {
    pub id: String,
    pub url: String,
}

/// Metadata returned when fetching a paste.
///
/// The paste GET and PIN attempt endpoints send this as the JSON part of a
/// binary frame; the raw ciphertext follows it in the same body (see
/// `routes::paste::paste_frame_response`). It never carries the content.
#[derive(Debug, Serialize)]
pub struct GetPasteResponse {
    /// Encrypted metadata blob (new pastes). Empty for legacy pastes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_metadata: Option<String>,
    /// Legacy plaintext filename (old pastes only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Legacy plaintext content type (old pastes only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub burn_after_reading: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_pin: Option<bool>,
}

/// Paste metadata as stored in Valkey.
/// Content is stored separately on disk via storage::blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasteMeta {
    pub id: String,
    /// Encrypted metadata blob (new pastes).
    #[serde(default)]
    pub encrypted_metadata: String,
    /// Paste type: text or file. Defaults to text for legacy pastes.
    #[serde(default)]
    pub paste_type: PasteType,
    /// Legacy plaintext filename (old pastes only).
    #[serde(default)]
    pub filename: Option<String>,
    /// Legacy plaintext content type (old pastes only).
    #[serde(default)]
    pub content_type: Option<String>,
    pub burn_after_reading: bool,
    pub created_at: u64,
    pub owner_id: Option<String>,
    pub has_pin: Option<bool>,
    /// HMAC-SHA256(derived_key, paste_id) — server-side PIN verifier (base64).
    #[serde(default)]
    pub pin_verifier: Option<String>,
    /// Lowercase hex SHA-256 of the stored blob bytes. `store_paste` always
    /// sets it. The Lua script in `get_paste_atomic` compares it with the blob
    /// on disk before serving or burning, so a blob left over from an earlier
    /// paste with the same ID is never served under this record.
    ///
    /// A record without this field was written before the field existed and
    /// is served unchecked. A record with JSON null here is refused. Serde
    /// reads both as `None`, so the check works on the raw JSON, not on this
    /// struct.
    #[serde(default)]
    pub content_sha256: Option<String>,
    /// Wrong PIN attempts over the paste's life. Written only by the PIN attempt scripts.
    #[serde(default)]
    pub pin_failures: u32,
}

// ============================================================================
// Auth Models
// ============================================================================

/// Request for authentication challenge.
#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub alias: String,
}

/// Response containing nonce for signing.
#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub nonce: String, // base64
}

/// Request to verify signed challenge.
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub alias: String,
    pub challenge_id: String,
    pub signature: String, // base64
}

/// Response after successful verification.
#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub token: String,
    pub role: String,
}

/// Request to register with an invite token.
#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub token: String,
    pub alias: String,
    pub pubkey: String, // base64 Ed25519 public key
}

// ============================================================================
// Admin Models
// ============================================================================

/// Response after creating an invite.
#[derive(Debug, Serialize)]
pub struct CreateInviteResponse {
    pub token: String,
    pub url: String,
}

/// Invite info for admin listing.
#[derive(Debug, Serialize)]
pub struct InviteInfo {
    pub token: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// User info for admin listing.
#[derive(Debug, Serialize)]
pub struct UserInfo {
    pub id: String,
    pub alias: String,
    pub role: String,
    pub created_at: u64,
}

// ============================================================================
// Storage Models
// ============================================================================

/// User data as stored in Valkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredUser {
    pub id: String,
    pub alias: String,
    pub pubkey: String, // base64
    pub role: Role,
    pub created_at: u64,
}

/// Invite data as stored in Valkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredInvite {
    pub token: String,
    pub created_at: u64,
}

/// Challenge data as stored in Valkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredChallenge {
    pub nonce: String, // base64
    pub created_at: u64,
}

/// Session data as stored in Valkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub user_id: String,
    pub role: Role,
    pub created_at: u64,
}

// ============================================================================
// User Roles
// ============================================================================

/// User role types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Trusted,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Trusted => "trusted",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "admin" => Ok(Role::Admin),
            "trusted" => Ok(Role::Trusted),
            _ => Err(format!("Invalid role: {}", s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_meta_json(has_pin: Option<bool>) -> serde_json::Value {
        let mut json = serde_json::json!({
            "id": "abcdefghijkl",
            "burn_after_reading": false,
            "created_at": 0,
            "owner_id": null,
        });
        if let Some(has_pin) = has_pin {
            json["has_pin"] = serde_json::Value::Bool(has_pin);
        }
        json
    }

    #[test]
    fn stored_meta_without_has_pin_key_reads_as_none() {
        let meta: StoredPasteMeta = serde_json::from_value(stored_meta_json(None)).unwrap();
        assert_eq!(meta.has_pin, None);
    }

    #[test]
    fn stored_meta_has_pin_round_trips_as_bool() {
        for has_pin in [false, true] {
            let meta: StoredPasteMeta =
                serde_json::from_value(stored_meta_json(Some(has_pin))).unwrap();
            assert_eq!(meta.has_pin, Some(has_pin));
            let json = serde_json::to_value(&meta).unwrap();
            assert_eq!(json["has_pin"], serde_json::Value::Bool(has_pin));
        }
    }
}
