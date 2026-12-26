//! HTTPS cloud KMS [`SignerBackend`] implementation for `pqvcs-sign`.

use std::path::{Path, PathBuf};

use pqvcs_kernel_primitives::crypto::{PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel_primitives::{PrimitiveError, SigError};
use pqvcs_keystore::{SignerBackend, SignerBackendKind};
use zeroize::Zeroizing;

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::error::ToolError;
use crate::https::{https_get_utf8, https_post_json_utf8};
use crate::json::Json;
use crate::json_parse::{parse_json, JsonValue};

/// Maximum response size from an HTTPS KMS endpoint (64 KiB).
const MAX_KMS_RESPONSE_BYTES: usize = 64 * 1024;

/// HTTPS cloud KMS [`SignerBackend`] that signs payloads remotely over TLS
/// without ever holding private key material in `pqvcs-sign` memory.
#[derive(Debug)]
pub(crate) struct HttpsKmsSigner {
    uri: String,
    endpoint: String,
    provider: String,
    key_id_path: String,
    ca_bundle: Option<PathBuf>,
    bearer_token: Option<Zeroizing<String>>,
    public: PublicKey,
}

impl HttpsKmsSigner {
    pub(crate) fn open(
        endpoint: &str,
        provider: &str,
        key_id_path: &str,
        uri: &str,
        ca_bundle: Option<&Path>,
        bearer_token: Option<Zeroizing<String>>,
    ) -> Result<Self, ToolError> {
        let base = endpoint.trim_end_matches('/');
        let pk_url = format!("{base}/v1/keys/{provider}/{key_id_path}");
        let resp = https_get_utf8(
            &pk_url,
            MAX_KMS_RESPONSE_BYTES,
            ca_bundle,
            bearer_token.as_deref().map(String::as_str),
        )
        .map_err(|e| ToolError::SignerBackend(format!("cloud-kms public key fetch failed: {e}")))?;
        let root = parse_json(&resp).map_err(|e| {
            ToolError::SignerBackend(format!("cloud-kms public key response invalid JSON: {e}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::SignerBackend(
                "cloud-kms public key response must be a JSON object".to_owned(),
            )
        })?;
        let alg_str = obj
            .get("algorithm")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::SignerBackend("cloud-kms response missing algorithm".to_owned())
            })?;
        let pk_hex = obj
            .get("public_key")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::SignerBackend("cloud-kms response missing public_key".to_owned())
            })?;
        let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| {
            ToolError::SignerBackend(format!(
                "cloud-kms returned unsupported algorithm '{alg_str}'"
            ))
        })?;
        let pk_bytes = hex::decode(pk_hex).map_err(|_| {
            ToolError::SignerBackend("cloud-kms returned invalid hex in public_key".to_owned())
        })?;
        let public = PublicKey::from_encoded(alg, &pk_bytes).map_err(|_| {
            ToolError::SignerBackend("cloud-kms returned invalid encoded public_key".to_owned())
        })?;
        Ok(Self {
            uri: uri.to_owned(),
            endpoint: base.to_owned(),
            provider: provider.to_owned(),
            key_id_path: key_id_path.to_owned(),
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            bearer_token,
            public,
        })
    }
}

impl SignerBackend for HttpsKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {} ({})", self.uri, self.endpoint)
    }

    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        let sign_url = format!(
            "{}/v1/keys/{}/{}/sign",
            self.endpoint, self.provider, self.key_id_path
        );
        let req =
            Json::Object(vec![("message_b64", Json::text(encode_standard(message)))]).render();
        let resp = https_post_json_utf8(
            &sign_url,
            &req,
            MAX_KMS_RESPONSE_BYTES,
            self.ca_bundle.as_deref(),
            self.bearer_token.as_deref().map(String::as_str),
        )
        .map_err(|_| PrimitiveError::from(SigError::Malformed))?;
        let root = parse_json(&resp).map_err(|_| PrimitiveError::from(SigError::Malformed))?;
        let obj = root
            .as_object()
            .ok_or_else(|| PrimitiveError::from(SigError::Malformed))?;
        let sig_bytes = if let Some(b64) = obj.get("signature_b64").and_then(JsonValue::as_str) {
            decode_standard_whitespace(b64)
                .map_err(|_| PrimitiveError::from(SigError::Malformed))?
        } else if let Some(hex_str) = obj.get("signature").and_then(JsonValue::as_str) {
            hex::decode(hex_str).map_err(|_| PrimitiveError::from(SigError::Malformed))?
        } else {
            return Err(SigError::Malformed.into());
        };
        Ok(Signature::new(self.public.alg(), sig_bytes))
    }
}
