//! System backup public key distribution client (D-008, D-020, D-021).
//!
//! Domains fetch the active **system backup key** public material from
//! CoreTopologie (`requete.CoreTopologie.getBackupPublicKey`, L3Protege) and use
//! it to (a) produce `backup_ct` for V2 key commands (CA path) and (b) derive
//! the per-domain backup secret used to encrypt backup files (backup path).
//!
//! Fails closed when no backup key is registered (D-021): any error is returned
//! to the caller, which rejects the command instead of falling back to a weaker
//! key.

use crate::constantes::{DOMAINE_TOPOLOGIE, Securite};
use crate::error::Error as CommonError;
use crate::generateur_messages::RoutageMessageAction;
use crate::v3::facades::message_outbound::MessageOutboundFacade;
use millegrilles_cryptographie::cle_entree;
use serde::Deserialize;
use tracing::debug;

/// Request action registered by CoreTopologie (`REQUETE_GET_BACKUP_PUBLIC_KEY`).
pub const REQUETE_GET_BACKUP_PUBLIC_KEY: &str = "getBackupPublicKey";

/// Active system backup public key, decoded and validated.
#[derive(Debug, Clone)]
pub struct ClePubliqueBackup {
    /// `backupKeyId` — recomputed locally with `calculer_backup_key_id` and
    /// cross-checked against the value reported by CoreTopologie.
    pub backup_key_id: String,
    /// `"x448"` (§11.4). Validated fail-closed at fetch time; propagated to the
    /// derivation material (`InfoDerivationBackup.enc_algo`) and the backup file
    /// header so the classical algorithm is never hard-coded downstream — a
    /// migration to a new classical algorithm only updates the §11.4 gate here.
    pub algo_classical: String,
    /// `"mlkem-1024"` etc. (§11.4).
    pub algo_pq: String,
    /// Raw classical public key bytes (56 for X448).
    pub pub_key_classical_raw: Vec<u8>,
    /// Raw ML-KEM public key bytes (non-SPKI).
    pub pub_key_pq_raw: Vec<u8>,
}

/// Response of `getBackupPublicKey` (snake_case, mirrors CoreTopologie
/// `ResponseBackupPublicKey`; error responses use the `ErrorMessage` shape).
#[derive(Deserialize)]
struct ReponseBackupPublicKey {
    ok: bool,
    #[serde(default)]
    code: Option<u16>,
    #[serde(default)]
    err: Option<String>,
    #[serde(default)]
    backup_key_id: Option<String>,
    #[serde(default)]
    algo_classical: Option<String>,
    #[serde(default)]
    algo_pq: Option<String>,
    #[serde(default)]
    pub_key_classical: Option<String>,
    #[serde(default)]
    pub_key_pq: Option<String>,
}

/// Fetch the active backup public key from CoreTopologie.
///
/// Fails closed (D-021): any error — no key registered, access denied,
/// malformed response, `backupKeyId` mismatch — is returned to the caller,
/// which rejects the V2 command.
pub async fn recuperer_cle_publique_backup(
    outbound: &MessageOutboundFacade,
) -> Result<ClePubliqueBackup, CommonError> {
    let routing = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE,
        REQUETE_GET_BACKUP_PUBLIC_KEY,
        vec![Securite::L3Protege],
    ).build();

    let reponse = outbound.send_request(routing, serde_json::json!({})).await?;
    let valeur: serde_json::Value = reponse.message.deserialize()?;
    let reponse: ReponseBackupPublicKey = serde_json::from_value(valeur)?;

    if !reponse.ok {
        return Err(CommonError::String(format!(
            "getBackupPublicKey refused: code={:?} err={:?}",
            reponse.code, reponse.err
        )));
    }

    let backup_key_id = reponse.backup_key_id
        .ok_or_else(|| CommonError::Str("getBackupPublicKey: backupKeyId absent"))?;
    let algo_classical = reponse.algo_classical
        .ok_or_else(|| CommonError::Str("getBackupPublicKey: algoClassical absent"))?;
    let algo_pq = reponse.algo_pq
        .ok_or_else(|| CommonError::Str("getBackupPublicKey: algoPq absent"))?;
    let pub_key_classical = reponse.pub_key_classical
        .ok_or_else(|| CommonError::Str("getBackupPublicKey: pubKeyClassical absent"))?;
    let pub_key_pq = reponse.pub_key_pq
        .ok_or_else(|| CommonError::Str("getBackupPublicKey: pubKeyPq absent"))?;

    if algo_classical != "x448" {
        return Err(CommonError::String(format!(
            "getBackupPublicKey: algoClassical inattendu '{}' (x448 attendu, §11.4)", algo_classical
        )));
    }

    let pub_key_classical_raw = cle_entree::b64url_decode(&pub_key_classical)?;
    let pub_key_pq_raw = cle_entree::b64url_decode(&pub_key_pq)?;

    // Cross-check the id: restore computes it with the canonical primitive,
    // so the value we store in `backup_key_id` must match exactly.
    let backup_key_id_local = cle_entree::calculer_backup_key_id(&pub_key_classical_raw);
    if backup_key_id_local != backup_key_id {
        return Err(CommonError::String(format!(
            "getBackupPublicKey: backupKeyId divergent (topology={}, local={})",
            backup_key_id, backup_key_id_local
        )));
    }

    debug!("recuperer_cle_publique_backup: cle active {}", backup_key_id_local);

    Ok(ClePubliqueBackup {
        backup_key_id: backup_key_id_local,
        algo_classical,
        algo_pq,
        pub_key_classical_raw,
        pub_key_pq_raw,
    })
}