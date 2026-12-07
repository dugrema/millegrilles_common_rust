use crate::backup_v2::{FichierArchiveBackup, HeaderFichierArchive, InfoDerivationBackup, TypeArchive};
use crate::certificats::VerificateurPermissions;

use crate::error::Error as CommonError;
use crate::v3::facades::message_inbound::MessageValidated;
use millegrilles_cryptographie::base64::Engine;
use millegrilles_cryptographie::base64::engine::general_purpose;
use bson::{Bson, Document, doc, serde_helpers::datetime::FromChrono04DateTime};
use chrono::serde::ts_milliseconds;
use chrono::{DateTime, Utc};
use jwt_simple::prelude::Deserialize;
use millegrilles_cryptographie::chiffrage::{CleSecrete, FormatChiffrage};
use millegrilles_cryptographie::cle_entree::{CleEntreeV2, calculer_backup_key_id, chiffrer_cle_secrete_v2, deduire_secret_backup_domaine};
use millegrilles_cryptographie::chiffrage_cles::{CleDechiffrageX25519Impl, CleSecreteSerialisee};
use millegrilles_cryptographie::ed25519_dalek::SigningKey;
use millegrilles_cryptographie::maitredescles::SignatureDomaines;
use millegrilles_cryptographie::messages_structs::MessageMilleGrillesOwned;
use millegrilles_cryptographie::x25519::CleSecreteX25519;
use millegrilles_cryptographie::x509::{AlgoCleX, EnveloppeCertificat, EnveloppePrivee, parse_encrypted_private_key};
use mongodb::options::WriteModel;
use millegrilles_cryptographie::openssl::pkey::{Id, PKey, Private, Public};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use multihash_codetable::Code;
use crate::hachages::hacher_bytes_vu8;
use crate::rabbitmq_dao::ConfigRoutingExchange;

pub struct VerifiedResponseMessage {
    pub message: MessageMilleGrillesOwned,
    pub certificate: Arc<EnveloppeCertificat>,
}

impl VerifiedResponseMessage {
    pub fn is_ok(&self) -> Result<bool, CommonError> {
        ErrorMessage::is_ok(&self.message)
    }
    pub fn is_err(&self) -> Result<(bool, Option<String>), CommonError> {
        ErrorMessage::is_err(&self.message)
    }
}

#[derive(Clone)]
pub struct TransactionWrapper {
    pub message: MessageMilleGrillesOwned,
    pub certificate: Arc<EnveloppeCertificat>,
    /// Decrypted content when applicable
    pub content: Option<Value>,
}

impl TransactionWrapper {
    pub fn get_routing_action(&self) -> Option<&str> {
        if let Some(routing) = self.message.routage.as_ref() {
            if let Some(action) = routing.action.as_ref() {
                return Some(action.as_str());
            }
        }
        None
    }
    pub fn get_certificate_user_id(&self) -> Option<String> {
        if let Ok(value) = self.certificate.get_user_id() {
            return value
        }
        None
    }
}

impl From<MessageValidated> for TransactionWrapper {
    fn from(value: MessageValidated) -> Self {
        Self {
            message: value.message,
            certificate: value.certificate,
            content: value.content,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BatchInsertions {
    pub collection_name: String,
    pub insertions: Vec<Document>
}

impl BatchInsertions {
    pub fn new(collection_name: &str, insertions: Vec<Document>) -> Self {
        Self {
            collection_name: collection_name.to_string(),
            insertions,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowTransactionTracking {
    pub bid: Bson,
    pub ok: bool,
    pub id: String,
    #[serde(with = "FromChrono04DateTime")]
    pub processed: chrono::DateTime<Utc>,
}

impl TryFrom<&MessageMilleGrillesOwned> for RowTransactionTracking {
    type Error = CommonError;
    fn try_from(value: &MessageMilleGrillesOwned) -> Result<Self, CommonError> {
        let bid_complete = match hex::decode(value.id.as_str()) {
            Ok(value) => value,
            Err(_e) => {
                // Probably not a hex digest, e.g. old uuidv4. Just re-hash the string.
                hacher_bytes_vu8(value.id.as_bytes(), Some(Code::Blake2s256))
            }
        };
        let bid_truncated = &bid_complete[0..16];
        let bid_truncated_base64 = general_purpose::STANDARD.encode(bid_truncated);
        let bid_truncated_bson = Bson::Binary(bson::Binary::from_base64(bid_truncated_base64, None)
            .expect("bid_truncated_bson base64"));
        Ok(Self {
            bid: bid_truncated_bson,
            ok: true,
            id: value.id.clone(),
            processed: value.estampille,
        })
    }
}

#[derive(Debug, Clone)]
/// Used to aggregate transaction operations.
/// Simplifies batching on rebuilds (redo).
pub struct TransactionOperationAggregator {
    /// List of tracking rows to add for the transaction.
    pub tracking: Option<Vec<Document>>,
    /// Insertions run first as a batch, they must not have any dependency (e.g. deletion to avoid duplicate)
    pub batch_insertions: Option<Vec<BatchInsertions>>,
    /// Operations that can run concurrently (e.g. updating/deleting entries from different collections)
    /// These operations can depend on batch_insertions because insertions always run first.
    pub unordered: Option<Vec<WriteModel>>,
    /// Operations that must be run in order, e.g. "update val=val+1" then "delete where val>10".
    /// They will always be run after the batch_insertions and unordered operations.
    pub ordered: Option<Vec<WriteModel>>,
    /// Set to true when the backup contains legacy transactions.
    /// This allows workarounds while processing older backups.
    pub legacy: bool,
    /// When true, suggests that a commit should be done immediately.
    pub flush: bool,
}

impl TransactionOperationAggregator {
    pub fn new() -> Self {
        Self {
            tracking: None,
            batch_insertions: None,
            unordered: None,
            ordered: None,
            legacy: false,
            flush: false,
        }
    }

    pub fn batch_insertion(&mut self, operation: BatchInsertions) -> Result<&mut Self, CommonError> {
        if self.ordered.is_some() {
            Err(CommonError::Str("Cannot use batch insertion once ordered list is used"))?
        }
        self.batch_insertions.get_or_insert(vec![]).push(operation);
        Ok(self)
    }

    pub fn add_unordered(&mut self, operation: WriteModel) -> Result<&mut Self, CommonError> {
        if self.ordered.is_some() {
            Err(CommonError::Str("Cannot use unordered operations once ordered list is used"))?
        }
        self.unordered.get_or_insert(vec![]).push(operation);
        Ok(self)
    }

    pub fn add_ordered(&mut self, operation: WriteModel) -> &mut Self {
        self.ordered.get_or_insert(vec![]).push(operation);
        self
    }

    pub fn merge(&mut self, other: Self) -> Result<(), CommonError> {
        // Pass in the legacy flag (only goes from false to true)
        if self.legacy || other.legacy {
            return Err(CommonError::Str("Cannot merge legacy operations, flush all transactions first"))?
        }

        // Tracking entries
        match self.tracking.as_mut() {
            Some(tracking) => {
                if let Some(other_tracking) = other.tracking {
                    tracking.extend(other_tracking);
                }
            }
            None => {
                self.tracking = other.tracking;
            }
        }

        // // Presence of ordered operations determine how processing can be done  - TODO Need to review this
        //if self.ordered.is_none() {
            match self.batch_insertions.as_mut() {
                Some(insertions) => {
                    if let Some(other_insertions) = other.batch_insertions {
                        insertions.extend(other_insertions);
                    }
                }
                None => {
                    self.batch_insertions = other.batch_insertions;
                }
            }
            match self.unordered.as_mut() {
                Some(unordered) => {
                    if let Some(other_unordered) = other.unordered {
                        unordered.extend(other_unordered);
                    }
                }
                None => {
                    self.unordered = other.unordered;
                }
            }
        // } else {
        //     // Must add all remaining operations as ordered
        //     todo!()
        // }

        // Always extend ordered at the end in case other operations were injected (insert, unordered)
        match self.ordered.as_mut() {
            Some(ordered) => {
                if let Some(other_ordered) = other.ordered {
                    ordered.extend(other_ordered);
                }
            }
            None => {
                self.ordered = other.ordered;
            }
        }

        // Keep true once toggled
        self.flush = self.flush || other.flush;

        Ok(())
    }
}

#[derive(Debug)]
pub struct LockFile {
    pub file: File,
    pub path: PathBuf,
}

pub struct BackupPreflightResult {
    pub domain_name: String,
    pub idmg: String,
    pub domain_backup_path: PathBuf,
    /// List of existing backup files in order (Finals, current Concatenated then Incrementals)
    pub files: Vec<FichierArchiveBackup>,
    // Number of transactions currently in the redo-log (not backed-up yet)
    pub redolog_count: usize,
    pub key: DecryptedKey,
    /// V2 re-derivation material (D-020/D-022) — present when the domain backup
    /// secret was *derived* from the system backup key. Stamped on every new
    /// backup file header so the file can be recovered offline with the backup
    /// private key. `None` for legacy domains (CA decryption path).
    pub backup_derivation: Option<InfoDerivationBackup>,
    /// Suffix ot the Concatene file
    pub version: Option<String>,
    /// Flag that will make the process skip invalid transactions instead of raising an exception
    pub danger_drop_invalid_transactions: bool,
}

impl BackupPreflightResult {
    pub fn contains_incremental(&self) -> bool {
        if let Some(last_file) = self.files.last() {
            if last_file.header.type_archive == TypeArchive::Incremental.to_string() {
                return true
            }
        }
        false
    }

    pub fn count_incrementals(&self) -> usize {
        self.files
            .iter()
            .filter(|f| f.header.type_archive == TypeArchive::Incremental.to_string())
            .count()
    }
}

/// System backup secret keys (X448 + ML-KEM) loaded from encrypted PKCS#8 PEMs.
///
/// Used in restore mode (D-022) to re-derive the domain backup secret offline.
/// The re-derivation material comes from each backup file header
/// (`backup_enc_pub` / `backup_pqc_enc_pub`, with `backup_enc_algo` selecting
/// the classical algorithm); the derived secret itself is never persisted.
pub struct BackupPrivateKeys {
    pub x448_priv: PKey<Private>,
    pub mlkem_priv: PKey<Private>,
}

impl BackupPrivateKeys {
    /// Load both PEM files (encrypted PKCS#8, password-protected).
    pub fn from_pem_files(
        x448_path: &Path,
        mlkem_path: &Path,
        x448_password: &str,
        mlkem_password: &str,
    ) -> Result<Self, CommonError> {
        let x448_priv = parse_encrypted_private_key(x448_path, x448_password)?;
        let mlkem_priv = parse_encrypted_private_key(mlkem_path, mlkem_password)?;
        Ok(Self { x448_priv, mlkem_priv })
    }

    /// Identifier of the system backup key matching these private keys
    /// (BLAKE2s-22 of the X448 public key). Cross-checked against the
    /// `backup_key_id` of the V2 files being restored — fail closed (D-022).
    pub fn key_id(&self) -> Result<String, CommonError> {
        let pub_raw = self.x448_priv.raw_public_key()?;
        Ok(calculer_backup_key_id(&pub_raw))
    }
}

pub struct RestorePreflightResult<'a> {
    pub domain_name: String,
    pub idmg: String,
    pub domain_backup_path: PathBuf,
    /// List of existing backup files in order (Finals, current Concatenated then Incrementals)
    pub files: Vec<FichierArchiveBackup>,
    /// Transaction count from all file headers
    pub file_transaction_count: u64,
    /// Number of transactions currently in the redo-log (not backed-up yet)
    pub redolog_count: usize,
    pub keys: Mutex<HashMap<String, DecryptedKey>>,
    /// Used when resuming, this is the last processed transaction id in the tracking table
    pub last_processed_id: Option<String>,
    pub master_key: Option<&'a PKey<Private>>,
    /// System backup secret keys for the offline re-derivation path (D-022).
    /// When provided, V2 files (header carries `backup_key_id`) are restored
    /// without needing the CA master key.
    pub backup_keys: Option<&'a BackupPrivateKeys>,
}

impl<'a> RestorePreflightResult<'a> {
    pub fn decrypt_key(&self, archive_header: &HeaderFichierArchive) -> Result<CleDechiffrageX25519Impl, CommonError> {
        let key_id = archive_header.cle_id.as_str();

        {
            let guard = self.keys.lock().unwrap();
            if let Some(key) = guard.get(&key_id.to_string()) {
                // Inject the nonce/format from the backup file into the key
                let mut value: CleDechiffrageX25519Impl = key.try_into()?;
                value.nonce = Some(archive_header.nonce.clone());
                value.format = archive_header.format.as_str().try_into()?;
                return Ok(value)
            }
        }

        // Key not cached: try the V2 backup-key re-derivation path first (D-022)
        if let Some(result) = self.decrypt_key_backup(archive_header)? {
            return Ok(result);
        }

        // Key not cached, but we have a decryption key (legacy CA path)
        match self.master_key.as_ref() {
            Some(master_key) => {
                // Decrypt directly
                let signature = archive_header.cle_dechiffrage.clone();
                let decrypted_key = signature.dechiffrer_ca(master_key)?;

                // Rebuild DecryptedKey for the cache
                let cached_key = DecryptedKey {
                    signature: Some(signature),
                    key: CleSecreteSerialisee::from_cle_secrete(decrypted_key.clone(), Some(key_id), None, None::<&str>, None::<&str>)?,
                    secret: decrypted_key.clone(),
                };
                {
                    // Save the key in map for reuse
                    let mut guard = self.keys.lock().unwrap();
                    guard.insert(key_id.to_string(), cached_key);
                }

                // Build DecryptedKey result
                Ok(CleDechiffrageX25519Impl {
                    cle_chiffree: "".to_string(),
                    cle_secrete: Some(decrypted_key),
                    format: archive_header.format.as_str().try_into()?,
                    nonce: Some(archive_header.nonce.as_str().into()),
                    verification: None,
                })
            },
            None => {
                // Should not happen - we already checked that we have the master key
                Err(CommonError::String(format!("Key id {} not found in cache", key_id)))
            }
        }
    }

    /// Offline re-derivation branch (D-022): for V2 files whose secret was
    /// *derived* from the system backup key. Returns `Ok(None)` when the
    /// backup keys were not provided or the file is legacy (CA path), so the
    /// caller can fall through to the master-key decryption.
    ///
    /// Fail closed: when backup keys are provided and the file carries V2
    /// derivation material, a `backup_key_id` mismatch or a missing/invalid
    /// material is an error — never a silent fallback.
    fn decrypt_key_backup(&self, archive_header: &HeaderFichierArchive)
        -> Result<Option<CleDechiffrageX25519Impl>, CommonError>
    {
        let backup_keys = match self.backup_keys {
            Some(keys) => keys,
            None => return Ok(None),
        };
        let info: InfoDerivationBackup = match archive_header.info_derivation() {
            Some(info) => info,
            None => return Ok(None),
        };

        // Cross-check the file against the provided backup key
        let expected_key_id = backup_keys.key_id()?;
        if expected_key_id != info.backup_key_id {
            return Err(CommonError::String(format!(
                "backup_key_id du fichier ({}) ne correspond pas a la cle de backup fournie ({})",
                info.backup_key_id, expected_key_id
            )));
        }

        let secret: [u8; 32] = deduire_secret_backup_domaine(
            &backup_keys.x448_priv,
            backup_keys.mlkem_priv.as_ref(),
            &info.enc_pub,
            &info.pqc_enc_pub,
        )?;
        let secret: CleSecreteX25519 = CleSecrete(secret);

        // Rebuild DecryptedKey for the cache
        let cached_key = DecryptedKey {
            signature: None,
            key: CleSecreteSerialisee::from_cle_secrete(secret.clone(), Some(archive_header.cle_id.as_str()), None, None::<&str>, None::<&str>)?,
            secret: secret.clone(),
        };
        {
            let mut guard = self.keys.lock().unwrap();
            guard.insert(archive_header.cle_id.clone(), cached_key);
        }

        Ok(Some(CleDechiffrageX25519Impl {
            cle_chiffree: "".to_string(),
            cle_secrete: Some(secret),
            format: archive_header.format.as_str().try_into()?,
            nonce: Some(archive_header.nonce.as_str().into()),
            verification: None,
        }))
    }
}

/// Generated domain key (V2 — D-027).
///
/// The secret is **random**: the CA-derived path (`generer_cle_avec_ca`) is
/// removed. Client contract: a key is only considered safely stored once the
/// KeyMaster/CA explicitly accepted it — the V2 command response is that
/// handoff, and the CA generates the backup wrap server-side during dispatch
/// (D-021). There is no CA-side derivability to preserve.
#[derive(Clone)]
pub struct GeneratedSecretKey {
    /// V2 keyId — base64url Ed25519 signature, also the key identifier (§4.5)
    pub key_id: String,
    /// Random 32-byte secret
    pub secret: CleSecrete<32>,
    /// Ready-to-send KeyMaster V2 command (`ajouterCleDomainesV2`)
    pub commande: CommandeAjouterCleDomaineV2,
}

impl GeneratedSecretKey {
    /// Accessor for the secret value
    pub fn secret_key(&self) -> &CleSecrete<32> {
        &self.secret
    }

    /// Generate a new domain key and wrap it for the KeyMaster with the V2
    /// `cle_entree` format (D-027): random secret, ephemeral X25519 ECDH
    /// against the recipient certificate's X-Key extension (OID 1.2.3.4.7,
    /// algo 0x01), keyId signed with the sender's Ed25519 key.
    ///
    /// Fails closed when no recipient carries an X25519 X-Key extension —
    /// the V2 command has no legacy blob fallback.
    pub fn generate(domains: Vec<String>, sender: &EnveloppePrivee, public_keys: Vec<&EnveloppeCertificat>) -> Result<Self, CommonError> {
        // Random secret — no CA derivation (D-027).
        let mut secret_bytes = [0u8; 32];
        millegrilles_cryptographie::openssl::rand::rand_bytes(&mut secret_bytes).expect("rand_bytes");

        let signing_key: SigningKey = sender.try_into()?;

        // Select the recipient X25519 key from the X-Key certificate extension.
        let mut keymaster_x_pub: Option<PKey<Public>> = None;
        for certificat in public_keys {
            if let Some(x_key) = certificat.get_x_key()? {
                if x_key.algo == AlgoCleX::X25519 {
                    keymaster_x_pub = Some(PKey::public_key_from_raw_bytes(&x_key.bytes, Id::X25519)
                        .map_err(|e| CommonError::String(format!("GeneratedSecretKey Cle publique X25519 invalide : {:?}", e)))?);
                    break
                }
            }
        }
        let keymaster_x_pub = match keymaster_x_pub {
            Some(key) => key,
            None => return Err(CommonError::Str("GeneratedSecretKey::generate Aucune cle de chiffrement X25519 disponible chez le destinataire (certificat pre-V2 ?)")),
        };

        let entree = chiffrer_cle_secrete_v2(&secret_bytes, &keymaster_x_pub, &signing_key, &domains)?;
        let key_id = entree.keyId.clone();

        Ok(Self {
            key_id,
            secret: CleSecrete(secret_bytes),
            commande: CommandeAjouterCleDomaineV2 {
                version: entree.version,
                key_id: entree.keyId,
                domaines: entree.domaines,
                enc_pub: entree.encPub,
                enc_algo: entree.encAlgo,
                nonce: entree.nonce,
                ct: entree.ct,
                pqc_enc_pub: entree.pqcEncPub,
                pqc_enc_algo: entree.pqcEncAlgo,
            },
        })
    }
}

/// Encapsulates a key response
pub struct DecryptedKey {
    pub signature: Option<SignatureDomaines>,
    pub key: CleSecreteSerialisee,
    pub secret: CleSecreteX25519,
}

impl TryFrom<CleSecreteSerialisee> for DecryptedKey {
    type Error = CommonError;

    fn try_from(key: CleSecreteSerialisee) -> Result<Self, Self::Error> {
        // structfix §2.1: la reponse `dechiffrageV2` ne porte plus de
        // `signature` (champ supprime — obsolete). Les cles V2 sont identifiees
        // par leur keyId; pour les cles V1 legacy, `key.keyId` porte l'ancienne
        // valeur `cle_id` (DB doc §8/A1).
        let secret: CleSecreteX25519 = key.cle_secrete()?;
        Ok(Self {signature: None, key, secret})
    }
}

impl TryFrom<GeneratedSecretKey> for DecryptedKey {
    type Error = CommonError;

    fn try_from(value: GeneratedSecretKey) -> Result<Self, Self::Error> {
        let serialized_key = CleSecreteSerialisee::from_cle_secrete(
            value.secret.clone(),
            Some(value.key_id.clone()),
            None, None::<&str>, None::<&str>,
        )?;
        Ok(Self {
            // V2 (D-027): no SignatureDomaines — the keyId signature inside the
            // cle_entree entry provides sender non-repudiation.
            signature: None,
            key: serialized_key,
            secret: value.secret,
        })
    }
}

impl TryInto<CleDechiffrageX25519Impl> for &DecryptedKey {
    type Error = CommonError;

    fn try_into(self) -> Result<CleDechiffrageX25519Impl, Self::Error> {
        Ok(CleDechiffrageX25519Impl {
            cle_chiffree: "N/A".to_string(),
            cle_secrete: Some(self.secret.clone()),
            format: self.key.format.clone().unwrap_or(FormatChiffrage::MGS4),
            nonce: match self.key.nonce.clone() { Some(nonce) => Some(nonce.to_string()), None => None },
            verification: match self.key.verification.clone() { Some(verif) => Some(verif.to_string()), None => None },
        })
    }
}

#[derive(Serialize, Deserialize)]
pub struct TransactionProcessedRow {
    #[serde(flatten)]
    pub message: MessageMilleGrillesOwned,
    #[serde(with="FromChrono04DateTime")]
    pub processed: DateTime<Utc>,
}

/// Use for serializing in encrypted backup files.
/// This struct will not work for deserializing legacy data (old backups),
/// use db_structs::TransactionOwned for those.
#[derive(Serialize)]
pub struct BackupTransactionRow<'a> {
    #[serde(flatten)]
    pub message: &'a MessageMilleGrillesOwned,
    #[serde(with="ts_milliseconds")]
    pub processed: &'a DateTime<Utc>,
}

#[derive(Clone)]
pub struct BackupResult {
    /// First transaction in the backup, epoch milliseconds
    pub first_transaction: DateTime<Utc>,
    /// Last transaction in the backup, epoch milliseconds
    pub last_transaction: DateTime<Utc>,
    pub count: u64
}

/// Generic message structure, can be used for OK or Errors.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorMessage {
    pub ok: bool,
    pub code: Option<u16>,
    pub err: Option<String>,
}

impl ErrorMessage {
    pub fn ok() -> Self { Self { ok: true, code: None, err: None } }
    pub fn err(msg: &str) -> Self { Self { ok: false, code: None, err: Some(msg.to_string()) } }
    pub fn err_code(code: u16, msg: &str) -> Self { Self { ok: false, code: Some(code), err: Some(msg.to_string()) } }
    pub fn is_ok(value: &MessageMilleGrillesOwned) -> Result<bool, CommonError> {
        let content: Self = value.deserialize()?;
        Ok(content.ok)
    }
    pub fn is_err(value: &MessageMilleGrillesOwned) -> Result<(bool, Option<String>), CommonError> {
        let content: Self = value.deserialize()?;
        Ok((!content.ok, content.err))
    }
}

pub enum PreflightError {
    NothingToDo,
    NotReadyForBackup,
    CommonError(CommonError),
}

impl From<CommonError> for PreflightError {
    fn from(err: CommonError) -> Self { PreflightError::CommonError(err) }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertificateRequest {
    pub fingerprint: String
}

#[derive(Clone, Debug)]
pub struct FilehostClient {
    pub client: reqwest::Client,
    pub url: String,
    pub last_usage: DateTime<Utc>,
    pub last_test: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainPresenceEvent {
    pub instance_id: String,
    pub domaine: String,
    pub sous_domaines: Option<String>,
    pub exchanges_routing: Option<String>,
    pub primaire: bool,
    pub reclame_fuuids: bool,
}

#[derive(Clone, Debug)]
pub struct ConfigQueueV3 {
    pub queue_name: Option<String>,
    pub routing_keys: Vec<ConfigRoutingExchange>,
    pub ttl: Option<u32>,
    pub durable: bool,
    pub autodelete: bool,
}

/// V2 key entry command — `commande.MaitreDesCles.ajouterCleDomainesV2`
/// (docs/pqc_design.md §6.2, §11.3; D-013/D-014).
///
/// Flat fields, no blob, no `SignatureDomaines`. Carries the KeyMaster-facing V2
/// entry (for the symmetric service to decrypt with the KeyMaster's X25519 key).
///
/// **Backup fields are NOT in the command.** The client has no access to backup
/// keys (not even the public component) — they are backend need-to-know only.
/// The CA generates `backup_ct` and `backup_key_id` server-side during dispatch.
///
/// `senderIdmg` and `senderEdPub` are NOT part of the command: the CA and the
/// symmetric service extract them from the validated sender certificate (§6.2.2).
///
/// The CA and symmetric components process this command independently on their own
/// queues; only the CA is authoritative and replies (its keys are always restorable).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandeAjouterCleDomaineV2 {
    /// Key entry format version (2).
    #[serde(default = "version_cle_entree_defaut")]
    pub version: u8,

    /// `base64url(Ed25519 sign(blake2s-256("mg-key-" || json(domaines) || encPub)))`
    /// — 86 chars, also the key identifier (§4.4, §4.5).
    pub key_id: String,

    /// Domains the key grants access to. Part of the signed payload.
    pub domaines: Vec<String>,

    /// KeyMaster-facing wrap of the symmetric key (V2 key entry fields, §4.2).
    /// Decrypted by the symmetric service with KeyMaster's classical (+PQC) private key.
    ///
    /// **Note:** The client does NOT have access to backup keys (not even the public
    /// component). The CA creates the backup-wrapped payload server-side during V2
    /// dispatch. Fields below are the KeyMaster-facing (client-provided) wrap only.
    pub enc_pub: String,
    pub enc_algo: String,
    pub nonce: String,
    pub ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_enc_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_enc_algo: Option<String>,
}

fn version_cle_entree_defaut() -> u8 { 2 }

impl CommandeAjouterCleDomaineV2 {
    pub const VERSION: u8 = 2;

    /// Rebuild the KeyMaster-facing V2 key entry for `cle_entree` decryption (§4.2).
    pub fn construire_entree(&self) -> CleEntreeV2 {
        CleEntreeV2 {
            keyId: self.key_id.clone(),
            version: self.version,
            domaines: self.domaines.clone(),
            encPub: self.enc_pub.clone(),
            encAlgo: self.enc_algo.clone(),
            nonce: self.nonce.clone(),
            ct: self.ct.clone(),
            pqcEncPub: self.pqc_enc_pub.clone(),
            pqcEncAlgo: self.pqc_enc_algo.clone(),
        }
    }

    /// `keyId` is the key identifier in V2 — base64url of the signature itself (§4.5).
    pub fn get_cle_id(&self) -> &str {
        self.key_id.as_str()
    }
}
