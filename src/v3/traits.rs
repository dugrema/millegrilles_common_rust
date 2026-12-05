use crate::backup_v2::FichierArchiveBackup;
use crate::configuration::{ConfigurationMq, ConfigurationNoeud, ConfigurationPki};
use crate::error::Error as CommonError;
use crate::generateur_messages::{RoutageMessageAction, RoutageMessageReponse};
use crate::v3::impls::backup_restorer::RestorationState;
use crate::v3::impls::rabbitmq_consumer::InboundMessage;
use crate::v3::models::{BackupPreflightResult, BackupPrivateKeys, DecryptedKey, FilehostClient, GeneratedSecretKey, TransactionOperationAggregator, TransactionWrapper, VerifiedResponseMessage};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use millegrilles_cryptographie::chiffrage_docs::EncryptedDocument;
use millegrilles_cryptographie::chiffrage_mgs4::CipherMgs4;
use millegrilles_cryptographie::messages_structs::{MessageKind, MessageMilleGrillesBufferDefault, MessageMilleGrillesOwned, MessageMilleGrillesRefDefault};
use millegrilles_cryptographie::x509::EnveloppeCertificat;
use millegrilles_cryptographie::x509_store::ValidateurX509;
use mongodb::{bson::Document, ClientSession, Collection};
use millegrilles_cryptographie::multibase::Base;
use multihash_codetable::Code;
use millegrilles_cryptographie::openssl::pkey::{PKey, Private};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use jwt_simple::prelude::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::mpsc::Receiver;
use crate::common_messages::BackupEvent;

#[async_trait]
pub trait MessagingService: Send + Sync {
    /// Emits a message, does not wait for a response (i.e. supported types are Event, Response, non-blocking Commands)
    /// This is fire and forget (no confirmation expected)
    async fn emit(&self, message: MessageMilleGrillesBufferDefault, routing: Option<RoutageMessageAction>)
                  -> Result<(), CommonError>;

    /// Sends a message and waits for a response. Used for requests and blocking commands only.
    async fn send(&self, message: MessageMilleGrillesBufferDefault, routing: RoutageMessageAction)
                  -> Result<VerifiedResponseMessage, CommonError>;

    /// Emits a response
    async fn respond(&self, message: MessageMilleGrillesBufferDefault, routing: RoutageMessageReponse)
                  -> Result<(), CommonError>;

    /// Take the message receiver from the queue registry for a named queue.
    fn take_named_q_rx(&self, q_name: &str) -> Result<Receiver<InboundMessage>, CommonError>;

    /// Returns ready when the MQ connection is active and a reply_q defined
    async fn is_ready(&self) -> Result<bool, CommonError>;
}

#[async_trait]
pub trait PkiService: ValidateurX509 + Send + Sync {
    /// Loads and validates a PEM file. ca_pem is optional (only required for loading from different system)
    /// date=None means current date
    fn validate_pem(&self, pem_chain: &str, ca_pem: Option<&str>, date: Option<&DateTime<Utc>>)
        -> Result<Arc<EnveloppeCertificat>, CommonError>;

    /// Verifies all security components of the message. Returns the parsed certificate.
    /// Fails with an Error on any issue.
    async fn validate_message(&self, message: &MessageMilleGrillesOwned) -> Result<Arc<EnveloppeCertificat>, CommonError>;

    fn validate_message_with_cert(&self, message: &MessageMilleGrillesOwned, enveloppe: &EnveloppeCertificat) -> Result<(), CommonError>;

    async fn validate_message_ref(&self, message: &MessageMilleGrillesRefDefault) -> Result<Arc<EnveloppeCertificat>, CommonError>;

    /// A cached public key implies the corresponding certificate has been verified and is currently valid.
    fn is_cached_pk_valid(&self, public_key: &str) -> bool;
}

#[async_trait]
pub trait ChiffrageService: Send + Sync {
    fn get_encryption_publickeys(&self) -> Vec<Arc<EnveloppeCertificat>>;
    fn encryption_key_maintenance(&self);
    fn add_encryption_publickey(&self, certificat: Arc<EnveloppeCertificat>) -> Result<(), CommonError>;
    fn decrypt_document(&self, value: EncryptedDocument) -> Result<Value, CommonError>;
    /// Generates a new key that can be decrypted by the CA master key
    async fn generate_new_key(&self, domains: &Vec<String>) -> Result<GeneratedSecretKey, CommonError>;
    async fn digest_file(&self, path: &Path, code: Code, base: Base) -> Result<String, CommonError>;
    fn get_cipher_mgs4(&self, key: &DecryptedKey) -> Result<CipherMgs4, CommonError>;
}

pub trait ConfigService: Send + Sync {
    fn get_configuration_mq(&self) -> &ConfigurationMq;
    fn get_configuration_pki(&self) -> &ConfigurationPki;
    fn get_configuration_instance(&self) -> &ConfigurationNoeud;
}

/// Message and document formatting
pub trait FormatService: Send + Sync {
    fn build_response(&self, message: Value) -> Result<(MessageMilleGrillesBufferDefault, String), CommonError>;
    fn build_encrypted_response(&self, message: Value, certificat_demandeur: &EnveloppeCertificat)
                                -> Result<(MessageMilleGrillesBufferDefault, String), CommonError>;
    fn build_action_message(&self, type_message: MessageKind, routage: &RoutageMessageAction, message: Value)
                            -> Result<(MessageMilleGrillesBufferDefault, String), CommonError>;
    fn build_encrypted_action_message(&self, type_message: MessageKind, routage: &RoutageMessageAction, 
                                      message: Value, keys: Vec<&EnveloppeCertificat>) 
        -> Result<(MessageMilleGrillesBufferDefault, String), CommonError>;
}

#[async_trait]
pub trait BackupService: Send + Sync {
    async fn backup_domain(
        &self,
        domain_name: &str,
        redolog_collection_name: &str,
        incremental: bool,
    ) -> Result<Option<BackupPreflightResult>, CommonError>;

    async fn transfer_backup_files_to_filehost(&self, domain_name: &str) -> Result<(), CommonError>;

    async fn restore_domain(
        &self,
        domain_name: &str,
        redolog_collection_name: &str,
        tracking_collection_name: &str,
        resume: bool,
        disable_certificate_validation: bool,
        version: Option<String>,
        master_key: Option<&PKey<Private>>,
        backup_keys: Option<&BackupPrivateKeys>,
    ) -> Result<RestorationState, CommonError>;
}

#[async_trait]
pub trait DatabaseService: Send + Sync {
    async fn get_collection(&self, name: &str) -> Result<Collection<Document>, CommonError>;
}

#[async_trait]
pub trait TransactionService: Send + Sync {
    async fn process_transaction(&self, wrapper: TransactionWrapper, session: Option<&mut ClientSession>) -> Result<(), CommonError>;
    async fn process_value(&self, domain: &str, action: &str, value: Value, session: Option<&mut ClientSession>) -> Result<String, CommonError>;

    /// Checks the router and returns true if all transactions must be flushed prior to this new transaction.
    fn is_must_flush(&self, message: &MessageMilleGrillesOwned) -> bool;

    async fn route_transaction(
        &self,
        message: MessageMilleGrillesOwned,
        certificate: Arc<EnveloppeCertificat>,
        aggregator: Option<TransactionOperationAggregator>
    ) -> Result<TransactionOperationAggregator, CommonError>;
    async fn run_aggregator(
        &self,
        aggregator: TransactionOperationAggregator,
    ) -> Result<(), CommonError>;
}

#[async_trait]
pub trait TransactionRouter: Send + Sync {
    async fn route(
        &self,
        action: String,
        wrapper: TransactionWrapper
    ) -> Result<TransactionOperationAggregator, CommonError>;

    /// When true, all transactions must be flushed prior to running the transaction
    fn is_must_flush(&self, _message: &MessageMilleGrillesOwned) -> bool {
        false
    }
}

#[async_trait]
pub trait FilehostService: Send + Sync {
    /// Opens an https session with the filehost.
    /// Fetches the filehost status as a test.
    async fn connect(&self) -> Result<FilehostClient, CommonError>;
    /// Removes client session, will get a new one on next connect(). Can be used to force retry.
    async fn disconnect(&self) -> Result<(), CommonError>;

    /// Uploads a backup file to the filehost.
    /// Version is required for Incremental files (it is the matching Concatene digest suffix).
    async fn put_backup_file(&self, file: &FichierArchiveBackup, version: Option<&String>) -> Result<(), CommonError>;
}

#[async_trait]
pub trait PresenceService: Send + Sync {
    async fn emit_domain_presence(&self, domain_name: &str, reclame_fuuids: Option<bool>) -> Result<(), CommonError>;
    async fn emit_backup_event(&self, event: BackupEvent) -> Result<(), CommonError>;
}

#[async_trait]
pub trait DocumentEncryptionService: Send + Sync {
    /// Encrypt a document. Uses an automatically managed key.
    async fn encrypt<S>(&self, value: &S) -> Result<EncryptedDocument, CommonError> where S: Serialize + Sync;

    /// Decrypts a document. Fetches the key from the keymaster.
    async fn decrypt<D>(&self, value: &EncryptedDocument) -> Result<D, CommonError> where D: DeserializeOwned;
}
