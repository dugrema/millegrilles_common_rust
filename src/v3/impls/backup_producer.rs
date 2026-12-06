use crate::backup_v2::{FichierArchiveBackup, HeaderFichierArchive, InfoDerivationBackup, TypeArchive};
use crate::constantes::{Securite, COMMANDE_SAUVEGARDER_CERTIFICAT, DOMAINE_PKI, ENV_DROP_INVALID_TRANSACTIONS};
use crate::error::{Error as CommonError, Error};
use crate::generateur_messages::RoutageMessageAction;
use crate::messages_generiques::CommandeSauvegarderCertificat;
use crate::mongo_dao::{MongoDao, MongoDaoImpl, MongoDaoTyped};
use crate::v3::facades::message_outbound::MessageOutboundFacade;
use crate::v3::impls::asyncio_ciphers::{AsyncDecryptionReaderMgs4, AsyncEncryptionWriterMgs4};
use crate::v3::impls::backup_encryption::{get_domain_backup_key, load_backup_keys};
use crate::v3::impls::backup_filehandling::*;
use crate::v3::models::{BackupPreflightResult, BackupResult, BackupTransactionRow, DecryptedKey, PreflightError, TransactionProcessedRow};
use crate::v3::{ChiffrageService, ConfigService};
use async_compression::tokio::bufread::DeflateDecoder;
use async_compression::tokio::write::DeflateEncoder;
use bson::doc;
use chrono::{DateTime, Utc};
use millegrilles_cryptographie::chiffrage_cles::CleDechiffrageX25519Impl;
use millegrilles_cryptographie::chiffrage_mgs4::DecipherMgs4;
use millegrilles_cryptographie::maitredescles::SignatureDomaines;
use millegrilles_cryptographie::x509::EnveloppeCertificat;
use mongodb::ClientSession;
use mongodb::options::Hint;
use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::path::Path;
use async_compression::Level;
use tokio::fs;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{debug, error, warn};
use crate::db_structs::TransactionOwned;

pub async fn preflight_check(
    config: &dyn ConfigService,
    mongo: &dyn MongoDao,
    outbound: &MessageOutboundFacade,
    chiffrage: &dyn ChiffrageService,
    domain_name: &str,
    redolog_collection_name: &str,
    incremental: bool,
) -> Result<BackupPreflightResult, PreflightError> {
    // Check how many transactions are in the redo-log (if incremental, we need at least 1)
    let waiting_transaction_count = check_redo_log_size(mongo, redolog_collection_name).await?;
    let path_backup_root = mongo.get_path_backup();
    let domain_backup_path = path_backup_root.join(domain_name);

    if ! is_system_ready(path_backup_root).await? {
        return Err(PreflightError::NotReadyForBackup)
    }

    // Ensure path is created
    if let Err(e) = fs::create_dir_all(&domain_backup_path).await {
        Err(CommonError::String(format!("Failed to create backup directory {:?}: {:?}", domain_backup_path, e)))?;
    }

    if incremental {
        if waiting_transaction_count == 0 {
            return Err(PreflightError::NothingToDo);
        }
    }

    let certificate = config.get_configuration_pki().get_enveloppe_privee();

    let idmg = certificate.enveloppe_pub.idmg().map_err(|e| PreflightError::CommonError(e.into()))?;

    // Ensure the domain's certificate is saved
    save_certificate_with_pki(
        outbound,
        &certificate.enveloppe_pub.chaine_pem().map_err(|e| PreflightError::CommonError(e.into()))?,
        &certificate.enveloppe_pub.fingerprint().map_err(|e| PreflightError::CommonError(e.into()))?
    ).await?;

    // Check if we have existing incremental backups to concatenate
    let existing_files = load_backup_file_list(
        domain_backup_path.as_path(),
        idmg.as_str()
    ).await?;

    let mut contains_incremental = false;
    if let Some(last_file) = existing_files.last() {
        contains_incremental = last_file.header.type_archive == TypeArchive::Incremental.to_string();
    }

    let mut version: Option<String> = None;
    for file in &existing_files {
        if file.header.type_archive.as_str() == "C" {
            version = Some(get_file_digest_suffix(file.path_fichier.as_path())?);
            println!("File suffix/backup version: {:?}", version);
            break
        }
    }

    if waiting_transaction_count == 0 && ! contains_incremental {
        // We only have 1 backup file (Concatene) and there are no additional transactions to back-up
        // Err(CommonError::Str("All transactions are already in Final/Concatene files, aborting full backup"))?;
        return Err(PreflightError::NothingToDo);
    }

    // Get encryption key for this domain (loads online key, derives a new one
    // from the system backup key when needed — D-020)
    let (decryption_key, backup_derivation) = get_domain_backup_key(
        config,
        outbound,
        chiffrage,
        domain_name,
        domain_backup_path.as_path(),
    ).await?;

    let danger_drop_invalid_transactions = match std::env::var(ENV_DROP_INVALID_TRANSACTIONS) {
        Ok(val) => val.as_str() == "1",
        _ => false,
    };
    if danger_drop_invalid_transactions { warn!("!! DROPPING INVALID TRANSACTIONS !!") }

    Ok(BackupPreflightResult {
        domain_name: domain_name.to_string(),
        idmg,
        domain_backup_path,
        files: existing_files,
        redolog_count: waiting_transaction_count as usize,
        key: decryption_key,
        backup_derivation,
        version,
        danger_drop_invalid_transactions,
    })
}

pub async fn check_redo_log_size(mongo: &dyn MongoDao, redolog_collection_name: &str) -> Result<u64, CommonError> {
    let collection = mongo.get_collection(redolog_collection_name)?;
    Ok(collection.count_documents(doc!{}).await?)
}

pub async fn produce_incremental_backup_file(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    chiffrage: &dyn ChiffrageService,
    domain_info: &BackupPreflightResult,
    redolog_collection_name: &str,
) -> Result<FichierArchiveBackup, CommonError> {
    debug!("Starting incremental backup");

    // let domain_backup_path = mongo.get_path_backup().join(domain_info.domain_name.as_str());
    let domain_backup_path = domain_info.domain_backup_path.as_path();
    let incremental_workfile_path = prepare_backup_workfile(domain_backup_path).await?;

    // Start database transaction - will commit only once the file is completely flushed.
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;

    match process_incremental_file_operations(
        config,
        outbound,
        mongo,
        chiffrage,
        domain_info,
        redolog_collection_name,
        incremental_workfile_path.as_path(),
        &mut session,
    ).await {
        Ok(backup) => {
            // Verify backup file before committing - the commit deletes the data
            if let Err(e) = verify_backup_file(backup.path_fichier.as_path(), domain_info.idmg.as_str(), Some(&domain_info.key)).await {
                error!("Error while verifying new backup file {:?}: {:?}", backup.path_fichier.as_path(), e);
                session.abort_transaction().await?;
                tokio::fs::remove_file(&backup.path_fichier).await.ok();  // Delete file, it is invalid
                return Err(e)
            }

            match session.commit_transaction().await {
                Ok(()) => Ok(backup),
                Err(e) => {
                    error!("Failed to commit transaction, we delete the incremental backup file: {:?}", e);
                    tokio::fs::remove_file(incremental_workfile_path).await.ok();
                    Err(e)?  // Raise the error again
                }
            }
        },
        Err(e) => {
            session.abort_transaction().await?;
            Err(e)
        }
    }
}

async fn process_incremental_file_operations(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    chiffrage: &dyn ChiffrageService,
    domain_info: &BackupPreflightResult,
    redolog_collection_name: &str,
    incremental_workfile_path: &Path,
    session: &mut ClientSession,
) -> Result<FichierArchiveBackup, CommonError> {
    let mut work_file = tokio::io::BufWriter::new(File::create(&incremental_workfile_path).await?);

    // Write the backup header to the file before starting the stream
    let key_id = match &domain_info.key.key.cle_id {
        Some(key_id) => key_id.as_str(),
        None => return Err(CommonError::Str("No key_id in key set")),
    };
    let signing_key = config.get_configuration_pki().get_enveloppe_privee();

    // V2 files (derived secret): cle_dechiffrage is a NonSigne placeholder
    // referencing the cle_id — the re-derivation material is stamped from
    // domain_info.backup_derivation (D-022). Legacy files keep the CA
    // SignatureDomaines (CA-encrypted material).
    let key_signature = match &domain_info.key.signature {
        Some(signature) => signature.clone(),
        None => {
            if domain_info.backup_derivation.is_none() {
                return Err(CommonError::Str("No key_id/domain signature in key set"));
            }
            SignatureDomaines::non_signe(
                &vec![domain_info.domain_name.clone()],
                key_id,
            )?
        },
    };

    let (mut backup_header, header_size) = write_new_header(
        &mut work_file,
        &TypeArchive::Incremental,
        domain_info.idmg.as_str(),
        domain_info.domain_name.as_str(),
        key_id,
        &key_signature,
        signing_key.enveloppe_pub.as_ref(),
        domain_info.backup_derivation.as_ref(),
    ).await?;

    // Create streaming "compression -> encryption -> file writing" pipeline for backup file
    let mut encryptor = AsyncEncryptionWriterMgs4::new(
        work_file,
        chiffrage.get_cipher_mgs4(&domain_info.key)?
    );
    let mut compressor = DeflateEncoder::new(&mut encryptor);

    // Produce backup file content. This also cleans-up the redo-log table.
    let backup_result = extract_redolog_content(
        outbound,
        mongo,
        &mut compressor,
        domain_info,
        redolog_collection_name,
        session
    ).await?;

    // Wind down pipeline
    compressor.shutdown().await?;
    encryptor.shutdown().await?;

    debug!("Production of incremental backup file content complete, handling header/digest");

    let encryption_result = match encryptor.result {
        Some(result) => result,
        None => {
            return Err(CommonError::Str("Encryption results were not available for backup, aborting"));
        }
    };

    // Update the backup header with metadata including decryption information
    backup_header.debut_backup = backup_result.first_transaction;
    backup_header.fin_backup = backup_result.last_transaction;
    backup_header.nombre_transactions = backup_result.count;
    match encryption_result.cles.nonce.as_ref() {
        Some(inner) => {
            backup_header.nonce = inner.clone();
        },
        None => return Err(CommonError::Str("Nonce missing from MGS4 encryption result"))
    }

    // Apply cryptographic signature
    backup_header.content_digest = Some(encryption_result.hachage_bytes);
    backup_header.sign(signing_key.as_ref())?;

    overwrite_backup_file_header(incremental_workfile_path, &backup_header).await?;

    // Extract date information from header
    let first_transaction = backup_result.first_transaction.clone();

    // Rename working file to final file with digest in name
    let backup_path = incremental_workfile_path.parent()
        .expect("Failed to get backup parent directory").to_owned();
    let (path_backup_file, digest_suffix, filesize) = rename_backup_file(
        chiffrage,
        &TypeArchive::Incremental,
        first_transaction,
        domain_info.domain_name.as_str(),
        backup_path.as_path(),
        incremental_workfile_path
    ).await?;

    // Position of first byte of data: 4 bytes (version u16, taille header u16) + header
    let position_data = (4 + header_size) as usize;
    let backup_result = FichierArchiveBackup {
        path_fichier: path_backup_file,
        header: backup_header,
        position_data,
        digest_suffix,
        len: filesize,
    };

    Ok(backup_result)
}

async fn extract_redolog_content<W>(
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    writer: &mut W,
    domain_info: &BackupPreflightResult,
    redolog_collection_name: &str,
    session: &mut ClientSession,
) -> Result<BackupResult, CommonError>
where
    W: AsyncWrite + Unpin,
{
    let collection = mongo.get_collection_typed::<TransactionProcessedRow>(
        redolog_collection_name
    )?;

    // Make a cursor sorted by _processed time, this ensures all transactions are run in the same order.
    // Use a hard limit of 10,000 transactions per incremental file (limits DB cleanup per transaction id).
    debug!("Opening cursor on redo-log collection: {}", redolog_collection_name);
    let mut cursor = collection
        .find(doc!{})
        .hint(Hint::Name("date_processed".into()))
        // .sort(bson::doc!{"_processed": 1})
        .session(&mut *session)
        .batch_size(20)
        .limit(10_000)
        .await?;

    let mut transaction_ids: Vec<String> = Vec::with_capacity(domain_info.redolog_count);
    let mut last_transaction_date: DateTime<Utc> = DateTime::from_timestamp(0, 0).expect("Failed: datetime zero");
    let mut result = BackupResult {
        first_transaction: DateTime::<Utc>::MIN_UTC,
        last_transaction: DateTime::<Utc>::MIN_UTC,
        count: 0,
    };

    // Read all transactions in the mongo redolog collection
    let mut unreadable_transactions = false;
    let mut already_processed_certificate_ids = HashSet::new();
    debug!("Processing entries from redo-log");
    while let Some(transaction) = cursor.next(&mut *session).await {
        match transaction {
            Ok(mut transaction) => {
                // Beancounting
                if result.first_transaction == DateTime::<Utc>::MIN_UTC {
                    result.first_transaction = transaction.processed;
                }
                let previous_last = result.last_transaction;
                result.last_transaction = transaction.processed;
                if previous_last > result.last_transaction {
                    return Err(CommonError::Str("Transaction processing dates are not sorted properly"));
                }
                last_transaction_date = transaction.processed;  // Keep date instance, more precise for cleanup
                result.count += 1;
                // Done beancounting

                // Ensure volatile fields are empty
                transaction.message.millegrille = None;
                transaction.message.attachements = None;

                // Extract certificate from transaction
                if let Some(certificate) = transaction.message.certificat.take() {
                    save_certificate(outbound, &certificate, &mut already_processed_certificate_ids).await?;
                }

                // Keep transaction id for cleanup at the end (delete)
                transaction_ids.push(transaction.message.id.clone());
                // Use wrapper to serialize processed date properly
                let transaction_ser = BackupTransactionRow {
                    message: &transaction.message,
                    processed: &transaction.processed
                };
                let transaction_str = serde_json::to_string(&transaction_ser)?;

                writer.write_all(transaction_str.as_bytes().to_vec().as_slice()).await?;
                // Add line feed (\n) to allow file to be read as "jsonl"
                writer.write_all(b"\n").await?;
                // writer.flush().await?;  // Avoid encryption stream issue
            }
            Err(e) => {
                error!("Error parsing redolog content: {}, will ignore and delete transaction", e);
                unreadable_transactions = true;
            }
        }
    }

    writer.flush().await?;

    debug!("Done reading redo-log content, cleaning-up");

    // Delete processed transactions
    if ! transaction_ids.is_empty() {
        collection
            .delete_many(doc! {"id": {"$in": &transaction_ids}})
            .session(&mut *session)
            .await?;
        transaction_ids.clear();
    }

    // Cleanup all transactions not read properly (deserialize Err) and copy them to another collection
    if unreadable_transactions {
        // We already deleted all successfully backed-up transactions by exact id.
        // This is to remove "bad" rows that cannot be read at all with the proper structure.
        let bson_max_date = bson::DateTime::from_chrono(last_transaction_date);
        let collection = mongo.get_collection(redolog_collection_name)?;
        let collection_bad = mongo.get_collection(format!("{}_BAD", redolog_collection_name).as_str())?;
        let mut cursor = collection
            .find(doc! {"processed": {"$lt": bson_max_date}})
            .session(&mut *session)
            .await?;

        while let Some(result) = cursor.next(&mut *session).await {
            match result {
                Ok(mut doc_value) => {
                    let doc_id = doc_value.remove("_id").expect("Cannot get doc _id");
                    warn!("Transaction redo-log entry id:{} cannot be processed: {:?}", doc_id, doc_value);
                    collection_bad.insert_one(doc_value).await?;
                    transaction_ids.push(doc_id.to_string());
                },
                Err(e) => {
                    error!("Unable to read collection content for cleanup: {:?}", e);
                }
            }
        }

        // Cleanup of bad transactions
        if ! transaction_ids.is_empty() {
            collection
                .delete_many(doc! {"id": {"$in": transaction_ids}})
                .session(&mut *session)
                .await?;
        }
    }

    Ok(result)
}

/// This takes all backup files (previous concatenated and incrementals) and saves them in a new file.
async fn process_concatenated_file_operations(
    config: &dyn ConfigService,
    chiffrage: &dyn ChiffrageService,
    domain_info: &BackupPreflightResult,
    keys: Vec<DecryptedKey>,
    workfile_path: &Path,
) -> Result<HeaderFichierArchive, CommonError> {
    debug!("Map keys for decryption");
    let mut keys_map = HashMap::new();
    for key in keys.into_iter() {
        let key_id = match key.key.cle_id.as_ref() {
            Some(key_id) => key_id,
            None => return Err(CommonError::Str("No key_id/domain signature in key set"))
        };
        keys_map.insert(key_id.to_string(), key);
    }

    debug!("Prepare work file: {:?}", workfile_path);
    let mut work_file = tokio::io::BufWriter::new(File::create(&workfile_path).await?);

    let key_id = match &domain_info.key.key.cle_id {
        Some(key_id) => key_id.as_str(),
        None => return Err(CommonError::Str("No key_id in key set")),
    };
    let signing_key = config.get_configuration_pki().get_enveloppe_privee();

    // V2/legacy split — see process_incremental_file_operations
    let key_signature = match &domain_info.key.signature {
        Some(signature) => signature.clone(),
        None => {
            if domain_info.backup_derivation.is_none() {
                return Err(CommonError::Str("No key_id/domain signature in key set"));
            }
            SignatureDomaines::non_signe(
                &vec![domain_info.domain_name.clone()],
                key_id,
            )?
        },
    };

    let (mut backup_header, _header_size) = write_new_header(
        &mut work_file,
        &TypeArchive::Concatene,
        domain_info.idmg.as_str(),
        domain_info.domain_name.as_str(),
        key_id,
        &key_signature,
        signing_key.enveloppe_pub.as_ref(),
        domain_info.backup_derivation.as_ref(),
    ).await?;
    debug!("Header written, creating pipeline");

    // Create streaming "compression -> encryption -> file writing" pipeline for backup file
    let mut encryptor = AsyncEncryptionWriterMgs4::new(
        work_file,
        chiffrage.get_cipher_mgs4(&domain_info.key)?
    );

    debug!("Creating compressor");
    let mut compressor = DeflateEncoder::with_quality(&mut encryptor, Level::Best);

    // BACKUP
    debug!("Starting transaction extraction");
    let backup_result = extract_transactions_from_backup(domain_info, &keys_map, &mut compressor).await?;

    // Wind down pipeline
    debug!("Shut-down writing pipeline");
    compressor.shutdown().await?;
    encryptor.shutdown().await?;

    let encryption_result = match encryptor.result {
        Some(result) => result,
        None => {
            return Err(CommonError::Str("Encryption results were not available for backup, aborting"));
        }
    };

    // Update the backup header with metadata including decryption information
    backup_header.debut_backup = backup_result.first_transaction;
    backup_header.fin_backup = backup_result.last_transaction;
    backup_header.nombre_transactions = backup_result.count;
    match encryption_result.cles.nonce.as_ref() {
        Some(inner) => {
            backup_header.nonce = inner.clone();
        },
        None => return Err(CommonError::Str("Nonce missing from MGS4 encryption result"))
    }

    // Apply cryptographic signature
    backup_header.content_digest = Some(encryption_result.hachage_bytes);
    backup_header.sign(signing_key.as_ref())?;

    overwrite_backup_file_header(workfile_path, &backup_header).await?;

    Ok(backup_header)
}

async fn extract_transactions_from_backup<W>(
    domain_info: &BackupPreflightResult,
    keys: &HashMap<String, DecryptedKey>,
    writer: &mut W
) -> Result<BackupResult, CommonError> where W: AsyncWrite + Unpin {

    let existing_files = &domain_info.files;
    debug!("Extract transactions from {} existing files", existing_files.len());

    let mut first_transaction: DateTime<Utc> = DateTime::<Utc>::MIN_UTC;
    let mut last_transaction: DateTime<Utc> = DateTime::<Utc>::MIN_UTC;
    let mut transaction_count: u64 = 0;

    for backup_file in existing_files {
        debug!("Processing backup file {:?}", backup_file.path_fichier);
        if backup_file.header.type_archive == TypeArchive::Final.to_string() {
            continue  // Skip final archives, they **MUST NOT** be re-processed
        }

        let key_id = backup_file.header.cle_id.as_str();
        let decipher_key = match keys.get(&key_id.to_string()) {
            Some(key) => {
                // Inject the nonce/format from the backup file into the key
                let mut value: CleDechiffrageX25519Impl = key.try_into()?;
                value.nonce = Some(backup_file.header.nonce.clone());
                value.format = backup_file.header.format.as_str().try_into()?;
                value
            },
            None => return Err(CommonError::String(format!("Key id {} not found", key_id)))
        };

        // Position the file to read from the start of encrypted data
        let mut file = File::open(backup_file.path_fichier.as_path()).await?;
        debug!("Processing backup file {:?}, starting at byte position {}", backup_file.path_fichier, backup_file.position_data);
        file.seek(SeekFrom::Start(backup_file.position_data as u64)).await?;

        // Set-up the streaming pipeline for decrypting/decompressing the transactions
        let decipher = DecipherMgs4::new(&decipher_key)
            .expect("Failed to create decipher");
        let decryptor = AsyncDecryptionReaderMgs4::new(file, decipher);
        let buf_reader = BufReader::new(decryptor);
        let decompressor = DeflateDecoder::new(buf_reader);
        let mut lines = BufReader::new(decompressor).lines();

        while let Some(transaction) = lines.next_line().await? {
            // Validate structure of transaction
            let mut t: TransactionOwned = serde_json::from_str(transaction.as_str())?;
            if let Err(e) = t.verifier_signature() {  // Ensure transaction is valid through self-contained check
                error!("Invalid transaction id {} ({:?}): {:?}\n{:?}", t.id, t.routage, e, t.contenu);
                if domain_info.danger_drop_invalid_transactions {
                    error!("**DROPPING** Invalid transaction id {}", t.id);
                    continue
                } else {
                    return Err(e)
                }
            }

            // Transactions must be in order, this is enforced here. Also bean counting.
            let new_transaction_time = t.processed_date();
            if first_transaction == DateTime::<Utc>::MIN_UTC {
                first_transaction = new_transaction_time.to_owned();
            } else if &first_transaction > new_transaction_time {
                // first_transaction = new_transaction_time;  // Transactions are out of order, always use oldest date
                return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to first"))
            }
            if &last_transaction > new_transaction_time {
                return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to previous transaction"))
            }
            last_transaction = new_transaction_time.to_owned();
            transaction_count += 1;
            if transaction_count % 1000 == 0 {
                debug!("Processed transaction count {}", transaction_count);
            }

            // // Write transaction back to new file
            writer.write_all(transaction.as_bytes()).await?;
            // // Add newline for jsonl format
            writer.write_all(b"\n").await?;
            // writer.flush().await?;  // Issue with writer when overloaded
        }
    }
    debug!("Done reading {} transactions", transaction_count);

    // Flush
    writer.flush().await?;

    Ok(BackupResult {
        first_transaction,
        last_transaction,
        count: transaction_count,
    })
}

async fn save_certificate(
    outbound: &MessageOutboundFacade,
    certificate: &Vec<String>,
    already_processed_ids: &mut HashSet<String>
) -> Result<(), CommonError> {
    // Ensure the certificate is saved by the CorePki domain.
    let certificate_str = certificate.join("\n");
    let certificate_instance = EnveloppeCertificat::try_from(certificate_str.as_str())?;
    let certificate_fingerprint = certificate_instance.fingerprint_pk()?;
    if ! already_processed_ids.contains(&certificate_fingerprint) {

        // Send certificate for saving
        save_certificate_with_pki(outbound, certificate, &certificate_fingerprint).await?;

        // Save fingerprint to avoid re-sending this certificate
        already_processed_ids.insert(certificate_fingerprint);
    }
    Ok(())
}

async fn save_certificate_with_pki(outbound: &MessageOutboundFacade, certificate: &Vec<String>, certificate_fingerprint: &String) -> Result<(), Error> {
    let routing = RoutageMessageAction::builder(
        DOMAINE_PKI, COMMANDE_SAUVEGARDER_CERTIFICAT, vec![Securite::L3Protege]).build();
    let command = CommandeSauvegarderCertificat {
        chaine_pem: certificate.to_owned(),
        ca: None,
    };
    match outbound.send_command(routing, command).await {
        Ok(response) => match response {
            Some(response) => {
                if let Ok((true, e)) = response.is_err() {
                    return Err(CommonError::String(format!("Error when saving certificate: {:?}", e)))
                }
                debug!("Saved certificate {} with CorePki", certificate_fingerprint);
            },
            None => return Err(CommonError::Str("No response received when saving certificate"))
        },
        Err(e) => return Err(CommonError::String(format!("Error saving certificate {}: {:?}", certificate_fingerprint, e)))
    };

    Ok(())
}

pub async fn produce_concatenated_backup_file(
    config: &dyn ConfigService,
    chiffrage: &dyn ChiffrageService,
    outbound: &MessageOutboundFacade,
    domain_info: &BackupPreflightResult
) -> Result<FichierArchiveBackup, CommonError> {
    // Preflight check - ensure at least 1 incremental file is present
    if ! domain_info.contains_incremental() {
        return Err(CommonError::Str("No incremental files found to concatenate"))
    }

    let domain_backup_path = domain_info.domain_backup_path.as_path();
    debug!("Concatenating all backup files for domain {}, using path: {:?}", domain_info.domain_name, domain_backup_path);

    // Fetch all keys required to decrypt existing backups
    let keys = load_backup_keys(outbound, &domain_info.files).await?;
    debug!("Decryption keys loaded: {} keys", keys.len());

    // Set-up the new concatenated workfile
    let workfile = prepare_backup_workfile(domain_backup_path).await?;
    debug!("Using backup workfile: {:?}", workfile);
    let backup_header = process_concatenated_file_operations(
        config,
        chiffrage,
        domain_info,
        keys,
        workfile.as_path()
    ).await?;

    // Extract date information from header
    let first_transaction = backup_header.debut_backup.clone();

    // Rename concatenated workfile to proper value
    let (path_backup_file, digest_suffix, filesize) = rename_backup_file(
        chiffrage,
        &TypeArchive::Concatene,
        first_transaction,
        domain_info.domain_name.as_str(),
        domain_backup_path,
        workfile.as_path()
    ).await?;

    // Renamed file to .notverified, check it and remove suffix if verificate passes
    let filename = path_backup_file.file_name().expect("filename");
    let mut not_verified_path = path_backup_file.clone();
    not_verified_path.set_file_name(format!("{}.notverified", filename.to_string_lossy()));
    fs::rename(&path_backup_file, &not_verified_path).await?;

    // Run a complete check of the file that was just produced
    if let Err(e) = verify_backup_file(not_verified_path.as_path(), domain_info.idmg.as_str(), Some(&domain_info.key)).await {
        error!("Error during verification, deleting the workfile (it is corrupted):\nError {:?}", e);
        if let Err(e) = fs::remove_file(not_verified_path.as_path()).await {
            warn!("Error deleting workfile {:?}.notverified: {:?}", filename.to_str(), e);
        }
        return Err(e)
    }

    // Concatenated file done, rotate all backup folders and move *.mgbak files to backup_NOW (NOW is the date)
    rotate_backup_files(domain_backup_path).await?;

    // Remove .notverified suffix, needs to be done after file rotation
    fs::rename(&not_verified_path, &path_backup_file).await?;

    // Read the position of the data (2 bytes + 2 bytes + header len)
    let position_data = {
        let mut reader = File::open(&path_backup_file).await?;
        let _version = reader.read_u16_le().await?;
        let header_len = reader.read_u16_le().await?;
        reader.shutdown().await?;
        (header_len + 4) as usize
    };

    let backup_result = FichierArchiveBackup {
        path_fichier: path_backup_file,
        header: backup_header,
        position_data,
        digest_suffix,
        len: filesize,
    };

    Ok(backup_result)
}

const DIGEST_PLACEHOLDER: &str = "DUMMY DIGEST - zSEfXUDi5Mbu7pSkHb5mrRtE11kXxzZDxyAYMhx5oKiiCiKryrsWmk1HyNs4P7MXeL2wckhnGLuSJaREq9T7F";
const SIGNATURE_PLACEHOLDER: &str = "DUMMY SIGNATURE - 720ee1bb68b65408356cec3b2f421ff8b3747210fa46f482f002058e87b02f1dfd45fb3277d19868664caf359c1ce161811ad32f0e44b4";

/// Generates and writes a new header. All fields are "maximized" to make space in the file.
/// This writes all file headers (version, length of header, header itself)
///
/// `backup_info`: V2 re-derivation material (D-020/D-022). When present, the
/// optional V2 fields (`backup_key_id`, `backup_enc_pub`, `backup_enc_algo`,
/// `backup_pqc_enc_pub`, `backup_pqc_enc_algo`) are stamped so the file can be
/// recovered offline with the system backup private key. `backup_enc_algo` is
/// always stamped when `backup_info` is present (new V2 files must always
/// carry the classical algorithm). `None` for legacy files (CA decryption path).
pub async fn write_new_header<W>(
    writer: &mut W,
    archive_type: &TypeArchive,
    idmg: &str,
    domain: &str,
    key_id: &str,
    key_signature: &SignatureDomaines,
    certificate: &EnveloppeCertificat,
    backup_info: Option<&InfoDerivationBackup>,
) -> Result<(HeaderFichierArchive, u16), CommonError> where W: AsyncWrite + Unpin {
    static FILE_VERSION: u16 = 1;
    let header = HeaderFichierArchive {
        idmg: idmg.to_string(),
        domaine: domain.to_string(),
        type_archive: archive_type.into(),
        debut_backup: DateTime::<Utc>::MAX_UTC,
        fin_backup: DateTime::<Utc>::MAX_UTC,
        nombre_transactions: u64::MAX,
        cle_id: key_id.to_string(),
        cle_dechiffrage: key_signature.to_owned(),
        nonce: "DUMMY_NONCE_HEADER_40_CHARS_____________".to_string(),
        format: "mgs4".to_string(),
        compression: Some("deflate".to_string()),
        timestamp: Some(Utc::now()),
        content_digest: Some(DIGEST_PLACEHOLDER.to_string()),
        pubkey: Some(certificate.fingerprint()?),
        signature: Some(SIGNATURE_PLACEHOLDER.to_string()),
        backup_key_id: backup_info.map(|info| info.backup_key_id.clone()),
        backup_enc_pub: backup_info.map(|info| info.enc_pub.clone()),
        backup_enc_algo: backup_info.map(|info| info.enc_algo.clone()),
        backup_pqc_enc_pub: backup_info.map(|info| info.pqc_enc_pub.clone()),
        backup_pqc_enc_algo: backup_info.map(|info| info.pqc_enc_algo.clone()),
    };
    let header_str = serde_json::to_string(&header)?;
    let header_size = header_str.len() as u16;
    debug!("Wrote new placeholder header, padded size {}", header_size);

    writer.write_all(&FILE_VERSION.to_le_bytes()).await?;
    writer.write_all(&header_size.to_le_bytes()).await?;
    writer.write_all(header_str.as_bytes()).await?;
    writer.flush().await?;

    Ok((header, header_size))
}
