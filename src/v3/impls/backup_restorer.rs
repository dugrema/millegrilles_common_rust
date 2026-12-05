use crate::constantes::{FIELD_PROCESSED, INDEX_DATE_PROCESSED};
use crate::error::{Error as CommonError, Error};
use crate::hachages::Hacheur;
use crate::mongo_dao::{MongoDao, MongoDaoImpl, MongoDaoTyped};
use crate::v3::facades::message_outbound::MessageOutboundFacade;
use crate::v3::impls::asyncio_ciphers::AsyncDecryptionReaderMgs4;
use crate::v3::impls::backup_encryption::load_backup_keys;
use crate::v3::impls::backup_filehandling::load_backup_file_list;
use crate::v3::impls::backup_producer::check_redo_log_size;
use crate::v3::models::{BackupPrivateKeys, RestorePreflightResult, RowTransactionTracking, TransactionOperationAggregator, TransactionProcessedRow};
use crate::v3::{ConfigService, PkiService, TransactionService};
use async_compression::tokio::bufread::DeflateDecoder;
use bson::doc;
use futures_util::StreamExt;
use millegrilles_cryptographie::chiffrage_mgs4::DecipherMgs4;
use millegrilles_cryptographie::messages_structs::{MessageMilleGrillesOwned, MessageValidable};
use millegrilles_cryptographie::x509::EnveloppeCertificat;
use mongodb::options::Hint;
use millegrilles_cryptographie::multibase::Base;
use multihash_codetable::Code;
use millegrilles_cryptographie::openssl::pkey::{PKey, Private};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::sync::{Arc, Mutex};
use millegrilles_cryptographie::chrono::{DateTime, Duration, Utc};
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};
use tracing::{debug, error, info, warn};
use crate::db_structs::TransactionOwned;

pub async fn restore_preflight_check<'a>(
    config: &dyn ConfigService,
    mongo: &dyn MongoDao,
    outbound: &MessageOutboundFacade,
    domain_name: &str,
    redolog_collection_name: &str,
    tracking_collection_name: &str,
    version: Option<&String>,
    resume: bool,
    master_key: Option<&'a PKey<Private>>,
    backup_keys: Option<&'a BackupPrivateKeys>,
) -> Result<RestorePreflightResult<'a>, CommonError> {
    // Check how many transactions are in the redo-log (if incremental, we need at least 1)
    let path_backup_root = mongo.get_path_backup();
    let domain_backup_path = path_backup_root.join(domain_name);

    let idmg = config.get_configuration_pki().get_enveloppe_privee().enveloppe_pub.idmg()?;

    let file_list = match version {
        Some(_version) => {
            todo!("Handle version")
        },
        None => {
            // Fetch files in *current* backup directory (*.mgbak in domain_backup_path + final/)
            load_backup_file_list(domain_backup_path.as_path(), idmg.as_str()).await?
        }
    };

    // Get total transaction counts from file and redo-log
    let mut file_transaction_count = 0;
    for file in &file_list {
        file_transaction_count += file.header.nombre_transactions;
    }

    let waiting_transaction_count = check_redo_log_size(mongo, redolog_collection_name).await?;

    // Collect all keys
    let keys_map = if master_key.is_some() {
        HashMap::new()  // Return empty map, decryption will occur on the spot ands keys will get cached
    } else if backup_keys.is_some() {
        // Backup keys provided (D-022): V2 files can be decrypted offline via
        // re-derivation, so the online key fetch is best-effort. Legacy files
        // still need either the online keys or the CA master key.
        match load_backup_keys(outbound, &file_list).await {
            Ok(keys) => {
                let mut keys_map = HashMap::new();
                for key in keys.into_iter() {
                    let key_id = match key.key.cle_id.as_ref() {
                        Some(key_id) => key_id,
                        None => Err(CommonError::Str("No key_id/domain signature in key set"))?
                    };
                    keys_map.insert(key_id.to_string(), key);
                }
                keys_map
            },
            Err(e) => {
                warn!("Online key fetch failed during restore with backup keys ({}); V2 files will be decrypted via offline re-derivation", e);
                HashMap::new()
            }
        }
    } else {
        let keys = load_backup_keys(outbound, &file_list).await?;
        let mut keys_map = HashMap::new();
        for key in keys.into_iter() {
            let key_id = match key.key.cle_id.as_ref() {
                Some(key_id) => key_id,
                None => Err(CommonError::Str("No key_id/domain signature in key set"))?
            };
            keys_map.insert(key_id.to_string(), key);
        }
        keys_map
    };

    let last_processed_id = if resume {
        let tracking_collection = mongo.get_collection(tracking_collection_name)?;
        let last_transaction = tracking_collection
            .find_one(doc!{})
            .hint(Hint::Name(INDEX_DATE_PROCESSED.into()))
            .sort(doc!{FIELD_PROCESSED: -1})
            .await?;
        if let Some(last_transaction) = last_transaction {
            let row: RowTransactionTracking = bson::deserialize_from_document(last_transaction)?;
            Some(row.id)    // We have a transaction id
        } else {
            None    // No transactions have been processed
        }
    } else {
        None        // We are not resuming, the tracking table will be truncated
    };

    Ok(RestorePreflightResult {
        domain_name: domain_name.to_string(),
        idmg,
        domain_backup_path,
        files: file_list,
        file_transaction_count,
        redolog_count: waiting_transaction_count as usize,
        keys: Mutex::new(keys_map),
        last_processed_id,
        master_key,
        backup_keys,
    })
}

const CERTIFICATE_CACHE_LIMIT: usize = 250;

pub struct RestorationState {
    pub first_transaction: millegrilles_cryptographie::chrono::DateTime<Utc>,
    pub last_transaction: millegrilles_cryptographie::chrono::DateTime<Utc>,
    pub transaction_count: u64,
    pub initially_skipped: u64,
    skipping: bool,
    aggregator: Option<TransactionOperationAggregator>,
}

pub async fn process_transactions_from_backup<'a>(
    pki: &dyn PkiService,
    config: &dyn ConfigService,
    mongo: &MongoDaoImpl,
    domain_info: &RestorePreflightResult<'a>,
    outbound: &MessageOutboundFacade,
    transaction: &dyn TransactionService,
    redolog_collection_name: &str,
    disable_certificate_validation: bool,
) -> Result<RestorationState, CommonError> {

    // Process all mgbak files
    let mut restoration_state = process_backup_files(pki, config, domain_info, outbound, transaction, disable_certificate_validation).await?;
    if restoration_state.transaction_count != domain_info.file_transaction_count {
        warn!(
            "Was expecting {} transactions according to file headers, we got {} transactions",
            domain_info.file_transaction_count,
            restoration_state.transaction_count,
        )
    } else {
        // Run aggregator after all files completed
        if let Some(aggregator) = restoration_state.aggregator.take() {
            transaction.run_aggregator(aggregator).await?;
        }
        info!("Processed {} transactions from backup files", restoration_state.transaction_count);
    }

    // Process the redo-log collection
    process_redolog_collection(
        pki,
        config,
        mongo,
        outbound,
        transaction,
        redolog_collection_name,
        domain_info,
        &mut restoration_state,
        disable_certificate_validation,
    ).await?;

    // Run last batch of write operations from aggregator when applicable
    if let Some(aggregator) = restoration_state.aggregator.take() {
        transaction.run_aggregator(aggregator).await?;
    }

    let total_expected = domain_info.file_transaction_count + domain_info.redolog_count as u64;
    if total_expected != restoration_state.transaction_count {
        warn!(
            "Was expecting {} transactions according to file headers and redo-log count, we got {} transactions",
            total_expected,
            restoration_state.transaction_count,
        )
    } else {
        info!("Processed {} transactions as expected", restoration_state.transaction_count);
    }

    debug!("Done processing transactions");

    Ok(restoration_state)
}

const TRANSACTION_BACTH_SIZE: u64 = 50;

async fn process_backup_files<'a>(
    pki: &dyn PkiService,
    config: &dyn ConfigService,
    domain_info: &RestorePreflightResult<'a>,
    outbound: &MessageOutboundFacade,
    transaction: &dyn TransactionService,
    disable_certificate_validation: bool,

) -> Result<RestorationState, CommonError> {
    let mut restoration_state = RestorationState {
        first_transaction: millegrilles_cryptographie::chrono::DateTime::<Utc>::MIN_UTC,
        last_transaction: millegrilles_cryptographie::chrono::DateTime::<Utc>::MIN_UTC,
        transaction_count: 0,
        initially_skipped: 0,
        skipping: domain_info.last_processed_id.is_some(),
        aggregator: None,
    };

    // Keep a reference to the module certificate, used in the special case where we disable
    // the certificate validation (e.g. when restoring CorePki)
    let module_certificate = config.get_configuration_pki().get_enveloppe_privee().enveloppe_pub.clone();

    let mut certificate_cache: HashMap<String, Arc<EnveloppeCertificat>> = HashMap::new();
    let mut log_last_update = Utc::now();
    let log_interval = Duration::seconds(1);
    for backup_file in &domain_info.files {
        info!("Processing backup file {:?}", backup_file.path_fichier);

        let is_trusted_mgbak = !disable_certificate_validation && match backup_file.header.verify() {
            Ok(()) => { // Header signature OK
                // Process the file to digest the encrypted content and compare with header
                let mut file = File::open(backup_file.path_fichier.as_path()).await?;
                file.seek(SeekFrom::Start(backup_file.position_data as u64)).await?;
                let mut digester = Hacheur::builder()
                    .digester(Code::Blake2b512)
                    .base(Base::Base58Btc)
                    .build();
                let mut buffer = [0u8; 32*1024];
                loop {
                    let len_read = file.read(&mut buffer).await?;
                    if len_read == 0 {
                        break;
                    }
                    digester.update(&buffer[..len_read]);
                }
                let digest = digester.finalize();
                if Some(&digest) != backup_file.header.content_digest.as_ref() {
                    warn!(
                        "Error verifying backup file {:?}, invalid digest ({:?} != {:?}), marking untrusted",
                        backup_file.path_fichier,
                        digest,
                        backup_file.header.content_digest,
                    );
                    false
                } else {
                    match backup_file.header.pubkey.as_ref() {
                        Some(pubkey) => {
                            let certificate = match certificate_cache.get(pubkey) {
                                Some(certificate) => Some(certificate.clone()),
                                None => {
                                    debug!("Loading certificate {}", pubkey);
                                    // Validate with this header's date
                                    let header_date = backup_file.header.timestamp.as_ref();
                                    match outbound.get_certificate(pubkey, header_date, Some(5_000)).await {
                                        Ok((certificate, valid)) => {
                                            if valid {
                                                if certificate_cache.len() > CERTIFICATE_CACHE_LIMIT {
                                                    certificate_cache.clear();
                                                }
                                                certificate_cache.insert(pubkey.clone(), certificate.clone());
                                                Some(certificate)
                                            } else {
                                                warn!("Error validating certificate with backup header, marking file NOT TRUSTED");
                                                None
                                            }
                                        },
                                        Err(err) => {
                                            warn!("Error validating certificate with backup header: {:?}, marking file NOT TRUSTED", err);
                                            None
                                        }
                                    }
                                }
                            };

                            match certificate {
                                Some(certificate) => {
                                    if pubkey != &certificate.fingerprint()? {
                                        // This should not happen - we loaded the certificate by pubkey
                                        info!("Backup file pubkey does not match certificate, marking untrusted: {:?}", backup_file.path_fichier);
                                        false
                                    } else {
                                        // Check archive date compared to certificate
                                        let not_valid_after = certificate.not_valid_after()?;
                                        let not_valid_before = certificate.not_valid_before()?;
                                        match backup_file.header.timestamp {
                                            Some(timestamp) => {
                                                info!("Backup file signature OK, marking trusted: {:?}", backup_file.path_fichier);
                                                not_valid_after > timestamp && not_valid_before < timestamp
                                            },
                                            None => {
                                                false
                                            }
                                        }
                                    }
                                },
                                None => false
                            }
                        },
                        None => {
                            false
                        }
                    }
                }
            },
            Err(e) => {
                info!("Error verifying backup file {:?}, marking untrusted: {:?}", backup_file.path_fichier, e);
                false  // Not trusted, each transaction will be verified individually
            }
        };

        let decipher_key = domain_info.decrypt_key(&backup_file.header)?;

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

        while let Some(transaction_data) = lines.next_line().await? {

            // Transactions must be in order, this is enforced here.
            // TransactionOwned has a millisecond level processed date.
            // Also bean counting.
            let t: TransactionOwned = match serde_json::from_str(transaction_data.as_str()) {
                Ok(t) => t,
                Err(e) => {
                    error!("Error processing transaction: {}", transaction_data);
                    Err(e)?
                }
            };
            let new_transaction_time = t.processed_date();
            if restoration_state.first_transaction == millegrilles_cryptographie::chrono::DateTime::<Utc>::MIN_UTC {
                restoration_state.first_transaction = new_transaction_time.to_owned();
            } else if &restoration_state.first_transaction > new_transaction_time {
                return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to first"))
            }
            if &restoration_state.last_transaction > new_transaction_time {
                return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to previous transaction"))
            }
            restoration_state.last_transaction = new_transaction_time.clone();
            restoration_state.transaction_count += 1;

            // Output simple progress info
            if restoration_state.transaction_count % 100 == 0 {
                if log_last_update < Utc::now() - log_interval {
                    log_last_update = Utc::now();
                    let total_count = domain_info.file_transaction_count + domain_info.redolog_count as u64;
                    let pct = 100f64 * restoration_state.transaction_count as f64 / total_count as f64;
                    info!(
                        "Progress: {} / {} transactions processed ({}%, skipping?{}) ",
                        restoration_state.transaction_count,
                        total_count,
                        pct.round(),
                        restoration_state.skipping,
                    )
                }
            }

            // Check if we are skipping (resuming)
            if restoration_state.skipping {
                restoration_state.initially_skipped += 1;
                if Some(&t.id) == domain_info.last_processed_id.as_ref() {
                    debug!("Ran to last processed transaction id {}, toggling write operations", t.id);
                    restoration_state.skipping = false
                    // Note: we still skip this transaction as it is already processed
                } else if let Some(pre_migration) = t.pre_migration.as_ref() {
                    if pre_migration.id.as_ref() == domain_info.last_processed_id.as_ref() {
                        debug!("Ran to last processed transaction id {}, toggling write operations", t.id);
                        restoration_state.skipping = false
                        // Note: we still skip this transaction as it is already processed
                    }
                }
                continue  // Transaction already processed
            }

            // Copy data that gets moved
            let pre_migration = t.pre_migration.clone();

            let (mut message, transaction_certificate) = if disable_certificate_validation {
                // Verificatino is disabled, we always verify the integrity of the transaction but no cert verification
                let mut message: MessageMilleGrillesOwned = t.into();
                // Note : content validation is very costly (3x process+DB).
                // message.verifier_signature()?;  // Ensure transaction is valid through self-contained check
                if let Err(e) = message.verifier_signature() {
                    warn!(
                        "Transaction id:{} ({:?}) verify signature failed: {:?}. **REJECTING**\nContent: {:?}",
                        message.id,
                        message.routage,
                        e,
                        message.contenu
                    );
                    continue  // Transaction rejected
                }
                // Return the module certificate instead of the transaction certificate (cert cannot be None when processing transactions).
                (message, module_certificate.clone())
            } else {
                // Regular approach, fetch certificates
                let verif_certificate = match get_certificate(outbound, &mut certificate_cache, &t.estampille, &t.pubkey).await {
                    Ok(inner) => inner,
                    Err(e) => {
                        return Err(CommonError::String(format!(
                            "process_backup_files: Error fetching certificate {} for transaction {} ({:?}): {:?}",
                            t.pubkey,
                            t.id,
                            t.routage,
                            e
                        )))
                    }
                };
                let transaction_certificate: Arc<EnveloppeCertificat> = match t.pre_migration.as_ref() {
                    Some(pre_migration) => match (pre_migration.pubkey.as_ref(), pre_migration.estampille.as_ref()) {
                        (Some(pubkey), Some(estampille)) => {
                            debug!("Using pre-migration certificate fingerprint {}", pubkey);
                            match get_certificate(outbound, &mut certificate_cache, estampille, pubkey).await {
                                Ok(inner) => inner,
                                Err(e) => {
                                    return Err(CommonError::String(format!(
                                        "process_backup_files: Error fetching certificate {} for transaction {} (migrated): {:?}",
                                        t.pubkey,
                                        t.id,
                                        e
                                    )))
                                }
                            }
                        },
                        _ => verif_certificate.clone()
                    },
                    None => verif_certificate.clone()
                };

                // Convert t to MessageMillegrillesOwned for rest of processing
                let mut message: MessageMilleGrillesOwned = t.into();

                if !is_trusted_mgbak {
                    // Note : content validation is very costly (3x process+DB).
                    // message.verifier_signature()?;  // Ensure transaction is valid through self-contained check
                    if let Err(e) = message.verifier_signature() {
                        warn!(
                        "Transaction id:{} ({:?}) verify signature failed: {:?}. **REJECTING**\nContent: {:?}",
                        message.id,
                        message.routage,
                        e,
                        message.contenu
                    );
                        continue  // Transaction rejected
                    }
                    // Verify that the reported pubkey/certificate and message timestamp match
                    // let message_owned: MessageMilleGrillesOwned = t.try_into()?;
                    pki.validate_message_with_cert(&message, verif_certificate.as_ref())?;
                }

                (message, transaction_certificate)
            };

            // Handle data migration from older structures/millegrilles
            if let Some(pre_migration) = pre_migration {
                debug!("Overriding transaction identifiers with {:?}", pre_migration);
                if let Some(id) = pre_migration.id {
                    message.id = id;
                }
                if let Some(pubkey) = pre_migration.pubkey {
                    message.pubkey = pubkey;
                }
                if let Some(estampille) = pre_migration.estampille {
                    message.estampille = estampille;
                }
            }

            let routing = message.routage.clone();
            let t_id = message.id.clone();

            // For legacy behavior (specifically database lookups during transactions),
            // check if all previous transactions must be flushed.
            if transaction.is_must_flush(&message) {
                if let Some(aggregator) = restoration_state.aggregator.take() {
                    transaction.run_aggregator(aggregator).await?;
                }
            }

            let content = message.contenu.clone();  // Copy for troubleshooting

            // Add transaction to the operations aggregator.
            let aggregator = match transaction.route_transaction(
                message,
                transaction_certificate,
            restoration_state.aggregator.take()
            ).await {
                Ok(aggregator) => aggregator,
                Err(e) => {
                    error!("Error processing transaction routing {:?}, id: {}\n{:?}", routing, t_id, content);
                    Err(e)?
                }
            };

            if aggregator.legacy || aggregator.flush {
                // Must flush immediately
                transaction.run_aggregator(aggregator).await?;
            } else {
                // Put back aggregator to continue accumulating batch operations
                restoration_state.aggregator = Some(aggregator);
            }

            if restoration_state.transaction_count % TRANSACTION_BACTH_SIZE == 0 {
                // Run write operations from aggregator
                if let Some(aggregator) = restoration_state.aggregator.take() {
                    transaction.run_aggregator(aggregator).await?;
                }
            }
        }
    }

    Ok(restoration_state)
}

async fn get_certificate(
    outbound: &MessageOutboundFacade,
    certificate_cache: &mut HashMap<String, Arc<EnveloppeCertificat>>,
    estampille: &DateTime<Utc>,
    pubkey: &String,
) -> Result<Arc<EnveloppeCertificat>, Error> {
    match certificate_cache.get(pubkey) {
        Some(certificate) => Ok(certificate.clone()),
        None => {
            debug!("Loading certificate {}", pubkey);
            let (certificate, valid) = outbound.get_certificate(pubkey, Some(estampille), Some(3_000)).await?;
            if valid {
                if certificate_cache.len() > CERTIFICATE_CACHE_LIMIT {
                    certificate_cache.clear();
                }
                certificate_cache.insert(pubkey.clone(), certificate.clone());
            }
            Ok(certificate)
        }
    }
}

pub async fn truncate_data_tables(
    mongo: &dyn MongoDao,
    data_tables: &Vec<String>,
    tracking_collection_name: Option<&str>
) -> Result<(), CommonError> {
    for table_name in data_tables {
        let collection = mongo.get_collection(table_name.as_str())?;
        collection.delete_many(doc!{}).await?;  // TODO - Truncate or drop/recreate with index
    }

    if let Some(tracking) = tracking_collection_name {
        debug!("Truncating tracking table {}", tracking);
        let collection = mongo.get_collection(tracking)?;
        collection.delete_many(doc!{}).await?;
    }

    Ok(())
}

async fn process_redolog_collection<'a>(
    pki: &dyn PkiService,
    config: &dyn ConfigService,
    mongo: &MongoDaoImpl,
    outbound: &MessageOutboundFacade,
    transaction: &dyn TransactionService,
    redolog_collection_name: &str,
    domain_info: &RestorePreflightResult<'a>,
    restoration_state: &mut RestorationState,
    disable_certificate_validation: bool,
) -> Result<(), CommonError> {
    let collection = mongo.get_collection_typed::<TransactionProcessedRow>(redolog_collection_name)?;
    debug!("Opening cursor on redo-log collection: {}", redolog_collection_name);
    let mut cursor = collection
        .find(doc!{})
        .hint(Hint::Name("date_processed".into()))
        // .sort(bson::doc!{"_processed": 1})
        // .session(&mut *session)
        .batch_size(20)
        .limit(10_000)
        .await?;

    // Keep a ref to this module's certificate, used when certificate validation is disabled
    let module_certificate = config.get_configuration_pki().get_enveloppe_privee().enveloppe_pub.clone();

    debug!("Processing entries from redo-log");
    while let Some(transaction_row) = cursor.next().await {
        match transaction_row {
            Ok(mut transaction_data) => {
                // Beancounting
                if restoration_state.first_transaction == millegrilles_cryptographie::chrono::DateTime::<Utc>::MIN_UTC {
                    restoration_state.first_transaction = transaction_data.processed;
                }
                let previous_last = restoration_state.last_transaction;
                restoration_state.last_transaction = transaction_data.processed;
                if previous_last > restoration_state.last_transaction {
                    return Err(CommonError::Str("Transaction processing dates are not sorted properly"));
                }
                restoration_state.transaction_count += 1;
                // Done beancounting

                // Check if we are skipping (resuming)
                if restoration_state.skipping {
                    restoration_state.initially_skipped += 1;
                    if Some(&transaction_data.message.id) == domain_info.last_processed_id.as_ref() {
                        debug!("Ran to last processed transaction id {}, toggling write operations", transaction_data.message.id);
                        restoration_state.skipping = false
                        // Note: we still skip this transaction as it is already processed
                    }
                    continue  // Transaction already processed
                }

                // Parse certificate from transaction
                let certificate = if let Some(certificate_string) = transaction_data.message.certificat.as_ref() {
                    let certificate_str = certificate_string.join("\n");
                    Arc::new(EnveloppeCertificat::try_from(certificate_str.as_str())?)
                } else {
                    // Certificate was not in transaction
                    if disable_certificate_validation {
                        // Validation is disabled (e.g. restoring CorePki). Use a "fake" certificate, just return this modules' certificate.
                        module_certificate.clone()
                    } else {
                        debug!("Fetch certificate for redo-log transaction {}", transaction_data.message.id);
                        let (certificate, valid) = match outbound.get_certificate(
                            transaction_data.message.pubkey.as_str(),
                            Some(&transaction_data.message.estampille),
                            Some(3_000)
                        ).await {
                            Ok(inner) => inner,
                            Err(e) => return Err(CommonError::String(format!(
                                "process_redolog_collection Error fetching transaction {} certificate {}: {:?}",
                                transaction_data.message.id,
                                transaction_data.message.pubkey,
                                e
                            )))
                        };
                        if !valid {
                            return Err(CommonError::Str("Certificate does not match redo-log transaction"));
                        }
                        certificate
                    }
                };

                // Validate structure of transaction. Costly, but this is coming from DB (not encrypted).
                // Ensure transaction is valid through self-contained check
                if let Err(e) = transaction_data.message.verifier_signature() {
                    warn!(
                        "Transaction id:{} ({:?}) verify signature failed: {:?}. **REJECTING**\nContent: {:?}",
                        transaction_data.message.id,
                        transaction_data.message.routage,
                        e,
                        transaction_data.message.contenu
                    );
                    continue  // Transaction rejected
                }
                // Verify that the reported pubkey/certificate and message timestamp match
                pki.validate_message_with_cert(&transaction_data.message, certificate.as_ref())?;

                restoration_state.aggregator = Some(transaction.route_transaction(
                    transaction_data.message,
                    certificate,
                    restoration_state.aggregator.take()
                ).await?);

                if restoration_state.transaction_count % TRANSACTION_BACTH_SIZE == 0 {
                    // Run write operations from aggregator
                    if let Some(aggregator) = restoration_state.aggregator.take() {
                        transaction.run_aggregator(aggregator).await?;
                    }
                }
            }
            Err(e) => {
                error!("Error parsing redolog content: {}, will ignore transaction", e);
            }
        }
    }

    Ok(())
}
