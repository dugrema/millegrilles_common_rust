use crate::error::Error as CommonError;
use crate::generateur_messages::RoutageMessageAction;
use crate::mongo_dao::MongoDao;
use crate::v3::models::{RowTransactionTracking, TransactionOperationAggregator, TransactionProcessedRow, TransactionWrapper};
use crate::v3::{ConfigService, FormatService, TransactionRouter, TransactionService};
use async_trait::async_trait;
use chrono::Utc;
use millegrilles_cryptographie::messages_structs::{MessageKind, MessageMilleGrillesOwned};
use millegrilles_cryptographie::x509::EnveloppeCertificat;
use mongodb::ClientSession;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;
use tracing::{debug, warn};

pub struct TransactionServiceImpl {
    config: Arc<dyn ConfigService>,
    format: Arc<dyn FormatService>,
    mongo: Arc<dyn MongoDao>,
    router: Box<dyn TransactionRouter>,
    redo_table: String,
    tracking_table: String,
}

impl TransactionServiceImpl {
    pub fn new(
        config: Arc<dyn ConfigService>,
        format: Arc<dyn FormatService>,
        mongo: Arc<dyn MongoDao>,
        redo_table: String,
        tracking_table: String,
        router: Box<dyn TransactionRouter>
    ) -> Self {
        Self { config, format, mongo, redo_table, tracking_table, router }
    }
}

#[async_trait]
impl TransactionService for TransactionServiceImpl {
    async fn process_transaction(&self, wrapper: TransactionWrapper, session: Option<&mut ClientSession>) -> Result<(), CommonError> {
        match session {
            Some(session) => {
                process_atomic_transaction(
                    self.mongo.as_ref(),
                    session,
                    self.redo_table.as_str(),
                    self.tracking_table.as_str(),
                    self.router.as_ref(),
                    wrapper,
                ).await
            },
            None => {
                process_transaction(
                    self.mongo.as_ref(),
                    self.router.as_ref(),
                    self.redo_table.as_str(),
                    self.tracking_table.as_str(),
                    wrapper
                ).await
            }
        }
    }

    async fn process_value(&self, domain: &str, action: &str, value: Value, session: Option<&mut ClientSession>) -> Result<String, CommonError> {
        let wrapper = build_transaction(
            self.config.as_ref(),
            self.format.as_ref(),
            domain,
            action,
            value
        )?;
        let message_id = wrapper.message.id.clone();
        debug!("Processing transaction id {} with content: {:?}", wrapper.message.id, wrapper.message.contenu);
        self.process_transaction(wrapper, session).await?;
        Ok(message_id)
    }

    fn is_must_flush(&self, message: &MessageMilleGrillesOwned) -> bool {
        self.router.is_must_flush(message)
    }

    async fn route_transaction(
        &self,
        message: MessageMilleGrillesOwned,
        certificate: Arc<EnveloppeCertificat>,
        aggregator: Option<TransactionOperationAggregator>
    ) -> Result<TransactionOperationAggregator, CommonError> {
        let action = match message.routage.as_ref() {
            Some(r) => match r.action.as_ref() {
                Some(a) => a.to_string(),
                None => return Err(CommonError::Str("Transaction with no routing action"))
            },
            None => return Err(CommonError::Str("Transaction with no routing information"))
        };
        let wrapper = TransactionWrapper {
            message,
            certificate,
            content: None,
        };
        let tracking_row = RowTransactionTracking::try_from(&wrapper.message)?;
        let tracking_doc = bson::serialize_to_document(&tracking_row)?;

        let mut operations = self.router.route(action, wrapper).await?;

        match operations.tracking.as_mut() {
            Some(tracking) => {
                tracking.push(tracking_doc);
            }
            None => {
                operations.tracking = Some(vec![tracking_doc]);
            }
        }

        match aggregator {
            Some(mut aggregator) => {
                aggregator.merge(operations)?;
                Ok(aggregator)
            },
            None => Ok(operations)
        }
    }

    async fn run_aggregator(
        &self,
        aggregator: TransactionOperationAggregator,
    ) -> Result<(), CommonError> {
        let mut attempt: u32 = 0;
        loop {
            let mut session = self.mongo.get_session().await?;
            session.start_transaction().await?;

            // Run the operations within a database session - will rollback everything on error.
            // The aggregator is cloned so it can be re-run as-is if a transient error aborts the
            // transaction (the batch is atomic: tracking rows and data operations share the same
            // transaction, so a rolled-back batch leaves no partial state).
            let op_result = run_transaction_aggregator(
                self.mongo.as_ref(),
                &mut session, aggregator.clone(),
                self.tracking_table.as_str()
            ).await;

            let result = match op_result {
                Ok(_) => session.commit_transaction().await.map_err(CommonError::from),
                Err(e) => {
                    // Abort the transaction (best effort - the operation error is what matters)
                    if let Err(abort_error) = session.abort_transaction().await {
                        warn!("Error aborting transaction after failed aggregator operations: {:?}", abort_error);
                    }
                    Err(CommonError::from(e))
                }
            };

            match result {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if attempt < RUN_AGGREGATOR_MAX_ATTEMPTS - 1 && is_transient_transaction_error(&e) {
                        attempt += 1;
                        let delay_ms = RUN_AGGREGATOR_RETRY_BASE_DELAY_MS * 2u64.pow(attempt - 1);
                        warn!(
                            "Transient transaction error (attempt {} of {}), retrying in {} ms: {:?}",
                            attempt + 1, RUN_AGGREGATOR_MAX_ATTEMPTS, delay_ms, e
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }
}

/// Maximum number of attempts (initial try + retries) when running an aggregator batch.
///
/// MongoDB can transiently abort a transaction - e.g. when WiredTiger is under dirty-cache
/// pressure and eviction gets stuck, it rolls back the transaction pinning the oldest
/// transaction ID ("Transaction has the oldest pinned transaction ID", WiredTiger error
/// -31800 / WT_OLDEST_FOR_EVICTION), which surfaces as a WriteConflict (code 112) labeled
/// "TransientTransactionError". Retrying is safe: the aborted batch is rolled back
/// completely (tracking rows and data operations share one transaction).
const RUN_AGGREGATOR_MAX_ATTEMPTS: u32 = 5;

/// Base delay between retry attempts in milliseconds, grows exponentially
/// (250 ms, 500 ms, 1 s, 2 s). A pause matters: immediate retries of eviction rollbacks
/// can livelock while the cache is under pressure (see MongoDB JIRA SERVER-61454).
const RUN_AGGREGATOR_RETRY_BASE_DELAY_MS: u64 = 1_000;

/// Checks if an error is a transient transaction error that can be retried.
/// The server labels retryable transaction aborts with "TransientTransactionError"
/// (errorLabels in the command response); WriteConflict is also accepted as a fallback.
fn is_transient_transaction_error(error: &CommonError) -> bool {
    match error {
        CommonError::MongDb(mongo_error) => {
            if mongo_error.contains_label(mongodb::error::TRANSIENT_TRANSACTION_ERROR) {
                return true
            }
            matches!(
                mongo_error.kind.as_ref(),
                mongodb::error::ErrorKind::Command(command_error)
                    if command_error.code == 112 || command_error.code_name == "WriteConflict"
            )
        },
        _ => false
    }
}

async fn process_transaction(
    mongo: &dyn MongoDao,
    router: &dyn TransactionRouter,
    redo_table: &str,
    tracking_table: &str,
    wrapper: TransactionWrapper,
) -> Result<(), CommonError> {
    // Start a DB transaction
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;

    match process_atomic_transaction(mongo, &mut session, redo_table, tracking_table, router, wrapper).await {
        Ok(()) => {
            session.commit_transaction().await?;
            Ok(())
        },
        Err(e) => {
            session.abort_transaction().await?;
            Err(e)
        },
    }
}

async fn process_atomic_transaction(
    mongo: &dyn MongoDao,
    session: &mut ClientSession,
    redo_table: &str,
    tracking_table: &str,
    router: &dyn TransactionRouter,
    wrapper: TransactionWrapper
) -> Result<(), CommonError> {
    let action = match wrapper.message.routage.as_ref() {
        Some(r) => match r.action.as_ref() {
            Some(a) => a.to_string(),
            None => return Err(CommonError::Str("Transaction with no routing action"))
        },
        None => return Err(CommonError::Str("Transaction with no routing information"))
    };

    // Save the transaction detail in the redo log (transaction table) for the domain
    persist_transaction(mongo, session, redo_table, tracking_table, &wrapper).await?;

    // Run the domain router to generate MongoDB write operations
    let operations = router.route(action, wrapper).await?;

    // Run the operations within a database session - will rollback everything on error
    run_transaction_aggregator(mongo, session, operations, tracking_table).await?;

    Ok(())
}

async fn persist_transaction(
    mongo: &dyn MongoDao,
    session: &mut ClientSession,
    redo_table: &str,
    tracking_table: &str,
    wrapper: &TransactionWrapper
) -> Result<(), CommonError> {
    // Insert into transaction tracking table (prevents duplicates)
    let tracking_row = RowTransactionTracking::try_from(&wrapper.message)?;
    let tracking_collection = mongo.get_collection(tracking_table)?;
    tracking_collection.insert_one(bson::serialize_to_document(&tracking_row)?).session(&mut *session).await?;

    // Insert the transaction into the redo log for backup
    let message = if wrapper.message.attachements.is_some() {
        // Remove the attachments from the message to save, those are volatile
        let mut message_clone = wrapper.message.clone();
        message_clone.attachements = None;
        Cow::Owned(message_clone)
    } else {
        Cow::Borrowed(&wrapper.message)
    };
    let message_processed = TransactionProcessedRow {
        message: message.into_owned(),
        processed: Utc::now(),
    };
    let redo_collection = mongo.get_collection(redo_table)?;
    redo_collection
        .insert_one(bson::serialize_to_document(&message_processed)?)
        .session(&mut *session)
        .await?;

    Ok(())
}

async fn run_transaction_aggregator(
    mongo: &dyn MongoDao,
    session: &mut ClientSession,
    ops_aggregator: TransactionOperationAggregator,
    tracking_table: &str,
) -> Result<(), CommonError> {
    // Insert tracking - detects duplicates
    if let Some(tracking) = ops_aggregator.tracking {
        if ! tracking.is_empty() {
            let tracking_collection = mongo.get_collection(tracking_table)?;
            tracking_collection.insert_many(tracking).session(&mut *session).await?;
        }
    }

    // Run batch inserts first
    if let Some(batch_insertions) = ops_aggregator.batch_insertions {
        for batch_insertion in batch_insertions {
            let collection = mongo.get_collection(batch_insertion.collection_name.as_str())?;
            collection.insert_many(batch_insertion.insertions).session(&mut *session).await?;
        }
    }

    // Run unordered operations
    if let Some(unordered) = ops_aggregator.unordered {
        if ! unordered.is_empty() {
            mongo.bulk_write(unordered, Some(session), false).await?;
        }
    }

    // Ordered operations last
    if let Some(ordered) = ops_aggregator.ordered {
        if ! ordered.is_empty() {
            mongo.bulk_write(ordered, Some(session), true).await?;
        }
    }

    Ok(())
}

fn build_transaction(
    config: &dyn ConfigService,
    formatter: &dyn FormatService,
    domain: &str,
    action: &str,
    value: Value
) -> Result<TransactionWrapper, CommonError> {
    let routing = RoutageMessageAction::builder(domain, action, vec![]).build();
    let (transaction, _id) = formatter.build_action_message(
        MessageKind::Transaction,
        &routing,
        value,
    )?;
    let wrapper = TransactionWrapper {
        message: transaction.parse_to_owned()?,
        certificate: config.get_configuration_pki().get_enveloppe_privee().enveloppe_pub.clone(),
        content: None,
    };
    Ok(wrapper)
}
