use fs2::FileExt;
use futures_util::{StreamExt, TryStreamExt};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::io::{ErrorKind, SeekFrom};
use std::path::{Path, PathBuf};
use async_compression::tokio::bufread::{DeflateDecoder, DeflateEncoder};
use millegrilles_cryptographie::base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as base64_nopad};
use bson::doc;
use millegrilles_cryptographie::chrono::{format::strftime::StrftimeItems, DateTime, Utc};
use chrono::serde::{ts_milliseconds, ts_milliseconds_option};
use millegrilles_cryptographie::chiffrage_cles::{Cipher, CipherResult, CleChiffrageHandler, CleDechiffrageStruct, Decipher};
use millegrilles_cryptographie::deser_message_buffer;
use millegrilles_cryptographie::x25519::CleSecreteX25519;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::sync::mpsc::{Receiver, Sender};
use tracing::{debug, error, info, warn};

use crate::backup::CommandeBackup;
use crate::certificats::ValidateurX509;
use crate::chiffrage_cle::{CommandeAjouterCleDomaine, ajouter_cles_domaine, generer_cle_v2, get_cles_rechiffrees_v2};
use crate::common_messages::{BackupEvent, FilehostForInstanceRequest, RequestFilehostForInstanceResponse, RequeteFilehostItem};
use crate::configuration::ConfigMessages;
use crate::constantes::*;
use crate::db_structs::TransactionOwned;
use crate::dechiffrage::decrypt_document;
use crate::error::{Error as CommonError, Error};
use crate::fiche_systeme::{FichePublique, RequeteFicheMillegrille};
use crate::generateur_messages::{GenerateurMessages, RoutageMessageAction, RoutageMessageReponse};
use crate::hachages::HacheurBuilder;
use crate::messages_generiques::{CommandeSauvegarderCertificat, ReponseCommande};
use crate::mongo_dao::{MongoDao, MongoDaoTyped};
use crate::recepteur_messages::TypeMessage;
use millegrilles_cryptographie::chiffrage::CleSecrete;
use millegrilles_cryptographie::chiffrage_docs::EncryptedDocument;
use millegrilles_cryptographie::chiffrage_mgs4::{CipherMgs4, CleSecreteCipher, DecipherMgs4};
use millegrilles_cryptographie::ed25519_dalek::{SecretKey, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use millegrilles_cryptographie::hachages::{HachageCode, hacher_bytes};
use millegrilles_cryptographie::maitredescles::SignatureDomaines;
use millegrilles_cryptographie::messages_structs::MessageKind;
use millegrilles_cryptographie::x509::EnveloppePrivee;
use mongodb::options::Hint;
use millegrilles_cryptographie::multibase::Base;
use multihash_codetable::Code;
use reqwest::{Body, Client, Response};
use serde_json::json;
use substring::Substring;
use tokio::fs::read_dir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, Result as TokioResult};
use tokio::join;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{bytes::Bytes, io::{ReaderStream, StreamReader}};
use url::Url;
use millegrilles_cryptographie::x509_parser::nom::AsBytes;

pub const CONST_ARCHIVE_NEW_VERSION: &str = "NEW";

#[derive(Clone)]
#[allow(dead_code)]
pub enum TypeArchive {
    Incremental,
    Concatene,
    Final
}

impl TypeArchive {
    pub fn to_string(&self) -> String {
        self.into()
    }
}

impl Into<&str> for &TypeArchive {
    fn into(self) -> &'static str {
        match self {
            TypeArchive::Incremental => "I",
            TypeArchive::Concatene => "C",
            TypeArchive::Final => "F",
        }
    }
}

impl Into<String> for &TypeArchive {
    fn into(self) -> String {
        let value: &str = self.into();
        value.to_string()
    }
}

pub async fn thread_backup_v2<M>(middleware: &M, mut rx: Receiver<CommandeBackup>)
where M: MongoDaoTyped + ValidateurX509 + GenerateurMessages + ConfigMessages + CleChiffrageHandler + 'static
{
    // Verifier que le path de backup est disponible
    fs::create_dir_all(middleware.get_path_backup()).unwrap();

    while let Some(commande) = rx.recv().await {
        debug!("thread_backup_v2 Debut commande backup {:?}", commande);

        let backup_complet = commande.complet;

        let path_backup = preparer_path_backup(middleware.get_path_backup(), commande.nom_domaine.as_str());

        let mut backup_ok= true;

        // Lock pour empecher autre process de backup
        let (lock_file, path_lock_file) = {
            let mut path_lockfile = path_backup.clone();
            path_lockfile.push("backup.lock");
            let file = match File::open(&path_lockfile) {
                Ok(inner) => inner,
                Err(e) => {
                    if ErrorKind::NotFound == e.kind() {
                        match File::create(&path_lockfile) {
                            Ok(file) => file,
                            Err(e) => {
                                error!("thread_backup_v2 Error creating lockfile {:?} - SKIP backup", e);
                                continue;
                            }
                        }
                    } else {
                        warn!("thread_backup_v2 Error opening lockfile {:?} - SKIP backup", e);
                        continue;
                    }
                }
            };
            match file.try_lock_exclusive() {
                Ok(()) => (file, path_lockfile),
                Err(_) => {
                    info!("thread_backup_v2 Backup file already locked, SKIP backup");
                    continue;
                }
            }
        };

        // Charger la cle de backup
        let cle_backup_domaine = match recuperer_cle_backup(middleware, commande.nom_domaine.as_str()).await {
            Ok(inner) => inner,
            Err(e) => {
                // An error occured when retrieving the backup key - not a big deal, each backup archive has a copy. We just create a new one.
                match generer_cle_backup_domaine(middleware, commande.nom_domaine.as_str()).await {
                    Ok(new_key) => {
                        warn!("thread_backup_v2 Erreur chargement de la cle de backup domaine {}, une nouvelle cle a ete generee: {:?}", commande.nom_domaine, e);
                        new_key
                    }
                    Err(e2) => {
                        error!("thread_backup_v2 Erreur chargement de la cle de backup domaine {} : {:?} et erreur creation de nouvelle cle: {:?}", commande.nom_domaine, e, e2);
                        if let Err(e) = lock_file.unlock() {
                            info!("thread_backup_v2 Error unlocking backup file: {:?}", e);
                        }
                        continue;
                    }
                }
            }
        };

        // Charger le serveur de consignation
        let serveur_consignation = match get_serveur_consignation(middleware).await {
            Ok(inner) => inner,
            Err(e) => {
                error!("thread_backup_v2 Erreur chargement de l'information de consignation, SKIP: {:?}", e);
                if let Err(e) = lock_file.unlock() {
                    info!("thread_backup_v2 Error unlocking backup file: {:?}", e);
                }
                continue;
            }
        };

        // L'information de base est OK, repondre (si declenchement manuel)
        let routage_reponse = RoutageMessageReponse::new(&commande.reply_q, &commande.correlation_id);
        if let Err(e) = middleware.repondre(routage_reponse, ReponseCommande { ok: Some(true), err: None, message: None}).await {
            warn!("thread_backup_v2 Erreur emission reponse declenchement de backup: {:?}", e);
        }

        // Evenement intial de backup (done=false)
        emettre_evenement_backup(middleware, commande.nom_domaine.as_str(),
                                 BackupEvent {ok: backup_ok, done: false, domaine: commande.nom_domaine.clone(), err: None, version: None}).await;

        // Toujours commencer par un backup incremental pour vider
        // les nouvelles transactions de la base de donnees.
        if let Err(e) = backup_incremental(middleware, &commande, &cle_backup_domaine, path_backup.as_ref()).await {
            error!("thread_backup_v2 Erreur durant backup incremental: {:?}", e);
            backup_ok = false;
            emettre_evenement_backup(middleware, commande.nom_domaine.as_str(),
                                     BackupEvent {ok: backup_ok, done: false, domaine: commande.nom_domaine.clone(), err: Some("Erreur durant un backup incremental".to_string()), version: None}).await;
        }

        if backup_complet == true  {
            // Generer un nouveau fichier concatene, potentiellement des nouveaux fichiers finaux.
            if let Err(e) = run_backup_complet(middleware, &commande, &cle_backup_domaine, path_backup.as_ref()).await {
                error!("thread_backup_v2 Erreur durant un backup complet: {:?}", e);
                backup_ok = false;
                emettre_evenement_backup(middleware, commande.nom_domaine.as_str(),
                                         BackupEvent {ok: backup_ok, done: false, domaine: commande.nom_domaine.clone(), err: Some("Erreur durant un backup complet".to_string()), version: None}).await;
            }
        } else {
            // Verifier si c'est le premier backup incremental
            match middleware.get_enveloppe_signature().enveloppe_pub.idmg() {
                Ok(idmg) => match trouver_version_backup_local(path_backup.as_ref(), idmg.as_str()).await {
                    Ok((fichiers, version)) => {
                        if fichiers.len() > 0 && version.is_none() {
                            // Au moins 1 fichier et aucune version (pas de fichier Concatene)
                            info!("thread_backup_v2 Declencehement backup complet sur premier backup incremental");
                            if let Err(e) = run_backup_complet(middleware, &commande, &cle_backup_domaine, path_backup.as_ref()).await {
                                error!("thread_backup_v2 Erreur durant le premier backup complet: {:?}", e);
                            }
                        }
                    },
                    Err(e) => {
                        error!("thread_backup_v2 Erreur durant verification version locale: {:?}", e);
                    }
                },
                Err(e) => {
                    error!("thread_backup_v2 Erreur chargement idmg: {:?}", e);
                }
            }
        }

        // Synchroniser les archives avec le serveur de consignation
        let version = match synchroniser_consignation(middleware, commande.nom_domaine.as_str(), path_backup.as_path(), &serveur_consignation, None).await {
            Ok(result) => match result {
                Some(result) => Some(result.0),
                None => None
            },
            Err(e) => {
                error!("thread_backup_v2 Erreur durant upload des fichiers de backup: {:?}", e);
                backup_ok = false;
                emettre_evenement_backup(middleware, commande.nom_domaine.as_str(),
                                         BackupEvent { ok: backup_ok, done: false, domaine: commande.nom_domaine.clone(), err: Some("Erreur durant upload des fichiers de backup".to_string()), version: None }).await;
                None
            }
        };

        // Retirer le lock de backup
        if let Err(e) = lock_file.unlock() {
            info!("thread_backup_v2 Error unlocking backup file: {:?}", e);
        }
        if let Err(e) = fs::remove_file(path_lock_file) {
            info!("thread_backup_v2 Error deleting lock file: {:?}", e);
        };

        // Evenement final de backup (done=true)
        emettre_evenement_backup(middleware, commande.nom_domaine.as_str(),
                                 BackupEvent {ok: backup_ok, done: true, domaine: commande.nom_domaine.clone(), err: None, version}).await;
    }
}

fn preparer_path_backup(path_backup: &PathBuf, domaine: &str) -> PathBuf {
    let path_domaine = path_backup.join(domaine);
    // let path_domaine = PathBuf::from(format!("{}/{}", path_backup, domaine));
    fs::create_dir_all(&path_domaine).unwrap();
    path_domaine
}

pub async fn get_serveur_consignation<M>(middleware: &M) -> Result<RequeteFilehostItem, CommonError>
    where M: GenerateurMessages
{
    let routage = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE, REQUETE_GET_FILEHOST_FOR_INSTANCE, vec![Securite::L1Public]).build();
    let requete = FilehostForInstanceRequest {instance_id: None, filehost_id: None};
    let reponse: RequestFilehostForInstanceResponse = match middleware.transmettre_requete(routage, &requete).await? {
        Some(TypeMessage::Valide(reponse)) => deser_message_buffer!(reponse.message),
        _ => Err("backup_v2.get_serveur_consignation Reponse information consignation de type invalide")?
    };

    if ! reponse.ok {
        Err("backup_v2.get_serveur_consignation Reponse information consignation est en erreur (ok==false)")?
    }

    let mut filehost = reponse.filehost;

    debug!("backup_v2 Filehost information received: {:?}", filehost);

    if let Some(instance_id) = filehost.instance_id.as_ref() {
        let enveloppe_pub = middleware.get_enveloppe_signature().enveloppe_pub.clone();
        if let Ok(common_name) = enveloppe_pub.get_common_name() {
            if instance_id == &common_name {
                if middleware.is_dev() {
                    // Same host dev mode, use localhost:444 (hard coded mtls port)
                    filehost.url_external = Some("https://localhost:444".to_string());
                    filehost.tls_external = Some("millegrille".to_string());
                    debug!("backup_v2 Choosing internal-dev filehost");
                } else {
                    // Same host, inject hard-coded internal docker hostname
                    filehost.url_external = Some("https://filehost:1443".to_string());
                    filehost.tls_external = Some("millegrille".to_string());
                    debug!("backup_v2 Choosing internal-docker filehost");
                }
            } else {
                // Need to fetch the instance's hostname/mtls_port
                let routage = RoutageMessageAction::builder(
                    DOMAINE_TOPOLOGIE, REQUETE_FICHE_MILLEGRILLE, vec![Securite::L1Public]).build();
                let requete = RequeteFicheMillegrille {idmg: enveloppe_pub.idmg()?};
                let reponse: FichePublique = match middleware.transmettre_requete(routage, &requete).await? {
                    Some(TypeMessage::Valide(reponse)) => deser_message_buffer!(reponse.message),
                    _ => Err("backup_v2.get_serveur_consignation Reponse information consignation de type invalide")?
                };
                debug!("backup_v2 Using filehost information on instance: {} for backup, received: {:?}", instance_id, reponse);
                if let Some(instances) = reponse.instances.get(instance_id) {
                    if let Some(domaines) = instances.domaines.as_ref() {
                        if let Some(hostname) = domaines.get(0) {
                            if let Some(mtls_port) = instances.ports.get("https_mtls") {
                                filehost.url_external = Some(format!("https://{}:{}", hostname, mtls_port));
                                filehost.tls_external = Some("millegrille".to_string());
                            } else {
                                warn!("backup_v2 Missing filehost https_mtls port");
                            }
                        } else {
                            warn!("backup_v2 Missing instance {} hostname for backup", instance_id);
                        }
                    } else {
                        warn!("backup_v2 No domains received in fiche, unable to get filhost information for backup");
                    }
                } else {
                    warn!("backup_v2 Instance id {} not found in fiche, unable to get filehost information for backup", instance_id);
                }
            }
        }
    }

    Ok(filehost)
}

/// Fait un backup incremental en transferant les transactions completees avec succes dans un fichier.
/// Retire les transactions de la base de donnees.
/// S'assure que tous les certificats sont sauvegardés dans CorePki.
async fn backup_incremental<M>(middleware: &M, commande: &CommandeBackup, cle_backup_domaine: &CleBackupDomaine, path_backup: &Path)
    -> Result<(), CommonError>
    where M: MongoDaoTyped + ValidateurX509 + GenerateurMessages + ConfigMessages + CleChiffrageHandler
{
    let domaine_backup = commande.nom_domaine.as_str();
    info!("Debut backup incremental sur {}", domaine_backup);

    // Verifier si on a au moins une transaction à mettre dans le backup
    let nom_collection = commande.nom_collection_transactions.as_str();
    let collection = middleware.get_collection_typed::<TransactionOwned>(nom_collection)?;
    let filtre = doc! { TRANSACTION_CHAMP_TRANSACTION_TRAITEE: {"$exists": true}, TRANSACTION_CHAMP_EVENEMENT_COMPLETE: true };
    // let find_options = FindOneOptions::builder()
    //     .hint(Hint::Name(String::from("backup_transactions")))
    //     .build();

    let idmg = middleware.get_enveloppe_signature().enveloppe_pub.idmg()?;

    if collection
        .find_one(filtre)
        .hint(Hint::Name(String::from("backup_transactions")))
        .await?.is_some()
    {
        debug!("backup_incremental Au moins une transaction a ajouter au backup incremental de {}", domaine_backup);
        traiter_transactions_incremental(
            middleware, path_backup, commande,
            cle_backup_domaine, domaine_backup, idmg.as_str()).await?;
    } else {
        info!("backup_incremental Aucunes transactions a ajouter au backup incremental de {}, skip cette etape.", domaine_backup);
    }

    Ok(())
}

#[derive(Serialize)]
pub struct RequeteCleIdBackup {
    pub domaine: String,
}

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct ReponseCleIdBackup {
    pub ok: bool,
    pub code: Option<usize>,
    pub err: Option<String>,
    pub cle_id: Option<String>,
}

#[derive(Serialize)]
pub struct CommandeEnregistrerCleidBackup {
    pub domaine: String,
    pub cle_id: Option<String>,
    pub reset: Option<bool>
}

#[derive(Clone)]
pub struct CleBackupDomaine {
    pub cle: CleSecrete<32>,
    pub cle_id: String,
    pub signature_cle: SignatureDomaines,
}

/// Recupere la cle de backup de transactions.
/// En genere une nouvelle si elle n'existe pas ou est trop vieille.
async fn recuperer_cle_backup<M>(middleware: &M, domaine_backup: &str) -> Result<CleBackupDomaine, CommonError>
    where M: MongoDao + GenerateurMessages + ValidateurX509 + CleChiffrageHandler
{
    let requete_cleid_backup = RequeteCleIdBackup { domaine: domaine_backup.to_owned() };
    let routage_demande_cleid = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE, "getCleidBackupDomaine", vec![Securite::L3Protege]).build();

    let reponse_cle_id = match middleware.transmettre_requete(routage_demande_cleid, requete_cleid_backup).await? {
        Some(TypeMessage::Valide(m)) => {
            let reponse: ReponseCleIdBackup = deser_message_buffer!(m.message);
            if reponse.ok {
                reponse.cle_id
            } else {
                None
            }
        },
        _ => Err("backup_v2.recuperer_cle_backup Reponse invalide pour cle_id, reessayer plus tard")?
    };

    let cle_backup_domaine = match reponse_cle_id {
        Some(cle_id_backup) => {
            debug!("recuperer_cle_backup Charger la cle a partir du maitre des cles");
            let cles = match get_cles_rechiffrees_v2(
                middleware, domaine_backup, vec![cle_id_backup.as_str()], Some(true)).await {
                Ok(c) => c,
                Err(e) => {
                    error!("Key {} unknown to MaitreDesCles, read all available backup files and resubmit encrypted keys.", cle_id_backup);
                    return if let Err(e2) = resubmit_backup_keys(middleware, domaine_backup, cle_id_backup.as_str()).await {
                        Err(CommonError::String(format!("Backup of {} failed (missing key). Key resubmission failed: {:?} Original error: {:?}", domaine_backup, e2, e)))
                    } else {
                        Err(CommonError::String(format!("Backup of {} failed (missing key). Encrypted backup keys have been resubmitted - you can now decrypt manually and retry the backup. Original error: {:?}", domaine_backup, e)))
                    }
                }
            };

            if cles.len() != 1 {
                Err(format!("backup_v2.recuperer_cle_backup Mauvais nombre de cles recus: {:?}", cles.len()))?;
            }
            let cle = &cles[0];

            // Decoder la cle secrete
            let mut cle_secrete = CleSecreteX25519 {0: [0u8;32]};
            cle_secrete.0.copy_from_slice(base64_nopad.decode(&cle.cle_secrete_base64)?.as_slice());
            let signature_cle = match cle.signature.as_ref() {
                Some(inner) => inner.clone(),
                None => Err("Signature cle n'as pas ete recue")?
            };

            CleBackupDomaine {
                cle: cle_secrete,
                cle_id: cle_id_backup,
                signature_cle,
            }
        }
        None => {
            debug!("recuperer_cle_backup Generer une nouvelle cle de backup");
            generer_cle_backup_domaine(middleware, domaine_backup).await?
        }
    };

    Ok(cle_backup_domaine)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderFichierArchive {
    pub idmg: String,
    pub domaine: String,
    /// Type de fichier: I (incremental), C (concatene), F (final)
    pub type_archive: String,
    /// Date de la premiere transaction du backup (epoch milliseconds)
    #[serde(with="ts_milliseconds")]
    pub debut_backup: DateTime<Utc>,
    /// Date de la derniere transaction du backup (epoch milliseconds)
    #[serde(with="ts_milliseconds")]
    pub fin_backup: DateTime<Utc>,
    /// Nombre de transactions dans le backup
    pub nombre_transactions: u64,
    pub cle_id: String,
    pub cle_dechiffrage: SignatureDomaines,
    pub nonce: String,
    pub format: String,
    pub compression: Option<String>,
    /// Timestamp of when this file was produced in epoch milliseconds
    #[serde(default, skip_serializing_if="Option::is_none", with="ts_milliseconds_option")]
    pub timestamp: Option<DateTime<Utc>>,
    /// Digest of the encrypted content area (not file digest)
    #[serde(skip_serializing_if="Option::is_none")]
    pub content_digest: Option<String>,
    /// Public key used for signature (can be used to get certificate)
    #[serde(skip_serializing_if="Option::is_none")]
    pub pubkey: Option<String>,
    /// Signature of timestamp and content_digest, check with pubkey
    #[serde(skip_serializing_if="Option::is_none")]
    pub signature: Option<String>,

    // --- Champs optionnels V2 (D-020/D-022) ---------------------------------
    // Presentes uniquement pour les fichiers dont le secret est *derive* de la
    // cle de backup du systeme. Absents (None) pour les fichiers legacy, qui
    // conservent le chemin `cle_dechiffrage` (materiel chiffre par le CA).
    // `#[serde(default, skip_serializing_if)]` garantit la retro-compatibilite:
    // les anciens fichiers se deserialisent toujours, les nouveaux portent ces
    // champs. Aucune augmentation de version de fichier n'est necessaire.

    /// Identifiant de la cle de backup du systeme utilisee pour deriver le
    /// secret de ce domaine (BLAKE2s-22 de la cle publique classique).
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub backup_key_id: Option<String>,
    /// Cle publique ephemere classique generee lors de la derivation
    /// (base64url) — materiel de re-derivation hors-ligne (D-022).
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub backup_enc_pub: Option<String>,
    /// Algorithme classique de la cle ephemere de backup (e.g. `"x448"`).
    /// Toujours present sur les nouveaux fichiers V2: la re-derivation
    /// selectionne la courbe a partir de ce champ, jamais d'une valeur
    /// codnee en dur.
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub backup_enc_algo: Option<String>,
    /// Chiffrement PQC (base64url) — materiel de re-derivation hors-ligne.
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub backup_pqc_enc_pub: Option<String>,
    /// Algorithme PQC de la cle de backup (e.g. `"mlkem-1024"`).
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub backup_pqc_enc_algo: Option<String>,
}

impl HeaderFichierArchive {
    /// Retourne les informations de derivation V2 si le fichier utilise le mode
    /// backup derive (D-020). `None` pour les fichiers legacy (chemin CA).
    ///
    /// Les cinq champs V2 doivent etre presents pour que la re-derivation
    /// hors-ligne soit possible (D-022). L'algorithme classique est lu depuis
    /// l'en-tete (`backup_enc_algo`), jamais deduit ni code en dur: un fichier
    /// legacy sans ce champ est traite comme legacy.
    pub fn info_derivation(&self) -> Option<InfoDerivationBackup> {
        match (&self.backup_key_id, &self.backup_enc_pub, &self.backup_enc_algo, &self.backup_pqc_enc_pub, &self.backup_pqc_enc_algo) {
            (Some(backup_key_id), Some(backup_enc_pub), Some(backup_enc_algo), Some(backup_pqc_enc_pub), Some(backup_pqc_enc_algo)) => {
                Some(InfoDerivationBackup {
                    backup_key_id: backup_key_id.clone(),
                    cle_id: self.cle_id.clone(),
                    enc_pub: backup_enc_pub.clone(),
                    enc_algo: backup_enc_algo.clone(),
                    pqc_enc_pub: backup_pqc_enc_pub.clone(),
                    pqc_enc_algo: backup_pqc_enc_algo.clone(),
                })
            },
            _ => None,
        }
    }
}

/// Informations de derivation du secret de backup d'un domaine (D-020/D-022).
///
/// Portees par l'en-tete des fichiers de backup V2 et persistees localement
/// (fichier `derivation_backup.json`) par le producteur. Elles permettent,
/// conjointement avec la cle privee de backup du systeme, de re-deriver le
/// secret de backup hors-ligne (restauration après sinistre, D-022).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoDerivationBackup {
    /// Identifiant de la cle de backup du systeme (BLAKE2s-22 de la cle classique).
    pub backup_key_id: String,
    /// Identifiant de la cle de backup du domaine (= `cle_id` du fichier).
    pub cle_id: String,
    /// Cle publique ephemere classique (base64url).
    pub enc_pub: String,
    /// Algorithme classique (e.g. "x448"). Toujours renseigné sur les nouveaux
    /// fichiers V2 — source: `ClePubliqueBackup.algo_classical` (jamais code en
    /// dur), pour faciliter la migration vers un nouvel algorithme classique.
    pub enc_algo: String,
    /// Chiffrement PQC (base64url).
    pub pqc_enc_pub: String,
    /// Algorithme PQC (e.g. `"mlkem-1024"`).
    pub pqc_enc_algo: String,
}

impl HeaderFichierArchive {
    fn get_signing_value(&self) -> Result<Vec<u8>, CommonError> {
        let content_digest = match self.content_digest.as_ref() {
            Some(content_digest) => content_digest,
            None => return Err(CommonError::Str("Missing content_digest"))
        };
        let timestamp = match self.timestamp.as_ref() {
            Some(timestamp) => timestamp.timestamp_millis(),
            None => return Err(CommonError::Str("Missing timestamp"))
        };
        let value_to_sign = format!("{};{}", timestamp, content_digest);
        debug!("get_signing_value: {}", value_to_sign);
        Ok(hacher_bytes(value_to_sign.as_bytes(), HachageCode::Blake2s256))
    }

    /// Set the signing value using the provided key
    pub fn sign(&mut self, key: &EnveloppePrivee) -> Result<(), CommonError> {
        let value = self.get_signing_value()?;

        let mut cle_privee_u8 = SecretKey::default();
        match key.cle_privee.raw_private_key() {
            Ok(inner) => cle_privee_u8.copy_from_slice(inner.as_slice()),
            Err(e) => Err(format!("build_message_action Erreur raw_private_key {:?}", e))?
        };
        let signing_key = SigningKey::from_bytes(&cle_privee_u8);

        let signature = signing_key.sign(&value.as_bytes());
        let signature_string = hex::encode(signature.to_bytes().as_slice());

        self.pubkey = Some(key.fingerprint()?);
        self.signature = Some(signature_string);

        Ok(())
    }
    
    pub fn verify(&self) -> Result<(), CommonError> {
        let value = self.get_signing_value()?;
        let pubkey = match self.pubkey.as_ref() {
            Some(key) => key,
            None => return Err(CommonError::Str("No public key found"))
        };
        let signature = match self.signature.as_ref() {
            Some(signature) => signature,
            None => return Err(CommonError::Str("No signature found"))
        };
        let mut buf_pubkey = [0u8; 32];
        hex::decode_to_slice(pubkey.as_bytes(), &mut buf_pubkey)?;
        let mut signature_unhex = [0u8; 64];
        hex::decode_to_slice(signature, &mut signature_unhex).unwrap();
        let verifying_key = VerifyingKey::from_bytes(&buf_pubkey)
            .map_err(|e| CommonError::String(e.to_string()))?;
        let signature_instance = Signature::from_slice(&signature_unhex).unwrap();
        verifying_key.verify(value.as_slice(), &signature_instance)
            .map_err(|e| CommonError::String(e.to_string()))?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct InfoTransactions {
    pub date_premiere_transaction: DateTime<Utc>,
    pub date_derniere_transaction: DateTime<Utc>,
    pub nombre_transactions: u64
}

/// Prepare un nouveau fichier avec stream de compression et cipher. Ajouter l'espace necessaire
/// pour le header du fichier.
async fn preparer_fichier_chiffrage(
    path_backup: &Path, type_fichier: TypeArchive, rx: Receiver<TokioResult<Bytes>>,
    mut rx_info_transactions: Receiver<InfoTransactions>, cle_backup_domaine: &CleBackupDomaine,
    domaine: &str, idmg: &str
)
    -> Result<(PathBuf, CipherResult<32>), CommonError>
{

    let mut path_backup_file = path_backup.to_owned();

    let (marqueur_type_archive, prefixe_nom_work) = match type_fichier {
        TypeArchive::Incremental => ("I", "incremental"),
        TypeArchive::Concatene => ("C", "concatene"),
        _ => Err("Non supporte")?
    };

    path_backup_file.push(format!("{}.mgbak.work", prefixe_nom_work));
    if let Err(e) = fs::remove_file(&path_backup_file) {
        debug!("preparer_fichier_chiffrage Delete file result: {:?}", e);
    }
    let mut backup_file = tokio::io::BufWriter::new(tokio::fs::File::create(&path_backup_file).await?);

    // Ecrire le header
    static FILE_VERSION: u16 = 1;
    let mut header = HeaderFichierArchive {
        idmg: idmg.to_string(),
        domaine: domaine.to_string(),
        type_archive: marqueur_type_archive.to_string(),
        debut_backup: DateTime::<Utc>::MAX_UTC,
        fin_backup: DateTime::<Utc>::MAX_UTC,
        nombre_transactions: u64::MAX,
        cle_id: cle_backup_domaine.cle_id.to_string(),
        cle_dechiffrage: cle_backup_domaine.signature_cle.to_owned(),
        nonce: "DUMMY_NONCE_HEADER_40_CHARS_____________".to_string(),
        format: "mgs4".to_string(),
        compression: Some("deflate".to_string()),
        timestamp: None,
        content_digest: None,
        pubkey: None,
        signature: None,
        backup_key_id: None,
        backup_enc_pub: None,
        backup_enc_algo: None,
        backup_pqc_enc_pub: None,
        backup_pqc_enc_algo: None,
    };
    let header_str = serde_json::to_string(&header)?;
    let header_size = header_str.len() as u16;
    debug!("preparer_fichier_chiffrage Header taille initiale {}", header_size);

    backup_file.write(&FILE_VERSION.to_le_bytes()).await?;
    backup_file.write(&header_size.to_le_bytes()).await?;
    backup_file.write_all(header_str.as_bytes()).await?;
    backup_file.flush().await?;

    // Creer threads de compression et chiffrage
    let cipher_result = {
        let (tx_deflate, rx_deflate) = mpsc::channel(5);
        let (tx_encrypt, rx_encrypt) = mpsc::channel(10);

        // Receive cleartext bytes, deflate, encrypt, output to file.
        let deflate_thread = deflate_pipe_thread(rx, tx_deflate);
        let encryption_thread = encryption_pipe_thread(&cle_backup_domaine.cle, rx_deflate, tx_encrypt);
        let filewriter_thread = filewriter_pipe_thread(rx_encrypt, &mut backup_file);

        let (deflate_result, cipher_result, filewriter_result) = join![deflate_thread, encryption_thread, filewriter_thread];
        deflate_result?;
        filewriter_result?;

        cipher_result?
    };

    // Flush le contenu et fermer le fichier
    backup_file.flush().await?;

    // Update header
    let info_transactions = match rx_info_transactions.recv().await {
        Some(inner) => inner,
        None => Err("backup_v2.preparer_fichier_chiffrage Le channel d'information de transactions est ferme, aucune information recue")?
    };
    header.debut_backup = info_transactions.date_premiere_transaction;
    header.fin_backup = info_transactions.date_derniere_transaction;
    header.nombre_transactions = info_transactions.nombre_transactions;
    match cipher_result.cles.nonce.as_ref() {
        Some(inner) => {
            header.nonce = inner.clone();
        },
        None => Err("backup_v2.preparer_fichier_chiffrage Nonce absent du resultat de chiffrage")?
    }
    let header_str = serde_json::to_string(&header)?;
    let header_updated_size = header_str.len() as u16;
    debug!("preparer_fichier_chiffrage Header taille mise a jour {}, valeur: {}", header_updated_size, header_str);
    if header_size < header_updated_size {
        Err("backup_v2.preparer_fichier_chiffrage Header mis a jour est plus grand que l'espace reserve")?;
    }

    // Fix file header with missing information, keep same version and header size info (bytes 0-3)
    // The unused header portion will be padded with 0s.
    backup_file.seek(SeekFrom::Start(4)).await?;
    backup_file.write_all(header_str.as_bytes()).await?;
    // Truncate by filling in 0s over the remaining original header
    for _ in header_updated_size..header_size {
        backup_file.write(&[0u8]).await?;
    }
    backup_file.flush().await?;

    Ok((path_backup_file, cipher_result))
}

async fn filewriter_pipe_thread(mut rx: Receiver<TokioResult<Bytes>>, backup_file: &mut tokio::io::BufWriter<tokio::fs::File>)
                                -> Result<(), CommonError>
{
    while let Some(result) = rx.recv().await {
        let data = result?;
        backup_file.write_all(data.as_ref()).await?;
    }
    Ok(())
}

async fn encryption_pipe_thread(cle_secrete: &CleSecrete<32>, mut rx: Receiver<TokioResult<Bytes>>, tx: Sender<TokioResult<Bytes>>)
                                -> Result<CipherResult<32>, CommonError>
{
    let cle_secrete_cipher = CleSecreteCipher::CleSecrete(cle_secrete.to_owned());

    let mut cipher = CipherMgs4::with_secret(cle_secrete_cipher)?;

    let mut data_output = [0u8; 64 * 1024];
    static CHUNK_SIZE: usize = 64 * 1024 - 17;

    while let Some(result) = rx.recv().await {
        let data = result?;
        for chunk in data.chunks(CHUNK_SIZE) {
            let output = cipher.update(chunk, &mut data_output)?;
            let encrypted_data = &data_output[0..output];
            tx.send(Ok(Bytes::from(encrypted_data.to_vec()))).await?;
        }
    }

    // Finaliser chiffrage
    let result = cipher.finalize(&mut data_output)?;
    if result.len > 0 {
        // Output last buffer
        let encrypted_data = &data_output[0..result.len];
        tx.send(Ok(Bytes::from(encrypted_data.to_vec()))).await?;
    }
    Ok(result)
}

async fn deflate_pipe_thread(rx: Receiver<TokioResult<Bytes>>, tx: Sender<TokioResult<Bytes>>) -> Result<(), CommonError> {
    let stream = ReceiverStream::new(rx);
    let reader = StreamReader::new(stream);
    let encoder = DeflateEncoder::new(BufReader::new(reader));
    let mut encoder_stream = ReaderStream::new(encoder);

    while let Some(result) = encoder_stream.next().await {
        let data = result?;
        tx.send(Ok(data)).await?;
    }

    Ok(())
}

/// Execute le digest black2b-512 sur le fichier, retourne le resultat en base58btc.
async fn digest_file(file_path: &Path) -> Result<String, CommonError> {
    let mut backup_file = tokio::io::BufReader::new(tokio::fs::File::open(&file_path).await?);

    let mut digester = HacheurBuilder::new().digester(Code::Blake2b512).base(Base::Base58Btc).build();

    let mut buffer = [0u8; 64*1024];
    loop {
        let len = backup_file.read(&mut buffer).await?;
        if len == 0 {
            break;
        }
        digester.update(&buffer[..len]);
    }

    Ok(digester.finalize())
}

async fn rename_work_file(type_archive: &TypeArchive, info_transactions: &InfoTransactions,
                          domaine: &str, path_backup: &Path, path_fichier_work: &Path)
    -> Result<PathBuf, CommonError>
{
    // Rename work file
    let date_premiere_transaction = info_transactions.date_premiere_transaction;
    let date_str = date_premiere_transaction.format_with_items(StrftimeItems::new("%Y%m%d%H%M%S%3fZ"));

    // Calculer le digest du fichier (apres modification du header).
    let digest_str = digest_file(path_fichier_work).await?;

    let marqueur_type_archive = match type_archive {
        TypeArchive::Incremental => "I",
        TypeArchive::Concatene => "C",
        TypeArchive::Final => "F",
    };

    // Exemple de nom de fichier : AiLanguage_2024-09-24T21:43:07.162Z_I_KozFJz4vLFe7.mgbak
    let backup_file_name = format!(
        "{}_{}_{}_{}.mgbak",
        domaine,
        date_str,
        marqueur_type_archive,
        &digest_str[digest_str.len()-12..digest_str.len()]  // Garder les 12 derniers chars du digest
    );

    debug!("rename_work_file Date {}, digest {}, filename: {}", date_str, digest_str, backup_file_name);
    let mut backup_file_path = path_backup.to_owned();
    backup_file_path.push(backup_file_name);
    fs::rename(path_fichier_work, &backup_file_path)?;

    Ok(backup_file_path)
}

/// Fait le backup des nouvelles transactions dans un fichier de backup incremental.
async fn traiter_transactions_incremental<M>(
    middleware: &M, path_backup: &Path, commande_backup: &CommandeBackup, cle_backup_domaine: &CleBackupDomaine,
    domaine: &str, idmg: &str
)
    -> Result<(), CommonError>
    where M: MongoDaoTyped + ValidateurX509 + GenerateurMessages
{
    debug!("traiter_transactions_incremental Debut");
    let debut_traitement = Utc::now();

    // Creer channels de communcation entre threads
    let (tx_transactions, rx_transactions) = mpsc::channel(2);
    let (tx_info_transactions, rx_info_transactions) = mpsc::channel(2);

    // Preparer une thread de traitement du fichier
    let type_archive = TypeArchive::Incremental;
    let pipe = preparer_fichier_chiffrage(
        path_backup, type_archive.clone(), rx_transactions, rx_info_transactions, cle_backup_domaine, domaine, idmg);

    // Traiter les transactions en ordre sequentiel.
    let transaction_process = traiter_transactions_incrementales(
        middleware, commande_backup, tx_transactions, tx_info_transactions);

    let (pipe_result, transaction_result) = join![pipe, transaction_process];

    // Rename work file
    let info_transactions = transaction_result?;
    let (temp_file, _) = pipe_result?;
    rename_work_file(&type_archive, &info_transactions, domaine, path_backup, temp_file.as_ref()).await?;

    let date_derniere_transaction = info_transactions.date_derniere_transaction;

    // Supprimer les transactions traitees. On utilise la date de la plus recente transaction archivee
    // pour s'assurer de ne pas effacer de nouvelles transactions non traitees.
    let collection = middleware.get_collection(commande_backup.nom_collection_transactions.as_str())?;
    let filtre = doc! {
        TRANSACTION_CHAMP_TRANSACTION_TRAITEE: {"$lte": date_derniere_transaction},
        TRANSACTION_CHAMP_EVENEMENT_COMPLETE: true,
    };
    // let options = DeleteOptions::builder().hint(Hint::Name(String::from("backup_transactions"))).build();
    collection
        .delete_many(filtre)
        .hint(Hint::Name(String::from("backup_transactions")))
        .await?;

    let fin_traitement = Utc::now();
    debug!("traiter_transactions_incremental Fin, duree: {}", fin_traitement - debut_traitement);
    Ok(())
}

async fn traiter_transactions_incrementales<M>(middleware: &M, commande_backup: &CommandeBackup,
                                               tx: Sender<TokioResult<Bytes>>, tx_info_transactions: Sender<InfoTransactions>)
    -> Result<InfoTransactions, CommonError>
    where M: MongoDaoTyped + ValidateurX509 + GenerateurMessages
{
    let nom_collection_transactions = commande_backup.nom_collection_transactions.as_str();

    let filtre = doc! {
        TRANSACTION_CHAMP_TRANSACTION_TRAITEE: {"$exists": true},
        TRANSACTION_CHAMP_EVENEMENT_COMPLETE: true,
    };

    // Sort cause erreur :
    // code: 292
    // code_name: "QueryExceededMemoryLimitNoDiskUseAllowed"
    // Executor error during find command :: caused by :: Sort exceeded memory limit of 104857600 bytes, but did not opt in to external sorting.
    // Fix -> Utiliser index backup_transactions
    // let find_options = FindOptions::builder()
    //     .hint(Hint::Name(String::from("backup_transactions")))
    //     .batch_size(50)
    //     .build();

    debug!("backup.requete_transactions Collection {}, filtre {:?}", nom_collection_transactions, filtre);
    let collection = middleware.get_collection_typed::<TransactionOwned>(nom_collection_transactions)?;
    let mut curseur = collection
        .find(filtre)
        .hint(Hint::Name(String::from("backup_transactions")))
        .batch_size(50)
        .await?;

    let mut nombre_transactions = 0u64;
    let mut date_premiere = DateTime::<Utc>::MIN_UTC;
    let mut date_derniere = DateTime::<Utc>::MIN_UTC;

    let mut certificats_traites = HashSet::new();
    let mut certificats_pending = HashMap::new();

    while curseur.advance().await? {
        let transaction = curseur.deserialize_current()?;

        // Sauvegarder les certificats
        let fingerprint = &transaction.pubkey;
        if ! certificats_traites.contains(fingerprint) {
            if ! certificats_pending.contains_key(fingerprint) {
                if let Some(certificat) = transaction.certificat.clone() {
                    certificats_pending.insert(fingerprint.to_owned(), certificat);
                } else {
                    warn!("Certificat de transaction {} absent de la table transactions", fingerprint);
                }

                // Sauvegarder batch au besoin
                if certificats_pending.len() > 20 {
                    match sauvegarder_certificats(middleware, &certificats_pending).await {
                        Ok(()) => {
                            // Conserver liste des certificats sauvegardes, reset (drain) liste de certificats
                            certificats_traites.extend(certificats_pending.drain().map(|(key,_)| key));
                        },
                        Err(e) => {
                            warn!("Erreur sauvegarde de certificats, continuer le backup pour reessayer plus tard: {:?}", e);
                        }
                    }
                }
            }
        }  // Fin sauvegarder certificats

        let date_transaction_traitee = match transaction.evenements.as_ref() {
            Some(inner) => {
                match inner.transaction_traitee.as_ref() {
                    Some(inner) => inner,
                    None => continue // Transaction non traitee, skip
                }
            },
            None => continue // Transaction non traitee, skip
        };

        // Compteurs et dates
        nombre_transactions += 1;
        if date_premiere == DateTime::<Utc>::MIN_UTC {
            date_premiere = date_transaction_traitee.to_owned();
        }
        date_derniere = date_transaction_traitee.to_owned();

        let mut contenu_bytes = {
            let contenu_str = serde_json::to_string(&transaction)?;
            contenu_str.as_bytes().to_vec()
        };
        // Ajouter line feed (\n)
        contenu_bytes.push(NEW_LINE_BYTE);
        tx.send(Ok(Bytes::from(contenu_bytes))).await?;
    }

    // Sauvegarder la derniere batch de certificats
    if certificats_pending.len() > 0 {
        sauvegarder_certificats(middleware, &certificats_pending).await?;
    }

    let info_transactions = InfoTransactions {
        date_premiere_transaction: date_premiere,
        date_derniere_transaction: date_derniere,
        nombre_transactions,
    };
    tx_info_transactions.send(info_transactions.clone()).await?;

    Ok(info_transactions)
}

/// Fait un backup incremental en transferant les transactions completees avec succes dans un fichier.
/// Retire les transactions de la base de donnees.
async fn run_backup_complet<M>(middleware: &M, commande: &CommandeBackup, cle_backup_domaine: &CleBackupDomaine, path_backup: &Path)
    -> Result<(), CommonError>
    where M: MongoDao + ValidateurX509 + GenerateurMessages + ConfigMessages + CleChiffrageHandler
{
    info!("Debut backup complet sur {}", commande.nom_domaine);

    let domaine = commande.nom_domaine.as_str();
    let idmg = middleware.idmg();
    let fichiers = organiser_fichiers_backup(path_backup, idmg, false).await?;

    {
        // Verifier si on a au moins un fichier incremental
        let marqueur_incremental = "I".to_string();
        let fichiers_incrementaux = fichiers.iter().filter(|f| f.header.type_archive == marqueur_incremental).count();
        if fichiers_incrementaux == 0 {
            info!("Aucuns fichiers incrementaux, skip backup complet");
            return Ok(());
        }
    }

    let cles_backup = charger_cles_backup(middleware, domaine, &fichiers, Some(cle_backup_domaine)).await?;
    let (path_archive, info_transactions) = generer_archive_concatenee(
        middleware, path_backup, commande, cle_backup_domaine, &fichiers, &cles_backup).await?;

    // Deplacer vieilles archives concatenee et incrementales a /backup.1
    rotation_repertoires_backup(path_backup, &fichiers).await?;

    // Renommer nouvelle archive concatenee
    rename_work_file(&TypeArchive::Concatene, &info_transactions, domaine, path_backup, path_archive.as_ref()).await?;

    // Supprimer vieilles archives obsoletes (.old)
    // for file in &fichiers {
    //     let mut new_name = file.path_fichier.clone();
    //     new_name.set_extension(".mgbak.old");
    //     tokio::fs::remove_file(new_name).await?;
    // }

    Ok(())
}

async fn sauvegarder_certificats<M>(middleware: &M, certificats: &HashMap<String, Vec<String>>)
    -> Result<(), CommonError>
    where M: GenerateurMessages
{
    let routage = RoutageMessageAction::builder(
        DOMAINE_PKI, COMMANDE_SAUVEGARDER_CERTIFICAT, vec![Securite::L3Protege]).build();

    debug!("Sauvegarder {} certificats", certificats.len());

    for certificat in certificats.values() {
        let commande = CommandeSauvegarderCertificat {
            chaine_pem: certificat.to_owned(),
            ca: None,
        };
        let reponse = middleware.transmettre_commande(routage.clone(), &commande).await?;
        if let Some(TypeMessage::Valide(reponse)) = reponse {
            let reponse_owned = reponse.message.parse_to_owned()?;
            let reponse_commande: ReponseCommande = reponse_owned.deserialize()?;
            if reponse_commande.ok != Some(true) {
                Err(format!("backup_v2.sauvegarder_certificats Reponse de type erreur durant la sauvegarde de certificat : {:?}", reponse_commande.err))?
            }
        } else {
            Err("backup_v2.sauvegarder_certificats Mauvais type de reponse pour la sauvegarde de certificat")?
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct FichierArchiveBackup {
    pub path_fichier: PathBuf,
    pub header: HeaderFichierArchive,
    pub position_data: usize,
    pub digest_suffix: String,
    pub len: u64,
}

/// Fait la liste des fichiers de backup sur disque, lit le header et les trie.
pub async fn organiser_fichiers_backup(backup_path: &Path, idmg: &str, inclure_final: bool) -> Result<Vec<FichierArchiveBackup>, CommonError> {
    let mut paths = read_dir(backup_path).await?;

    let mgback_ext: OsString = "mgbak".into();

    debug!("organiser_fichiers_backup Parcourir {:?} pour fichiers d'archive .mgbak", backup_path);

    let mut fichiers = Vec::new();
    loop {
        let (file_path, file_len) = match paths.next_entry().await? {
            Some(inner) => {
                if inner.file_type().await?.is_file() {
                    let meta = inner.metadata().await?;
                    let file_len = meta.len();
                    let file_path = inner.path();
                    if file_path.extension() != Some(mgback_ext.as_os_str()) {
                        continue;  // Wrong extension
                    }
                    (file_path, file_len)
                } else {
                    continue;  // Directory, skip
                }
            },
            None => break  // Done
        };

        let mut fp = tokio::fs::File::open(&file_path).await?;
        let version = fp.read_i16_le().await?;
        if version != 1 {
            Err(format!("Unsupported archive version {}", version))?
        }
        let taille_header = fp.read_i16_le().await?;
        let mut header_vec: Vec<u8> = Vec::new();
        header_vec.resize(taille_header as usize, 0u8);
        let mut buffer = header_vec.as_mut_slice();
        fp.read(&mut buffer).await?;

        // Trouver la fin du header json (premier trailing 0x0)
        let mut header_len_effective = taille_header as usize;
        if let Some(v) = header_vec.iter().position(|&x| x == 0u8) {
            header_len_effective = v;
        }
        let header: HeaderFichierArchive = serde_json::from_slice(&header_vec[0..header_len_effective])?;
        if header.idmg.as_str() != idmg {
            warn!("Fichier avec mauvais IDMG (systeme) dans le repertoire : {:?} => {}, **SKIP**", file_path, header.idmg);
            continue;
        }

        // Extrait le digest partiel du nom du fichier
        let nom_fichier = file_path.file_stem().expect("file stem").to_str().expect("nom_fichier to_str");
        let mut split: Vec<&str> = nom_fichier.split("_").collect();
        let digest_suffix = split.pop().expect("version").to_string();

        // Verification d'integrite entre les fichiers. On s'assure que le fichier courant
        // n'as pas de transactions plus anciennes que la derniere transaction du fichier precedent.

        let position_data = (4 + taille_header) as usize;  // 4 bytes (version u16, taille header u16) + header
        if inclure_final || header.format != "F".to_string() {
            fichiers.push(FichierArchiveBackup { path_fichier: file_path, header, position_data, digest_suffix, len: file_len });
        }
    }

    // Trier les fichiers par date de transactions
    fichiers.sort_by(|a, b| {
        a.header.debut_backup.partial_cmp(&b.header.debut_backup).expect("header partial_cmp")
    });

    // Verifier l'ordre des fichiers, pas d'overlap de transactions
    let mut date_transaction_precedente = DateTime::<Utc>::MIN_UTC;
    for fichier in &fichiers {
        if fichier.header.debut_backup < date_transaction_precedente {
            Err(format!("backup_v2.organiser_fichiers_backup Fichiers de transactions dans le mauvais ordre, transaction plus ancienne trouvee dans {:?}", fichier.path_fichier))?
        }
        date_transaction_precedente = fichier.header.fin_backup;
    }

    debug!("organiser_fichiers_backup Liste fichiers tries\n{:?}", fichiers);

    Ok(fichiers)
}

pub async fn charger_cles_backup<M>(middleware: &M, domaine: &str, fichiers: &Vec<FichierArchiveBackup>, cle_backup_domaine: Option<&CleBackupDomaine>)
    -> Result<HashMap<String, CleSecrete<32>>, CommonError>
    where M: GenerateurMessages
{
    let cle_ids: Vec<&str> = fichiers.iter().map(|f|f.header.cle_id.as_str()).collect();

    // Dedupe
    let mut cle_ids_set = HashSet::new();
    cle_ids_set.extend(cle_ids.into_iter());
    if let Some(cle_domaine) = cle_backup_domaine {
        cle_ids_set.remove(cle_domaine.cle_id.as_str());
    }
    let vec_cle_ids: Vec<&str> = cle_ids_set.into_iter().collect();
    let nombre_cles_a_charger = vec_cle_ids.len();

    info!("charger_cles_backup Charger {} cles de backup", nombre_cles_a_charger);

    // Recuperer cles a partir du maitre des cles
    let mut cles = HashMap::new();
    if nombre_cles_a_charger > 0 {
        let reponse_cles = get_cles_rechiffrees_v2(
            middleware, domaine, vec_cle_ids, Some(false)).await?;
        // if reponse_cles.len() != 1 {
        //     Err(format!("backup_v2.recuperer_cle_backup Mauvais nombre de cles recus: {:?}", reponse_cles.len()))?;
        // }
        for cle in reponse_cles {
            let cle_id = match cle.cle_id {
                Some(inner) => inner,
                None => Err("backup_v2.charger_cles_backup Reponse cle sans cle_id")?
            };
            let mut cle_secrete = CleSecreteX25519 { 0: [0u8; 32] };
            cle_secrete.0.copy_from_slice(base64_nopad.decode(&cle.cle_secrete_base64)?.as_slice());
            cles.insert(cle_id, cle_secrete);
        }

        if cles.len() != nombre_cles_a_charger {
            Err(format!("backup_v2.recuperer_cle_backup Certaines cles de backup n'ont pas ete trouvees, il en manque {}/{}", cles.len() - nombre_cles_a_charger, nombre_cles_a_charger))?
        }
    }

    if let Some(cle_domaine) = cle_backup_domaine {
        cles.insert(cle_domaine.cle_id.clone(), cle_domaine.cle.clone());
    }

    Ok(cles)
}

#[derive(Debug, Deserialize)]
struct ListeClesBackupBase64 {
    cles: HashMap<String, String>
}

pub async fn charger_cles_backup_message<M>(middleware: &M, doc_cles: EncryptedDocument)
    -> Result<HashMap<String, CleSecrete<32>>, CommonError>
    where M: GenerateurMessages
{
   let cles_string: ListeClesBackupBase64 = decrypt_document(middleware, doc_cles)?;

    let mut cles_dechiffrees = HashMap::new();
    for (cle_id, cle_secrete_base64) in cles_string.cles {
        let mut cle_secrete = CleSecrete([0u8; 32]);
        cle_secrete.0.copy_from_slice(&base64_nopad.decode(cle_secrete_base64)?);
        cles_dechiffrees.insert(cle_id, cle_secrete);
    }

    Ok(cles_dechiffrees)
}

/// Genere une nouvelle archive concatenee a partir de tous les fichiers concatenes et incrementaux existants
async fn generer_archive_concatenee<M>(
    middleware: &M, path_backup: &Path, commande_backup: &CommandeBackup, cle_backup_domaine: &CleBackupDomaine,
    fichiers: &Vec<FichierArchiveBackup>, cles: &HashMap<String, CleSecrete<32>>
)
    -> Result<(PathBuf, InfoTransactions), CommonError>
    where M: GenerateurMessages
{
    let idmg = middleware.get_enveloppe_signature().enveloppe_pub.idmg()?;
    let domaine = commande_backup.nom_domaine.as_str();

    let (tx_deflate, rx_deflate) = mpsc::channel(5);
    let (tx_transactions, rx_transactions) = mpsc::channel(5);
    let (tx_info_transactions, rx_info_transactions) = mpsc::channel(1);

    let thread_lecture = lire_archives_thread(fichiers, cles, tx_deflate);
    let thread_transaction_reader = process_transactions(rx_deflate, tx_transactions, tx_info_transactions);
    let thread_fichier_concatene = preparer_fichier_chiffrage(
        path_backup, TypeArchive::Concatene, rx_transactions, rx_info_transactions, cle_backup_domaine, domaine, idmg.as_str());

    // Effectuer le traitement
    let (lecture_result, result_transactions, result_fichier_concatene) = join![
        thread_lecture, thread_transaction_reader, thread_fichier_concatene];

    // Consommer resultats
    lecture_result?;
    let info_transactions = result_transactions?;
    let (temp_file, _) = result_fichier_concatene?;

    // Rename work file
    // rename_work_file(&TypeArchive::Concatene, &info_transactions, domaine, path_backup, temp_file.as_ref()).await?;

    Ok((temp_file, info_transactions))
}

async fn lire_archives_thread(
    fichiers: &Vec<FichierArchiveBackup>, cles: &HashMap<String, CleSecrete<32>>,
    tx: Sender<TokioResult<Bytes>>
)
    -> Result<(), CommonError>
{
    for fichier in fichiers {
        let cle = match cles.get(&fichier.header.cle_id) {
            Some(inner) => inner,
            None => Err(format!("Cle_id {} manquant pour archive {:?}", fichier.header.cle_id, fichier.path_fichier))?
        };

        let (tx_decrypt, rx_decrypt) = mpsc::channel(10);
        let thread_dechiffrer = dechiffrer_archive(fichier, cle, tx_decrypt);
        let thread_deflate_decoder = deflate_decoder_pipe_thread(rx_decrypt, tx.clone());

        let (result_dechiffrer, result_deflate) = join![thread_dechiffrer, thread_deflate_decoder];
        // Consommer resultats
        result_dechiffrer?;
        result_deflate?;
    }

    debug!("lire_archives_thread Thread terminee");

    Ok(())
}

async fn dechiffrer_archive(
    fichier_archive: &FichierArchiveBackup, cle_dechiffrage: &CleSecrete<32>,
    tx: Sender<TokioResult<Bytes>>
)
    -> Result<(), CommonError>
{
    debug!("dechiffrer_archive {:?}", fichier_archive.path_fichier);

    let cle_dechiffrage_struct = CleDechiffrageStruct {
        cle_chiffree: "NA".to_string(),
        cle_secrete: Some(cle_dechiffrage.to_owned()),
        format: fichier_archive.header.format.as_str().try_into()?,
        nonce: Some(fichier_archive.header.nonce.clone()),
        verification: None,
    };
    let mut decipher = DecipherMgs4::new(&cle_dechiffrage_struct)?;

    let mut backup_file = tokio::io::BufReader::new(tokio::fs::File::open(&fichier_archive.path_fichier).await?);

    // Skip header, aller directement au data
    backup_file.seek(SeekFrom::Start(fichier_archive.position_data as u64)).await?;

    let mut buffer_in = [0u8; 64*1024];
    let mut buffer_out = [0u8; 64*1024];  // Avec MGS4, decipher output toujours plus petit que input
    loop {
        let len = backup_file.read(&mut buffer_in).await?;
        if len == 0 { break; }
        let output_len = decipher.update(&buffer_in[..len], &mut buffer_out)?;
        if output_len > 0 {
            if let Err(e) = tx.send(Ok(Bytes::from(buffer_out[0..output_len].to_vec()))).await {
                Err(format!("dechiffrer_archive {:?} Error sending data (update): {:?}", fichier_archive.path_fichier, e))?
            }
        }
    }

    // Decrypt final block, authenticate
    let output_len = decipher.finalize(&mut buffer_out)?;

    // Pipe out
    if output_len > 0 {
        // debug!("dechiffrer_archive Sending last {} bytes", output_len);
        if let Err(e) = tx.send(Ok(Bytes::from(buffer_out[0..output_len].to_vec()))).await {
            Err(format!("dechiffrer_archive {:?} Error sending data (final): {:?}", fichier_archive.path_fichier, e))?
        }
    }

    // debug!("dechiffrer_archive Archive {:?} dechiffree correctement", fichier_archive.path_fichier);

    Ok(())
}

async fn deflate_decoder_pipe_thread(rx: Receiver<TokioResult<Bytes>>, tx: Sender<TokioResult<Bytes>>) -> Result<(), CommonError> {
    let stream = ReceiverStream::new(rx);
    let reader = StreamReader::new(stream);
    let encoder = DeflateDecoder::new(BufReader::new(reader));
    let mut encoder_stream = ReaderStream::new(encoder);

    while let Some(result) = encoder_stream.next().await {
        let data = result?;
        if let Err(e) = tx.send(Ok(data)).await {
            error!("deflate_decoder_pipe_thread Error sending data: {:?}", e);
            Err(e)?;
        }
    }

    debug!("deflate_decoder_pipe_thread Thread terminee");

    Ok(())
}

async fn process_transactions(rx: Receiver<TokioResult<Bytes>>, tx: Sender<TokioResult<Bytes>>, tx_info_transactions: Sender<InfoTransactions>)
    -> Result<InfoTransactions, CommonError>
{
    let stream = ReceiverStream::new(rx);
    let mut reader = StreamReader::new(stream);

    let mut line = String::new();
    let mut compteur_transactions = 0;
    let mut date_premiere = DateTime::<Utc>::MIN_UTC;
    let mut date_derniere = DateTime::<Utc>::MIN_UTC;

    loop {
        let output_len = reader.read_line(&mut line).await?;

        if output_len == 0 {
            break;  // Done
        }

        let transaction_str = line.substring(0, output_len);
        // debug!("process_transactions Transaction lue: \n*/{}\\*", transaction_str);

        // Parse transaction pour garantir structure
        let transaction: TransactionOwned = serde_json::from_str(transaction_str)?;
        let date_traitement = match transaction.evenements.as_ref() {
            Some(evenements) => match evenements.transaction_traitee.as_ref() {
                Some(inner) => inner,
                None => Err("process_transactions transaction sans date de traitement")?
            },
            None => Err("process_transactions transaction sans elements pour evenements")?
        };

        // Mettre a jour compteur et marqueurs de date pour l'archive
        compteur_transactions += 1;
        if date_traitement < &date_derniere {
            Err(format!("backup_v2.process_transactions Erreur transaction compteur:{} id:{} plus ancienne que les transactions precedentes", compteur_transactions, transaction.id))?
        }
        if date_premiere == DateTime::<Utc>::MIN_UTC { date_premiere = date_traitement.to_owned(); }
        date_derniere = date_traitement.to_owned();

        if let Err(e) = tx.send(Ok(Bytes::from(transaction_str.to_string()))).await {
            error!("process_transactions Error sending data: {:?}", e);
            Err(e)?;
        }

        line.clear();  // Reset buffer
    }

    let info_transactions = InfoTransactions {
        date_premiere_transaction: date_premiere,
        date_derniere_transaction: date_derniere,
        nombre_transactions: compteur_transactions,
    };
    tx_info_transactions.send(info_transactions.clone()).await?;

    debug!("process_transactions Fin thread");

    Ok(info_transactions)
}

pub struct RegenerationBackup {
    pub domaine: String,
    pub fichiers: Vec<FichierArchiveBackup>,
    pub cles: HashMap<String, CleSecrete<32>>,
}

/// Lit toutes les transactions dans l'ordre, emet via Sender.
pub async fn lire_transactions_fichiers(info_regeneration: RegenerationBackup, tx: Sender<TransactionOwned>)
    -> Result<InfoTransactions, CommonError>
{
    let (tx_deflate, rx_deflate) = mpsc::channel(5);

    let thread_lecture = lire_archives_thread(
        &info_regeneration.fichiers, &info_regeneration.cles, tx_deflate);
    let thread_transaction_reader = pipe_transactions(rx_deflate, tx);

    let (result_lecture, result_transactions) = join![thread_lecture, thread_transaction_reader];
    result_lecture?;
    let info_transactions = result_transactions?;

    Ok(info_transactions)
}

async fn pipe_transactions(rx: Receiver<TokioResult<Bytes>>, tx: Sender<TransactionOwned>)
    -> Result<InfoTransactions, CommonError>
{
    let stream = ReceiverStream::new(rx);
    let mut reader = StreamReader::new(stream);

    let mut line = String::new();
    let mut compteur_transactions = 0;
    let mut date_premiere = DateTime::<Utc>::MIN_UTC;
    let mut date_derniere = DateTime::<Utc>::MIN_UTC;

    loop {
        let output_len = reader.read_line(&mut line).await?;

        if output_len == 0 {
            break;  // Done
        }

        let transaction_str = line.substring(0, output_len);
        // debug!("process_transactions Transaction lue: \n*/{}\\*", transaction_str);

        // Parse transaction pour garantir structure
        let transaction: TransactionOwned = serde_json::from_str(transaction_str)?;
        let date_traitement = match transaction.evenements.as_ref() {
            Some(evenements) => match evenements.transaction_traitee.as_ref() {
                Some(inner) => inner,
                None => Err("process_transactions transaction sans date de traitement")?
            },
            None => Err("process_transactions transaction sans elements pour evenements")?
        };

        // Mettre a jour compteur et marqueurs de date pour l'archive
        compteur_transactions += 1;
        // let date_traitement_u64 = date_traitement.timestamp_millis() as u64;
        if date_premiere == DateTime::<Utc>::MIN_UTC { date_premiere = date_traitement.to_owned(); }

        if date_traitement < &date_derniere {
            Err(format!("backup_v2.pipe_transactions Erreur transaction compteur:{} id:{} plus ancienne que les transactions precedentes",
                        compteur_transactions, transaction.id))?
        }
        date_derniere = date_traitement.to_owned();

        if let Err(e) = tx.send(transaction).await {
            error!("process_transactions Error sending data: {:?}", e);
            Err(e)?;
        }

        line.clear();  // Reset buffer
    }

    let info_transactions = InfoTransactions {
        date_premiere_transaction: date_premiere,
        date_derniere_transaction: date_derniere,
        nombre_transactions: compteur_transactions,
    };

    debug!("process_transactions Fin thread");

    Ok(info_transactions)
}

async fn rotation_repertoires_backup(path_archives: &Path, fichiers: &Vec<FichierArchiveBackup>)
    -> Result<(), CommonError>
{
    if fichiers.len() == 0 {
        // Aucuns fichiers a conserver dans un nouveau repertoire de backup
        return Ok(());
    }

    // Rotation des anciens repertoires de backup au besoin
    let mut path_first_old = path_archives.to_path_buf();
    path_first_old.push("backup.1");

    if tokio::fs::try_exists(&path_first_old).await? {
        // Rotate all backup folders up 1.
        const MAX_BACKUP_HISTORY: i8 = 4;
        for i in (1..MAX_BACKUP_HISTORY+1).rev() {
            let mut path_old = path_archives.to_path_buf();
            path_old.push(format!("backup.{}", i));
            if tokio::fs::try_exists(&path_old).await? {
                if i == MAX_BACKUP_HISTORY {
                    // Remove, this is the last possible folder
                    tokio::fs::remove_dir_all(path_old).await?;
                } else {
                    let mut path_moved = path_archives.to_path_buf();
                    path_moved.push(format!("backup.{}", i + 1));
                    tokio::fs::rename(path_old, path_moved).await?;
                }
            }
        }
    }

    // Transferer les fichiers vers le repertoire backup.1
    tokio::fs::create_dir(&path_first_old).await?;
    for file in fichiers {
        let filename = file.path_fichier.file_name().expect("filename");

        // Sous-repertoire /backup.1/nomfichier
        let mut new_name = path_first_old.clone();
        new_name.push(filename);

        tokio::fs::rename(&file.path_fichier, new_name).await?;
    }

    Ok(())
}

/// Upload le fichier de backup vers la consignation.
pub async fn synchroniser_consignation<M>(
    middleware: &M, domaine: &str, path_backup: &Path, serveur_consignation: &RequeteFilehostItem,
    version_remote: Option<String>,
)
    -> Result<Option<(String, bool)>, CommonError>
    where M: GenerateurMessages
{
    let (client, url_consignation) = preparer_client_consignation(middleware, serveur_consignation).await?;

    info!("synchroniser_consignation Utilisation url_consignation {}", url_consignation);

    // Determiner version de backup
    let enveloppe = middleware.get_enveloppe_signature();
    let idmg = enveloppe.enveloppe_pub.idmg()?;
    let (mut fichiers_locaux, version) = trouver_version_backup(
        idmg.as_str(), domaine, path_backup, &client, &url_consignation).await?;

    let version_effective = match version.as_ref() {
        Some(version_locale) => {
            match version_remote.as_ref() {
                Some(version_remote) => {  // On a une version locale et remote
                    if version_locale == version_remote {
                        version_locale  // Idem, utiliser cette version
                    } else {
                        // Difference, rotation locale et utiliser remote pour restoration
                        info!("synchroniser_consignation Change backup version for {}, rotate current files out (version: {}) and download requested version {}", domaine, version_locale, version_remote);
                        rotation_repertoires_backup(path_backup, &fichiers_locaux).await?;
                        fichiers_locaux.clear();  // Retirer les fichiers locaux pour s'assurer de tout downloader
                        version_remote
                    }
                },
                None => version_locale  // Utiliser version locale
            }
        },
        None => {  // Aucune version locale (e.g. nouveau systeme)
            match version_remote.as_ref() {
                Some(version_remote) => version_remote,  // Utiliser version fournie pour restoration
                None => {
                    // Aucune version a restorer et on a un nouveau systeme
                    if fichiers_locaux.len() == 0 {
                        info!("synchroniser_consignation Aucunes transactions locales dans le domaine {} et aucune version dans consignation, SKIP sync", domaine);
                        return Ok(None);
                    } else {
                        Err(format!("backup_v2.synchroniser_consignation Aucune version pour le backup domaine {}", domaine))?
                    }
                }
            }
        }
    };

    // let mut version_effective = match version.as_ref() {
    //     Some(version) => version.as_str(),
    //     // None => CONST_ARCHIVE_NEW_VERSION
    //     None => {
    //         if fichiers_locaux.len() == 0 {
    //             info!("synchroniser_consignation Aucunes transactions locales dans le domaine {} et aucune version dans consignation, SKIP sync", domaine);
    //             return Ok(None);
    //         } else {
    //             Err(format!("backup_v2.synchroniser_consignation Aucune version pour le backup domaine {}", domaine))?
    //         }
    //     }
    // };
    //
    // if let Some(version_backup) = version_remote.as_ref() {
    //     if Some(version_backup.as_str()) != Some(version_effective) {
    //         if fichiers_locaux.len() > 0 {
    //             info!("synchroniser_consignation Change backup version for {}, rotate current files out (version: {}) and download requested version {}", domaine, version_effective, version_backup);
    //             rotation_repertoires_backup(path_backup, &fichiers_locaux).await?;
    //         } else {
    //             info!("synchroniser_consignation Change backup version for {}, download requested version {}", domaine, version_backup);
    //         }
    //         version_effective = version_backup.as_str();
    //     }
    // }

    // Downloader les listes de fichier (fichiers finaux et version courante)
    let listes = download_liste_fichiers_backup(domaine, version_effective, &fichiers_locaux, &client, &url_consignation).await?;
    debug!("Listes de synchronisation: {:?}", listes);

    // Uploader les fichiers manquants du serveur de consignation, en ordre : Final, Concatene, Incremental
    uploader_fichiers_consignation(domaine, version_effective, &listes, &client, &url_consignation).await?;

    // Downloader les fichiers manquants localement
    let mut nouveaux_fichiers_downloades = false;
    if ! listes.download_final.is_empty() {
        nouveaux_fichiers_downloades = true;
        download_backup_files(path_backup, &listes.download_final, domaine, version_effective, &client, &url_consignation).await?;
    }

    if ! listes.download_archives.is_empty() {
        nouveaux_fichiers_downloades = true;
        debug!("Download {} archives manquantes", listes.download_archives.len());
        download_backup_files(path_backup, &listes.download_archives, domaine, version_effective, &client, &url_consignation).await?;
    }

    if nouveaux_fichiers_downloades {
        // TODO : Declencher regeneration
        warn!("De nouveaux fichiers d'archives on ete downloades a partir du serveur de consignation.");
    }

    Ok(Some((version_effective.to_owned(), nouveaux_fichiers_downloades)))
}

async fn preparer_client_consignation<M>(middleware: &M, serveur_consignation: &RequeteFilehostItem)
    -> Result<(reqwest::Client, Url), CommonError>
    where M: GenerateurMessages
{
    let enveloppe_privee = middleware.get_enveloppe_signature();
    let cert_ca = enveloppe_privee.enveloppe_ca.chaine_pem()?;
    let ca_cert_pem = match cert_ca.last() {
        Some(cert) => cert.as_str(),
        None => Err(format!("Certificat CA manquant"))?
    };

    let mut client_builder = reqwest::Client::builder()
        .https_only(true)
        .use_native_tls()
        // .use_rustls_tls()  // Note: cause des problemes de connexion intermittents avec nginx
        .connect_timeout(core::time::Duration::new(20, 0))
        .http2_adaptive_window(true)
        .cookie_store(true);  // Requis pour authentification

    let url_string = match serveur_consignation.url_external.as_ref() {
        Some(inner) => {
            // Using external connection. Check the kind of security check
            if let Some(tls_external) = serveur_consignation.tls_external.as_ref() {
                if tls_external.as_str() == "millegrille" {
                    debug!("preparer_client_consignation Using external connection with millegrille client TLS authentication");
                    // MilleGrille client TLS authentication
                    let root_ca = reqwest::Certificate::from_pem(ca_cert_pem.as_bytes())?;
                    let cle_privee_pem = enveloppe_privee.cle_privee_pem.as_str();
                    let mut cert_pem_list = enveloppe_privee.chaine_pem.clone();
                    cert_pem_list.insert(0, cle_privee_pem.to_string());
                    let pem_keycert = cert_pem_list.join("\n");
                    let cert = pem_keycert.as_bytes();
                    let key = cle_privee_pem.as_bytes();
                    let pkcs8 = reqwest::Identity::from_pkcs8_pem(&cert, &key)?;

                    client_builder = client_builder
                        .add_root_certificate(root_ca)
                        .identity(pkcs8);
                } else if tls_external.as_str() == "external" {
                    debug!("preparer_client_consignation Using external connection with internet authority server TLS check");
                } else {
                    // No certificate check
                    debug!("preparer_client_consignation Using external connection with **NO** TLS check");
                    client_builder = client_builder
                        .danger_accept_invalid_certs(true)
                        .danger_accept_invalid_hostnames(true);
                }
            } else {
                // No certificate check
                debug!("preparer_client_consignation Using external connection with **NO** TLS check");
                client_builder = client_builder
                    .danger_accept_invalid_certs(true)
                    .danger_accept_invalid_hostnames(true);
            }

            // Return the external url
            inner.as_str()
        },
        None => Err("preparer_client_consignation filehost with no configured URL")?
    };

    let client = client_builder.build()?;

    // Authenticate
    let filehost_url = url::Url::parse(url_string)?;
    let authentication_url = filehost_url.join("/filehost/authenticate")?;
    debug!("preparer_client_consignation Authentication url: {:?}", authentication_url.as_str());
    let routage = RoutageMessageAction::builder("filehost", "authenticate", vec!{})
        .ajouter_ca(true)
        .build();
    let nomessage = json!({"auth": true});
    let authentication_message = middleware.build_message_action(MessageKind::Commande, routage, nomessage)?.0;
    let result = client.post(authentication_url).body(authentication_message.buffer).send().await?.error_for_status()?;
    info!("preparer_client_consignation Result: {:?}", result);

    Ok((client, filehost_url))
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct VersionBackup {
    date: u64,
    version: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ReponseVersionsBackup {
    version_courante: Option<VersionBackup>,
    versions: Option<Vec<VersionBackup>>,
}

async fn trouver_version_backup_local(path_backup: &Path, idmg: &str) -> Result<(Vec<FichierArchiveBackup>, Option<String>), CommonError>{
    let fichiers = organiser_fichiers_backup(path_backup, idmg, false).await?;
    let mut version_courante_locale = None;
    for f in &fichiers {
        if f.header.type_archive.as_str() == "C" {
            if version_courante_locale.is_some() {
                Err("backup_v2.trouver_version_backup Plus d'un fichier concatene present")?
            } else {
                version_courante_locale = Some(f.digest_suffix.clone());
            }
        }
    }
    Ok((fichiers, version_courante_locale))
}

async fn trouver_version_backup(idmg: &str, domaine: &str, path_backup: &Path, client: &reqwest::Client, url_consignation: &Url)
    -> Result<(Vec<FichierArchiveBackup>, Option<String>), CommonError>
{
    // Recuperer les fichiers presents localement
    let (fichiers, version_courante_locale) = trouver_version_backup_local(path_backup, idmg).await?;
    debug!("Version courante du backup: {:?}", version_courante_locale);

    // Interroger le serveur de consignation
    let mut version_remote: Option<String> = None;
    // let resultat = client.get(format!("{}/fichiers_transfert/backup_v2/{}/archives", url_consignation, domaine)).send().await?;
    let url_archives = url_consignation.join(format!("filehost/backup_v2/{}/archives", domaine).as_str())?;
    // let resultat = client.get(format!("{}/filehost/backup_v2/{}/archives", url_consignation, domaine)).send().await?;
    let resultat = client.get(url_archives).send().await?.error_for_status()?;
    debug!("trouver_version_backup Resultat get https: {:?}", resultat);
    let versions: ReponseVersionsBackup = resultat.json().await?;
    debug!("Versions backup recu: {:?}", versions);
    if let Some(version) = versions.version_courante.as_ref() {
        version_remote = Some(version.version.clone());
    }

    let version = match version_courante_locale {
        // Privilegier la version locale. Permet d'uploader une nouvelle archive concatene lorsque presente
        Some(version_locale) => Some(version_locale),
        None => match version_remote {
            // Lorsqu'on n'a pas de version locale, utiliser la version remote si presente.
            Some(version_remote) => Some(version_remote),
            // Nouveau domaine, aucuns fichier concatene present
            None => None
        }
    };

    Ok((fichiers, version))
}

#[derive(Debug)]
struct InformationSynchronisation<'a> {
    upload_final: Vec<&'a FichierArchiveBackup>,
    download_final: Vec<String>,
    upload_archives: Vec<&'a FichierArchiveBackup>,
    download_archives: Vec<String>,
}

async fn download_liste_fichiers_backup<'a>(
    domaine: &str, version: &str, fichiers: &'a Vec<FichierArchiveBackup>, client: &reqwest::Client, url_consignation: &Url
)
    -> Result<InformationSynchronisation<'a>, CommonError>
{
    let mut info_sync = InformationSynchronisation {
        upload_final: vec![],
        download_final: vec![],
        upload_archives: vec![],
        download_archives: vec![],
    };

    let mut set_final_local = HashMap::new();
    let mut set_archives_local = HashMap::new();
    for f in fichiers {
        let file_name = f.path_fichier.file_name().expect("f.path_fichier file name")
            .to_str().expect("f.path_fichier to str");
        if f.header.type_archive.as_str() == "F" {
            set_final_local.insert(file_name, f);
        } else {
            set_archives_local.insert(file_name, f);
        }
    }

    // let resultat_fichiers_finaux = client.get(
    //     // format!("{}/fichiers_transfert/backup_v2/{}/final", url_consignation, domaine)).send().await?;
    //     format!("{}/filehost/backup_v2/{}/final", url_consignation, domaine)).send().await?;
    // debug!("Resultat fichiers finaux: {:?}", resultat_fichiers_finaux);
    // if resultat_fichiers_finaux.status() != 200 {
    //     Err(format!("backup_v2.download_liste_fichiers_backup Erreur reponse serveur sur GET final, status: {}", resultat_fichiers_finaux.status()))?
    // }

    // Retirer fichiers connus partout de set_final_local. Recuperer liste de fichiers manquants localement a downloader.
    //info_sync.download_final = parse_stream_liste_fichiers(&mut set_final_local, resultat_fichiers_finaux).await?;
    // Les fichiers restants dans le set doivent etre uploades.
    info_sync.upload_final.extend(set_final_local.into_iter().map(|(_,v)| v));

    let url_archives = url_consignation.join(format!("filehost/backup_v2/{}/archives/{}", domaine, version).as_str())?;
    // format!("{}/fichiers_transfert/backup_v2/{}/archives/{}", url_consignation, domaine, version)).send().await?;
    let resultat_fichiers_archives = client.get(url_archives).send().await?;
    if resultat_fichiers_archives.status() == 200 {
        debug!("Resultat fichiers archives: {:?}", resultat_fichiers_archives);

        // Retirer fichiers connus partout de set_final_local. Recuperer liste de fichiers manquants localement a downloader.
        info_sync.download_archives = parse_stream_liste_fichiers(&mut set_archives_local, resultat_fichiers_archives).await?;
    } else if resultat_fichiers_archives.status() == 404  {
        // Ok, fichiers ne sont pas uploades pour cette version
        debug!("Resultat fichiers archives: Aucunes archives pour domaine {} version {}", domaine, version);
    } else {
        resultat_fichiers_archives.error_for_status()?;  // Raise error
    }

    // Les fichiers restants dans le set doivent etre uploades.
    info_sync.upload_archives.extend(set_archives_local.into_iter().map(|(_,v)| v));

    Ok(info_sync)
}

fn convert_reader_err(err: reqwest::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, format!("parse_stream_liste_fichiers Error {:?}", err))
}

async fn parse_stream_liste_fichiers(fichiers_locaux: &mut HashMap<&str, &FichierArchiveBackup>, response: Response)
    -> Result<Vec<String>, CommonError>
{
    let byte_stream = response.bytes_stream();
    let mut reader_response = StreamReader::new(byte_stream.map_err(convert_reader_err));

    debug!("Fichiers locaux: {:?}", fichiers_locaux.keys());

    // Liste de fichiers manquants du set de fichiers locaux
    let mut fichiers_manquants = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let output_len = reader_response.read_line(&mut line).await?;
        if output_len == 0 { break; }
        let nom_fichier = &line[..output_len].trim();
        debug!("parse_stream_liste_fichiers Fichier: *{}*", nom_fichier);
        let removed = fichiers_locaux.remove(*nom_fichier);
        if removed.is_none() {
            // Fichier manquant localement
            debug!("Fichier manquant localement trouve: {}", nom_fichier);
            fichiers_manquants.push(nom_fichier.to_string());
        }
    }

    Ok(fichiers_manquants)
}

async fn uploader_fichiers_consignation<'a>(
    domaine: &str, version: &str, information_sync: &InformationSynchronisation<'a>, client: &reqwest::Client, url_consignation: &Url
)
    -> Result<(), CommonError>
{
    // for fichier in &information_sync.upload_final {
    //     if fichier.header.type_archive.as_str() == "F" {
    //         debug!("uploader_fichiers_consignation Uploader fichier final {:?}", fichier.path_fichier.file_name());
    //         put_backup_file(domaine, version, client, url_consignation, *fichier).await?;
    //     } else {
    //         Err(format!("Fichier {:?} mis dans la liste des fichiers finaux, le header corrompu", fichier.path_fichier))?
    //     }
    // }

    // Verifier si on doit uploader un fichier concatene. Ceci change la version sur la consignation.
    let mut fichier_concatene: Option<&FichierArchiveBackup> = None;
    for f in &information_sync.upload_archives {
        if f.header.type_archive.as_str() == "C" {
            if f.digest_suffix.as_str() != version {
                Err("backup_v2.uploader_fichiers_consignation Fichier concatene : mismatch de version")?
            }
            if fichier_concatene.is_some() {
                Err("backup_v2.uploader_fichiers_consignation Plusieurs fichiers concatene a uploader")?
            }
            fichier_concatene = Some(f);
        }
    }

    if let Some(fichier) = fichier_concatene {
        debug!("uploader_fichiers_consignation Uploader le fichier concatene {:?}", fichier.path_fichier.file_name());
        put_backup_file(domaine, version, client, url_consignation, fichier).await?;
    }

    for fichier in &information_sync.upload_archives {
        if fichier.header.type_archive.as_str() == "I" {
            debug!("uploader_fichiers_consignation Uploader fichier incremental {:?}", fichier.path_fichier.file_name());
            put_backup_file(domaine, version, client, url_consignation, *fichier).await?;
        }
    }

    Ok(())
}

async fn put_backup_file(domaine: &str, version: &str, client: &Client, url_consignation: &Url, fichier: &FichierArchiveBackup)
    -> Result<(), Error>
{
    // Verifier l'integrite du fichier avant l'upload
    let digest = digest_file(fichier.path_fichier.as_path()).await?;
    if !digest.ends_with(fichier.digest_suffix.as_str()) {
        Err(format!("backup_v2.put_backup_file Fichier corrompu, digest mismatch sur {:?}", fichier.path_fichier))?
    }

    let nom_fichier = fichier.path_fichier.file_name().expect("file name").to_str().expect("file name to_str");

    let url_upload = match fichier.header.type_archive.as_str() {
        "C" => {
            url_consignation.join(format!("filehost/backup_v2/{}/concatene/{}/{}", domaine, version, nom_fichier).as_str())?
        },
        "I" => {
            url_consignation.join(format!("filehost/backup_v2/{}/incremental/{}/{}", domaine, version, nom_fichier).as_str())?
        },
        "F" => {
            url_consignation.join(format!("filehost/backup_v2/{}/final/{}", domaine, nom_fichier).as_str())?
        },
        _ => Err(format!("backup_v2.put_backup_file Mauvais type d'archive, doit etre C, I ou F : {}", fichier.header.type_archive))?
    };

    let file_reader = tokio::io::BufReader::new(tokio::fs::File::open(fichier.path_fichier.as_path()).await?);
    let file_stream = ReaderStream::new(file_reader);
    debug!("PUT file at {}", url_upload.as_str());
    let resultat_upload = client.put(url_upload)
        .body(Body::wrap_stream(file_stream))
        .header("Content-Length", fichier.len)
        .send().await?;

    if resultat_upload.status() != 200 {
        Err(format!("backup_v2.put_backup_file Erreur upload fichier {:?}, status : {}", fichier.path_fichier, resultat_upload.status()))?
    }

    Ok(())
}

async fn download_backup_files(path_backup: &Path, liste: &Vec<String>, domaine: &str, version: &str, client: &Client, url_consignation: &Url)
    -> Result<(), CommonError>
{

    for nom_fichier in liste {
        let mut split: Vec<&str> = nom_fichier.split("_").collect();
        let file_end = split.pop().expect("version").to_string();
        let digest_suffix = file_end.split(".").next().expect("split suffix");

        let mut path_backup_file = path_backup.to_owned();
        path_backup_file.push(nom_fichier);
        let mut path_work_file = path_backup.to_owned();
        path_work_file.push(format!("{}.work", nom_fichier));

        let url_download = match nom_fichier.contains("_F_") {
            true => {
                url_consignation.join(format!("filehost/backup_v2/{}/final/{}", domaine, nom_fichier).as_str())?
            },
            false => {
                url_consignation.join(format!("filehost/backup_v2/{}/archives/{}/{}", domaine, version, nom_fichier).as_str())?
            }
        };

        let response = client.get(url_download).send().await?.error_for_status()?;

        let mut backup_work_file = tokio::io::BufWriter::new(tokio::fs::File::create(path_work_file.as_path()).await?);

        let byte_stream = response.bytes_stream();
        let mut reader_response = StreamReader::new(byte_stream.map_err(convert_reader_err));

        let mut digester = HacheurBuilder::new().digester(Code::Blake2b512).base(Base::Base58Btc).build();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let output_len = reader_response.read(&mut buffer).await?;
            if output_len == 0 { break; }
            backup_work_file.write_all(buffer[0..output_len].as_ref()).await?;
            digester.update(buffer[0..output_len].as_ref());
        }
        backup_work_file.shutdown().await?;

        let digest = digester.finalize();
        debug!("Digest {} (suffix: {}) pour fichier {}", digest, digest_suffix, nom_fichier);
        if ! digest.as_str().ends_with(digest_suffix) {
            // Supprimer fichier (invalide)
            tokio::fs::remove_file(path_work_file.as_path()).await?;
            Err("backup_v2.download_backup_files Erreur download fichier, digest mismatch")?
        }

        // Rename work file
        tokio::fs::rename(path_work_file.as_path(), path_backup_file.as_path()).await?;
    }

    Ok(())
}

#[derive(Serialize)]
pub struct StatsBackup {
    pub nombre_transactions: u64,
    pub nombre_fichiers: u64,
    pub date_premiere_transaction: Option<DateTime<Utc>>,
    pub date_derniere_transaction: Option<DateTime<Utc>>,
}

pub struct StatusRegeneration {
    pub nombre_transaction_traites: u64,
    pub done: bool,
}

pub async fn extraire_stats_backup<M>(middleware: &M, collection_transaction: &str, fichiers: &Vec<FichierArchiveBackup>)
    -> Result<StatsBackup, CommonError>
    where M: MongoDao
{

    let filtre = doc!{};
    let collection = middleware.get_collection(collection_transaction)?;
    let transactions_non_traitees = collection.count_documents(filtre).await?;

    let mut stats = StatsBackup {
        nombre_transactions: transactions_non_traitees,
        nombre_fichiers: 0,
        date_premiere_transaction: None,
        date_derniere_transaction: None,
    };
    for fichier in fichiers {
        let header = &fichier.header;
        if stats.date_premiere_transaction.is_none() {
            stats.date_premiere_transaction = Some(header.debut_backup);
        }
        stats.date_derniere_transaction = Some(header.fin_backup);
        stats.nombre_fichiers += 1;
        stats.nombre_transactions += header.nombre_transactions;
    }

    Ok(stats)
}

pub async fn emettre_evenement_backup<M>(middleware: &M, domaine: &str, event: BackupEvent)
    where M: GenerateurMessages
{
    let routage = RoutageMessageAction::builder(
        domaine, BACKUP_EVENEMENT_MAJ, vec![Securite::L1Public]).build();
    if let Err(e) = middleware.emettre_evenement(routage, &event).await {
        error!("emettre_evenement_backup Erreur emission evenement backup: {:?}", e);
    }
}

async fn resubmit_backup_keys<M>(middleware: &M, domaine: &str, missing_key_id: &str) -> Result<(), CommonError>
    where M: MongoDao + GenerateurMessages + ValidateurX509 + CleChiffrageHandler
{
    let path_backup = preparer_path_backup(middleware.get_path_backup(), domaine);
    let idmg = middleware.get_enveloppe_signature().enveloppe_pub.idmg()?;
    let fichiers = organiser_fichiers_backup(&path_backup, idmg.as_str(), true).await?;
    let mut keys = HashSet::new();
    let mut cles_dechiffrage = Vec::with_capacity(100);
    let mut missing_key_found = false;
    for f in fichiers {
        let cle = f.header.cle_dechiffrage;
        let cle_id = cle.get_cle_ref()?;
        if keys.contains(&cle_id) {
            continue  // Already handled
        }
        keys.insert(cle_id.clone());
        if cle_id.as_str() == missing_key_id {
            missing_key_found = true;
        }
        // Create a command to sve the encrypted key in MaitreDesCles (CA)
        let command = CommandeAjouterCleDomaine {cles: Cow::Owned(HashMap::new()), signature: Cow::Owned(cle)};
        cles_dechiffrage.push(command);
    }

    warn!("resubmit_backup_keys Resubmitting {} keys, missing key found? {}", cles_dechiffrage.len(), missing_key_found);

    let routage = RoutageMessageAction::builder(DOMAINE_NOM_MAITREDESCLES, COMMANDE_AJOUTER_CLE_DOMAINES, vec![Securite::L1Public])
        .timeout_blocking(500)
        .build();
    for command in cles_dechiffrage {
        let cle_id = command.get_cle_ref()?;
        if let Err(e) = middleware.transmettre_commande(routage.clone(), command).await {
            error!("resubmit_backup_keys Error re-transmitting key id {}: {:?}", cle_id, e);
        }
    }

    Ok(())
}

async fn generer_cle_backup_domaine<M>(middleware: &M, domaine: &str) -> Result<CleBackupDomaine, CommonError>
    where M: GenerateurMessages + CleChiffrageHandler
{
    let (info_chiffrage, cle_derivee) = generer_cle_v2(
        middleware, vec![domaine.to_owned()])?;
    debug!("Info chiffrage nouvelle cle: {:?}", info_chiffrage);

    // Sauvegarder la nouvelle cle aupres du maitre des cles
    let signature = match info_chiffrage.signature {
        Some(inner) => inner,
        None => Err("backup_v2.recuperer_cle_backup SignatureDomaine non genere")?
    };
    let cle_ref = signature.get_cle_ref()?.to_string();
    let cles = match info_chiffrage.cles {
        Some(inner) => inner,
        None => Err("backup_v2.recuperer_cle_backup Cles chiffrees non genere")?
    };
    let cles = cles.into_iter().collect();
    ajouter_cles_domaine(middleware, signature.clone(), cles, None).await?;

    // Enregistrer cle_id aupres de CoreTopologie
    let routage_enregistrer_cleid = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE, "setCleidBackupDomaine", vec![Securite::L3Protege]).build();
    let commande_enregistrer_cleid = CommandeEnregistrerCleidBackup {
        domaine: domaine.to_owned(), cle_id: Some(cle_ref.clone()), reset: None };
    if let Some(TypeMessage::Valide(message)) = middleware.transmettre_commande(routage_enregistrer_cleid, &commande_enregistrer_cleid).await? {
        let message_ref = message.message.parse()?.contenu()?;
        let reponse: ReponseCommande = message_ref.deserialize()?;
        if reponse.ok != Some(true) {
            Err("backup_v2.recuperer_cle_backup Erreur enregistrement cle_id backup aupres de CoreTopologie (reponse false)")?
        }
    } else {
        Err("backup_v2.recuperer_cle_backup Erreur enregistrement cle_id backup aupres de CoreTopologie")?
    };

    // Retourner la cle secrete
    Ok(CleBackupDomaine {
        cle: cle_derivee.secret,
        cle_id: cle_ref,
        signature_cle: signature,
    })
}