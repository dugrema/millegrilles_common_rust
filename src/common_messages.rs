use tracing::{error};
use std::collections::HashMap;

use chrono::{DateTime, Utc};
use millegrilles_cryptographie::chiffrage::FormatChiffrage;
use mongodb::bson::{bson, Bson};
use serde::{Deserialize, Serialize};
use serde_json::Value;


use millegrilles_cryptographie::messages_structs::epochseconds;
use millegrilles_cryptographie::chiffrage_cles::CleSecreteSerialisee;

use crate::dechiffrage::DataChiffre;



use crate::recepteur_messages::TypeMessage;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DemandeSignature {
    pub csr: String,
    pub roles: Option<Vec<String>>,     // Ex: ["media", "fichiers"],
    pub domaines: Option<Vec<String>>,  // Ex: ["GrosFichiers"]
    pub exchanges: Option<Vec<String>>, // Ex: ["4.secure", "3.protege", "2.prive", "1.public"]
    pub dns: Option<Value>,  // Ex: {"localhost": true, "hostnames": ["media"], "domain": true}
}

#[derive(Clone, Deserialize)]
pub struct MessageReponse {
    pub ok: Option<bool>
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReponseSignatureCertificat {
    pub ok: Option<bool>,
    pub certificat: Option<Vec<String>>
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequeteConsignationFichiers {
    pub instance_id: Option<String>,
    pub hostname: Option<String>,
    pub primaire: Option<bool>,
    pub stats: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresenceFichiersRepertoire { pub taille: Option<i64>, pub nombre: Option<i64> }

impl Into<Bson> for PresenceFichiersRepertoire {
    fn into(self) -> Bson {
        bson!({
            "taille": self.taille,
            "nombre": self.nombre,
        })
    }
}

/// Message d'information du mecanisme de consignation principal de fichiers
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReponseInformationConsignationFichiers {
    pub instance_id: String,
    pub consignation_url: Option<String>,
    pub type_store: Option<String>,
    pub sync_intervalle: Option<i64>,
    pub sync_actif: Option<bool>,
    pub supporte_archives: Option<bool>,
    pub data_chiffre: Option<DataChiffre>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_download: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostnames: Option<Vec<String>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_sftp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_sftp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_sftp: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_path_sftp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type_sftp: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3_access_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3_bucket: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_sftp_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_sftp_backup: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_sftp_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_path_sftp_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type_sftp_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_intervalle_secs: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_limit_bytes: Option<usize>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub primaire: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<PresenceFichiersRepertoire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<PresenceFichiersRepertoire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphelin: Option<PresenceFichiersRepertoire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manquant: Option<PresenceFichiersRepertoire>,

    pub supprime: Option<bool>,

    pub ok: Option<bool>,
}

// #[derive(Clone, Debug, Serialize, Deserialize)]
// pub struct DataChiffre {
//     #[serde(skip_serializing_if = "Option::is_none")]
//     pub ref_hachage_bytes: Option<String>,
//     pub data_chiffre: String,
//     #[serde(with="formatchiffragestr")]
//     pub format: FormatChiffrage,
//     #[serde(skip_serializing_if = "Option::is_none")]
//     pub header: Option<String>,
//     #[serde(skip_serializing_if = "Option::is_none")]
//     pub tag: Option<String>,
// }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InformationDechiffrage {
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_hachage_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InformationDechiffrageV2 {
    pub cle_id: String,
    pub format: FormatChiffrage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,

    /// Fuuid auquel l'information fait reference. Peut etre une reference a un
    /// fichier image, video ou audio (e.g. pour streaming) different du fuuid original.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuuid: Option<String>,
}


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageConfirmation {
    pub ok: Option<bool>,
    pub code: Option<i64>,
    pub err: Option<String>,
}

pub fn verifier_reponse_ok(message: &TypeMessage) -> bool {
    match message {
        TypeMessage::Valide(m) => {
            let message_ref = match m.message.parse() {
                Ok(inner) => inner,
                Err(e) => {
                    error!("verifier_reponse_ok Erreur parse message buffer : {}", e);
                    return false
                }
            };
            match message_ref.contenu() {
                Ok(inner) => {
                    match inner.deserialize::<MessageConfirmation>() {
                        Ok(r) => r.ok.unwrap_or_else(|| false),
                        Err(_) => false
                    }
                },
                Err(e) => {
                    error!("chiffrage_cle.requete_charger_cles Erreur contenu() {:?}", e);
                    false
                }
            }
        },
        _ => false
    }
}

pub fn verifier_reponse_ok_option(reponse: &Option<TypeMessage>) -> bool {
    match reponse {
        Some(r) => {
            verifier_reponse_ok(r)
        },
        None => false
    }
}

pub fn parse_confirmation_response(message: &TypeMessage) -> Option<MessageConfirmation> {
    match message {
        TypeMessage::Valide(m) => {
            let message_ref = match m.message.parse() {
                Ok(inner) => inner,
                Err(e) => {
                    error!("parse_confirmation_response Erreur parse message buffer : {}", e);
                    return None
                }
            };
            match message_ref.contenu() {
                Ok(inner) => {
                    match inner.deserialize::<MessageConfirmation>() {
                        Ok(r) => Some(r),
                        Err(_) => None
                    }
                },
                Err(e) => {
                    error!("parse_confirmation_response Erreur contenu() {:?}", e);
                    None
                }
            }
        },
        _ => None
    }
}

pub struct DataDechiffre {
    pub ref_hachage_bytes: Option<String>,
    pub data_dechiffre: Vec<u8>,
}

// #[derive(Clone, Debug, Serialize, Deserialize)]
// pub struct TransactionRetirerSubscriptionWebpush {
//     pub endpoint: String,
//     pub user_id: Option<String>,
// }

/// Requete de dechiffrage de cles par domaine/ids
///
/// structfix §2.1 (decisions 2026-12-07) : `cle_ids` → **`keyIds`** (les cles
/// V1 legacy envoient leurs anciennes valeurs `cle_id` sous `keyIds` — DB doc
/// §8/A1, formats disjoints, aucune collision) ; `liste_hachage_bytes` et
/// `inclure_signature` supprimes (obsolete — A5).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequeteDechiffrage {
    /// Domaine auquel appartiennent les cles
    pub domaine: String,
    /// Liste de keyIds a rechiffrer (V2 `keyId` ou valeur `cle_id` legacy V1)
    #[serde(rename = "keyIds")]
    pub key_ids: Option<Vec<String>>,
    /// Certificat a utiliser pour la reponse chiffree
    pub certificat_rechiffrage: Option<Vec<String>>,
}

/// Requete de dechiffrage avec cles fournies
///
/// structfix §2.2 : champ `signature` supprime (obsolete, decide 2026-12-07 —
/// removal safe).
#[derive(Clone, Serialize, Deserialize)]
pub struct RequeteDechiffrageMessage {
    pub cles: HashMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ReponseDechiffrageCle {
    pub cle: String,
    pub cle_id: String,
    pub domaine: String,

    // Obsolete - entrees de dechiffrage pour le contenu
    pub format: Option<String>,
    pub hachage_bytes: Option<String>,
    pub header: Option<String>,
    pub iv: Option<String>,
    pub tag: Option<String>,

    // Obsolete
    pub identificateurs_document: Option<HashMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ReponseDechiffrage {
    pub acces: String,
    pub cles: HashMap<String, ReponseDechiffrageCle>,
    pub code: i64,
}

// structfix §2.1 (decide 2026-12-07) : `ResponseRequestDechiffrageV2Cle` et
// `CleSecreteSerialisee` convergent en **une seule struct** —
// [`CleSecreteSerialisee`] (millegrilles_cryptographie::chiffrage_cles), avec
// les renommages cassants decides: `cle_secrete_base64` → `secret_base64`,
// `cle_id` → `keyId` (valeurs legacy V1 conservees — DB doc §8/A1), champ
// `signature` supprime (obsolete). `format`/`nonce`/`verification` conserves
// pour les donnees legacy en production (D-026). Les conversions manuelles
// From/TryInto sont supprimees (plus besoin: type unique).

#[derive(Serialize, Deserialize)]
pub struct ReponseRequeteDechiffrageV2 {
    pub ok: bool,
    pub code: usize,
    pub cles: Option<Vec<CleSecreteSerialisee>>,
    pub err: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct FilehostForInstanceRequest {
    pub instance_id: Option<String>,
    pub filehost_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileUsage {
    pub count: Option<usize>,
    pub size: Option<usize>,
}

/// Filehost configuration
/// Note that url_internal is obsolete, the proper url value must be injected in url_external.
/// Logic : - when instance_id is None, use external_url (it MUST be provided) with external tls method
///         - when instance_id exists:
///              - always use mtls method millegrille,
///              - for same (local) instance_id use hard-coded filehost:1443
///              - otherwise use FichePublique.instances[instance_id] with mtls port
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequeteFilehostItem {
    pub filehost_id: String,
    pub instance_id: Option<String>,
    pub url_internal: Option<String>,
    pub url_external: Option<String>,
    pub tls_external: Option<String>,
    pub deleted: bool,
    pub sync_active: bool,
    #[serde(with = "epochseconds")]
    pub created: DateTime<Utc>,
    #[serde(with = "epochseconds")]
    pub modified: DateTime<Utc>,
    pub fuuid: Option<FileUsage>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestFilehostForInstanceResponse {
    pub ok: bool,
    pub filehost: RequeteFilehostItem,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventFilehost {
    pub filehost_id: String,
    pub event: String,
}


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupEvent {
    pub ok: bool,  // Si false, indique echec dans le backup
    pub done: bool,
    pub domaine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
    pub version: Option<String>,
}

impl BackupEvent {
    pub fn new_ok(domaine: &str) -> Self {
        Self {
            ok: true,
            done: false,
            domaine: domaine.to_string(),
            err: None,
            version: None,
        }
    }

    pub fn new_done(domaine: &str, version: Option<String>) -> Self {
        Self {
            ok: true,
            done: true,
            domaine: domaine.to_string(),
            err: None,
            version,
        }
    }

    pub fn new_err(domaine: &str, err: String) -> Self {
        Self {
            ok: false,
            done: true,
            domaine: domaine.to_string(),
            err: Some(err),
            version: None,
        }
    }
}
