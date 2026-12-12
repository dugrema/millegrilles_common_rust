use std::collections::HashSet;
use std::path::Path;
use tracing::{debug, info, warn};
use crate::backup_v2::{CommandeEnregistrerCleidBackup, FichierArchiveBackup, InfoDerivationBackup, ReponseCleIdBackup, RequeteCleIdBackup};
use crate::constantes::{COMMANDE_AJOUTER_CLE_DOMAINES_V2, DOMAINE_NOM_MAITREDESCLES, DOMAINE_TOPOLOGIE, Securite};
use crate::error::Error as CommonError;
use crate::generateur_messages::RoutageMessageAction;
use crate::messages_generiques::ReponseCommande;
use crate::v3::impls::backup_key::recuperer_cle_publique_backup;
use crate::v3::models::{CommandeAjouterCleDomaineV2, DecryptedKey};
use crate::v3::facades::message_outbound::MessageOutboundFacade;
use crate::v3::{ChiffrageService, ConfigService};
use millegrilles_cryptographie::chiffrage::CleSecrete;
use millegrilles_cryptographie::cle_entree;
use millegrilles_cryptographie::chiffrage_cles::{
    CleSecreteSerialisee, OptionsChiffrageCles,
    chiffrer_cle_secrete_v2_depuis_plan, selectionner_plan_chiffrage,
};
use millegrilles_cryptographie::ed25519_dalek::SigningKey;
use millegrilles_cryptographie::openssl::pkey::{Id, PKey};
use millegrilles_cryptographie::x25519::CleSecreteX25519;

/// Nom du fichier local persistant les materiel de re-derivation V2 (D-020/D-022).
/// Le materiel n'est **pas secret** — il est de toute facon publie dans l'en-tete
/// de chaque fichier de backup. Le secret derive, lui, n'est jamais persiste.
pub const NOM_FICHIER_DERIVATION: &str = "derivation_backup.json";

/// Loads or generates the domain backup key (D-020 two-layer model).
///
/// Returns the decryption key plus the V2 re-derivation material when the domain
/// uses a **derived** backup secret (`Some(InfoDerivationBackup)`):
///
/// * **Online path** — a `cle_id` is registered in CoreTopologie and the key is
///   retrievable from KeyMaster:
///   * legacy key (CA-era, carries a `SignatureDomaines`) → returned as-is with
///     `None` material (files keep the legacy CA decryption path);
///   * V2 key (no signature) → the local `derivation_backup.json` material is
///     loaded and cross-checked; **fail closed** if it is missing or mismatched
///     (no silent degradation to online-only files).
/// * **Derivation path** — no key registered or the online key is gone: a fresh
///   secret is derived from the system backup key (X448 ECDH + ML-KEM
///   encapsulation), mirrored to KeyMaster via `ajouterCleDomainesV2`
///   (wrap selectionne depuis le certificat KeyMaster — X-Key/X-PQC-Key),
///   registered via `setCleidBackupDomaine` and the
///   material is persisted locally.
pub async fn get_domain_backup_key(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    chiffrage: &dyn ChiffrageService,
    domain_name: &str,
    domain_backup_path: &Path,
) -> Result<(DecryptedKey, Option<InfoDerivationBackup>), CommonError> {
    debug!("get_domain_backup_key for domain {}", domain_name);

    // Request key information from CoreTopologie
    let routing = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE,
        "getCleidBackupDomaine",
        vec![Securite::L3Protege]
    ).build();
    let key_request = RequeteCleIdBackup { domaine: domain_name.to_owned() };
    let response = outbound.send_request(routing, key_request).await?;

    // Figure out if we get an existing key or derive a new one
    let key_information: ReponseCleIdBackup = response.message.deserialize()?;
    if let Some(cle_id) = key_information.cle_id.as_ref() {
        match load_backup_key(outbound, domain_name, cle_id.as_str()).await {
            Ok(key) => {
                // Legacy CA-era key: carries a SignatureDomaines (CA-encrypted
                // material in the header). No derivation material needed.
                if key.signature.is_some() {
                    debug!("Domain {} uses a legacy backup key ({})", domain_name, cle_id);
                    return Ok((key, None));
                }

                // V2 key: the secret was derived — the local material must exist
                // so every new file can be stamped for offline recovery (D-022).
                let materiel = charger_materiel_derivation(domain_backup_path)?;
                match materiel {
                    Some(info) if info.cle_id == *cle_id => {
                        debug!("Domain {} V2 backup key loaded online ({})", domain_name, cle_id);
                        return Ok((key, Some(info)));
                    },
                    Some(info) => {
                        return Err(CommonError::String(format!(
                            "Local backup derivation material (cle_id={}) does not match the registered key ({}) for domain {}",
                            info.cle_id, cle_id, domain_name
                        )));
                    },
                    None => {
                        return Err(CommonError::String(format!(
                            "Domain {} has a registered V2 backup key ({}) but no local derivation material ({}): \
                             cannot stamp re-derivation material on new backup files (fail closed, D-022)",
                            domain_name, cle_id, NOM_FICHIER_DERIVATION
                        )));
                    },
                }
            },
            Err(e) => {
                warn!("Error loading domain {} backup key {}, deriving a new one: {:?}", domain_name, cle_id, e);
            }
        }
    } else {
        warn!("No backup key registered for domain {}, deriving one: {:?}", domain_name, key_information.err);
    }

    derivar_cle_backup_domaine(config, outbound, chiffrage, domain_name, domain_backup_path).await
}

async fn load_backup_key(outbound: &MessageOutboundFacade, domain: &str, key_id: &str) -> Result<DecryptedKey, CommonError> {
    // structfix §2.1: la reponse `dechiffrageV2` ne porte plus de signature —
    // les cles chargees ici sont des cles V2 derivees (signature: None); le
    // chemin legacy CA-era (signature present) n'est plus alimente par le
    // maitre des cles V2-only.
    let reponse = outbound.get_keys(domain, vec![key_id.to_string()]).await?;
    match reponse.into_iter().next() {
        Some(key) => Ok(key),
        None => Err(CommonError::String(format!("Backup key id {} not found", key_id)))
    }
}

pub async fn load_backup_keys(outbound: &MessageOutboundFacade, backup_files: &Vec<FichierArchiveBackup>) -> Result<Vec<DecryptedKey>, CommonError> {
    let mut key_ids = HashSet::new();
    let mut domain = None;
    for file in backup_files {
        key_ids.insert(file.header.cle_id.clone());
        if domain.is_none() {
            domain = Some(file.header.domaine.clone());
        }
    }
    let key_count = key_ids.len();
    let domain = match domain { Some(domain) => domain, None => return Err(CommonError::Str("No file/domain provided"))};
    let reponse = outbound.get_keys(domain.as_str(), key_ids.into_iter().collect()).await?;
    if reponse.len() == key_count {
        Ok(reponse)
    } else {
        Err(CommonError::String(format!("Need {} keys for concatenating backup, only received {}", key_count, reponse.len())))
    }
}

/// Derivation path (D-020): derive a fresh domain backup secret from the system
/// backup key, mirror it to KeyMaster, register the `cle_id` and persist the
/// re-derivation material locally.
async fn derivar_cle_backup_domaine(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    chiffrage: &dyn ChiffrageService,
    domain_name: &str,
    domain_backup_path: &Path,
) -> Result<(DecryptedKey, Option<InfoDerivationBackup>), CommonError> {
    // 1. Fetch the active system backup public key (fail closed, D-021)
    let backup_pub = recuperer_cle_publique_backup(outbound).await?;
    // Id::X448 is the §11.4 policy gate: `recuperer_cle_publique_backup` has
    // already validated fail-closed that `algo_classical == "x448"`. The algo
    // *value* propagated to the derivation material comes from the response
    // (`backup_pub.algo_classical`), never hard-coded.
    let backup_x_pub = PKey::public_key_from_raw_bytes(&backup_pub.pub_key_classical_raw, Id::X448)
        .map_err(|e| CommonError::String(format!("Cle publique X448 de backup invalide: {:?}", e)))?;

    // 2. Derive the domain backup secret (X448 ECDH + ML-KEM encapsulation, §11.3)
    let derivation = cle_entree::derivar_secret_backup_domaine(
        &backup_x_pub,
        &backup_pub.pub_key_pq_raw,
        &backup_pub.algo_pq,
    )?;

    // 3. Mirror the derived secret to KeyMaster (classical-only V2 entry).
    // The V2 keyId doubles as the domain cle_id (§4.5).
    let command = chiffrer_entree_pour_keymaster(chiffrage, config, domain_name, &derivation.secret)?;
    let cle_id = command.key_id.clone();
    let routing = RoutageMessageAction::builder(
        DOMAINE_NOM_MAITREDESCLES,
        COMMANDE_AJOUTER_CLE_DOMAINES_V2,
        vec![Securite::L1Public],
    ).build();
    match outbound.send_command(routing, command).await? {
        Some(response) => {
            let command_response: ReponseCommande = response.message.deserialize()?;
            if Some(true) != command_response.ok {
                return Err(CommonError::String(format!("Error mirroring backup key to KeyMaster: {:?}", command_response.err)))
            }
        },
        None => {
            return Err(CommonError::Str("No response when mirroring backup key to KeyMaster"))
        }
    };
    debug!("Derived backup secret mirrored to KeyMaster as {}", cle_id);

    // 4. Register the cle_id for this domain in CoreTopologie
    let materiel = InfoDerivationBackup {
        backup_key_id: backup_pub.backup_key_id.clone(),
        cle_id: cle_id.clone(),
        enc_pub: derivation.enc_pub.clone(),
        enc_algo: backup_pub.algo_classical.clone(),
        pqc_enc_pub: derivation.pqc_enc_pub.clone(),
        pqc_enc_algo: derivation.pqc_enc_algo.clone(),
    };
    enregistrer_cleid_backup_domaine(outbound, domain_name, Some(cle_id.as_str())).await?;

    // 5. Persist the re-derivation material locally (not secret)
    sauvegarder_materiel_derivation(domain_backup_path, &materiel)?;
    info!("Domain {} backup secret derived from system backup key {} (cle_id {})", domain_name, materiel.backup_key_id, cle_id);

    // 6. Build the DecryptedKey — the derived secret feeds the MGS4 streaming cipher directly
    let secret: CleSecreteX25519 = CleSecrete(derivation.secret);
    let key = DecryptedKey {
        signature: None,
        key: CleSecreteSerialisee::from_cle_secrete(secret.clone(), Some(cle_id.as_str()), None, None::<&str>, None::<&str>)?,
        secret,
    };

    Ok((key, Some(materiel)))
}

/// Build the KeyMaster-facing V2 key entry wrapping the derived backup secret.
/// Classical-only (KeyMaster has no ML-KEM private key configured), signed with
/// the domain's Ed25519 key so the keyId verifies against the sender certificate.
fn chiffrer_entree_pour_keymaster(
    chiffrage: &dyn ChiffrageService,
    config: &dyn ConfigService,
    domain_name: &str,
    cle_secrete: &[u8; 32],
) -> Result<CommandeAjouterCleDomaineV2, CommonError> {
    let certificate = config.get_configuration_pki().get_enveloppe_privee();
    let signing_key: SigningKey = (&*certificate).try_into()?;

    // Plan de chiffrement depuis les extensions du certificat KeyMaster
    // (X-Key OID 1.2.3.4.7 requise — X25519, X448, P-384 ou P-521; X-PQC-Key
    // OID 1.2.3.4.8 → entree hybride). Politique A (2026-12-11): premier
    // certificat avec X-Key exploitable (un seul KeyMaster actif); echec
    // ferme sinon (D-029).
    let options = OptionsChiffrageCles::default();
    let domaines = vec![domain_name.to_string()];
    let mut entree: Option<cle_entree::CleEntreeV2> = None;
    let mut derniere_erreur: Option<String> = None;
    for certificat in chiffrage.get_encryption_publickeys() {
        match selectionner_plan_chiffrage(certificat.as_ref(), &options) {
            Ok(plan) => {
                entree = Some(chiffrer_cle_secrete_v2_depuis_plan(
                    cle_secrete,
                    &plan,
                    &signing_key,
                    &domaines,
                ).map_err(|e| CommonError::String(format!(
                    "chiffrer_entree_pour_keymaster: erreur de wrap : {:?}", e)))?);
                break;
            }
            Err(e) => derniere_erreur = Some(e.to_string()),
        }
    }
    let entree = match entree {
        Some(entree) => entree,
        None => return Err(CommonError::String(format!(
            "Aucun certificat KeyMaster avec X-Key exploitable (extension OID 1.2.3.4.7) — derniere erreur: {}",
            derniere_erreur.unwrap_or_else(|| "aucun certificat".to_string())))),
    };

    Ok(CommandeAjouterCleDomaineV2 {
        version: entree.version,
        key_id: entree.keyId,
        domaines: entree.domaines,
        enc_pub: entree.encPub,
        enc_algo: entree.encAlgo,
        nonce: entree.nonce,
        ct: entree.ct,
        pqc_enc_pub: entree.pqcEncPub,
        pqc_enc_algo: entree.pqcEncAlgo,
    })
}

/// Register (or reset) the domain backup `cle_id` in CoreTopologie.
async fn enregistrer_cleid_backup_domaine(
    outbound: &MessageOutboundFacade,
    domain: &str,
    cle_id: Option<&str>,
) -> Result<(), CommonError> {
    let routing = RoutageMessageAction::builder(
        DOMAINE_TOPOLOGIE,
        "setCleidBackupDomaine",
        vec![Securite::L3Protege]
    ).build();
    let command = CommandeEnregistrerCleidBackup {
        domaine: domain.to_string(),
        cle_id: cle_id.map(|inner| inner.to_string()),
        reset: None,
    };
    match outbound.send_command(routing, command).await? {
        Some(response) => {
            let command_response: ReponseCommande = response.message.deserialize()?;
            if Some(true) != command_response.ok {
                return Err(CommonError::String(format!("Error when saving new key_id for domain: {:?}", command_response.err)))
            }
            Ok(())
        },
        None => {
            Err(CommonError::Str("No response provided when setting new key_id for domain backup"))
        }
    }
}

/// Load the local V2 derivation material, if present.
pub fn charger_materiel_derivation(domain_backup_path: &Path) -> Result<Option<InfoDerivationBackup>, CommonError> {
    let path = domain_backup_path.join(NOM_FICHIER_DERIVATION);
    if ! path.exists() {
        return Ok(None)
    }
    let contenu = std::fs::read_to_string(&path)?;
    let info: InfoDerivationBackup = serde_json::from_str(&contenu)?;
    debug!("Charged V2 derivation material from {:?} (cle_id {})", path, info.cle_id);
    Ok(Some(info))
}

/// Persist the local V2 derivation material. The material is not secret (it is
/// published in every backup file header); the derived secret is never written.
pub fn sauvegarder_materiel_derivation(domain_backup_path: &Path, info: &InfoDerivationBackup) -> Result<(), CommonError> {
    let path = domain_backup_path.join(NOM_FICHIER_DERIVATION);
    let contenu = serde_json::to_string_pretty(info)?;
    std::fs::write(&path, contenu)?;
    debug!("Saved V2 derivation material to {:?}", path);
    Ok(())
}
