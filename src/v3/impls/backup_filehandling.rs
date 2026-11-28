use crate::backup_v2::{FichierArchiveBackup, HeaderFichierArchive, TypeArchive};
use crate::error::Error as CommonError;
use crate::v3::ChiffrageService;
use crate::v3::models::{DecryptedKey, LockFile};
use millegrilles_cryptographie::chrono::format::StrftimeItems;
use millegrilles_cryptographie::chrono::{DateTime, Utc};
use fs2::FileExt;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use std::ffi::OsString;
use std::io::{ErrorKind, SeekFrom};
use std::path::{Path, PathBuf};
use async_compression::tokio::bufread::DeflateDecoder;
use millegrilles_cryptographie::chiffrage_cles::CleDechiffrageX25519Impl;
use millegrilles_cryptographie::chiffrage_mgs4::DecipherMgs4;
use millegrilles_cryptographie::multibase::Base;
// use millegrilles_cryptographie::multihash::Multihash;
use multihash_codetable::Code;
use tokio::fs;
use tokio::fs::{File, read_dir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::time::sleep;
use tracing::{debug, error, info};
use crate::db_structs::TransactionOwned;
use crate::hachages::Hacheur;
use crate::v3::impls::asyncio_ciphers::AsyncDecryptionReaderMgs4;

/// Use to create a lockfile with exclusive access - prevents multiple simultaneous backup processes.
/// Raises errors when lock is unsuccessful.
pub async fn create_lockfile(backup_path: &Path, wait: bool) -> Result<LockFile, CommonError> {
    use std::fs::File;

    debug!("Ensure backup path exists: {:?}", backup_path);
    fs::create_dir_all(backup_path).await?;

    let mut path_lockfile = backup_path.to_owned();
    path_lockfile.push("backup.lock");
    let file = match File::open(&path_lockfile) {
        Ok(inner) => inner,
        Err(e) => {
            if ErrorKind::NotFound == e.kind() {
                match File::create(&path_lockfile) {
                    Ok(file) => file,
                    Err(e) => {
                        return Err(CommonError::String(format!("Error creating lockfile {:?}: {:?} - SKIP backup", path_lockfile, e)));
                    }
                }
            } else {
                return Err(CommonError::String(format!("Error opening lockfile {:?}: {:?} - SKIP backup", path_lockfile, e)));
            }
        }
    };

    let mut retries = 0;
    loop {
        match file.try_lock_exclusive() {
            Ok(_) => break,
            Err(_e) => {
                retries += 1;
                if retries > 20 {
                    return Err(CommonError::Str("Lockfile not being released, SKIPPING backup"));
                }
                if wait {
                    info!("Backup lockfile present, waiting ...");
                    sleep(tokio::time::Duration::from_secs(15)).await;
                } else {
                    return Err(CommonError::Str("Backup lockfile already present, SKIP backup"));
                }
            }
        }
    }

    Ok(LockFile { file, path: path_lockfile })
}

pub async fn unlock_lockfile(file: LockFile) {
    if let Err(e) = file.file.unlock() {
        info!("unlock_lockfile Error unlocking lock file: {:?}", e);
    }
    if let Err(e) = fs::remove_file(file.path).await {
        info!("unlock_lockfile Error deleting lock file: {:?}", e);
    };
}

/// Rewrites the backup file header to be a new type, recalculates digest and renames file.
pub async fn promote_backup_file(
    chiffrage: &dyn ChiffrageService,
    file_info: &FichierArchiveBackup,
    archive_type: TypeArchive,
) -> Result<FichierArchiveBackup, CommonError> {
    // Update type to Concatene
    let mut header = file_info.header.clone();
    header.type_archive = (&archive_type).into();

    // Extract date information from header
    let first_transaction = header.debut_backup.clone();

    let parent_folder = match file_info.path_fichier.parent() {
        Some(parent) => parent,
        None => return Err(CommonError::Str("Unable to find parent folder for file"))
    };

    // Write header back
    overwrite_backup_file_header(file_info.path_fichier.as_path(), &header).await?;

    // Recalculate hash (header changed) and rename file
    let (new_file_path, digest_suffix, filesize) = rename_backup_file(
        chiffrage,
        &archive_type,
        first_transaction,
        header.domaine.as_str(),
        parent_folder,
        file_info.path_fichier.as_path(),
    ).await?;

    // Update information and return
    let mut new_file_info = file_info.clone();
    new_file_info.header = header;
    new_file_info.path_fichier = new_file_path;
    new_file_info.digest_suffix = digest_suffix;
    new_file_info.len = filesize;

    Ok(new_file_info)
}

pub async fn prepare_backup_workfile(domain_backup_path: &Path) -> Result<PathBuf, CommonError> {
    let file_path = domain_backup_path.join("backup_workfile.mgbak.work");
    // Remove any old workfile
    if let Err(e) = tokio::fs::remove_file(&file_path).await {
        debug!("prepare_incremental_backup_file Delete file result: {:?}", e);
    }
    Ok(file_path)
}

pub async fn rename_backup_file(
    chiffrage: &dyn ChiffrageService,
    archive_type: &TypeArchive,
    first_transaction: DateTime<Utc>,
    domain: &str,
    backup_path: &Path,
    workfile_path: &Path
) -> Result<(PathBuf, String, u64), CommonError> {
    // Rename work file
    let date_str = first_transaction.format_with_items(StrftimeItems::new("%Y%m%d%H%M%S%3fZ"));

    // Calculer le digest du fichier (apres modification du header).
    let digest_str = chiffrage.digest_file(workfile_path, Code::Blake2b512, Base::Base58Btc).await?;

    let archive_type_marker = match archive_type {
        TypeArchive::Incremental => "I",
        TypeArchive::Concatene => "C",
        TypeArchive::Final => "F",
    };

    // Keep last 12 chars of digest
    let digest_suffix = digest_str[digest_str.len()-12..digest_str.len()].to_string();

    // File name example : AiLanguage_2024-09-24T21:43:07.162Z_I_KozFJz4vLFe7.mgbak
    let backup_file_name = format!(
        "{}_{}_{}_{}.mgbak",
        domain,
        date_str,
        archive_type_marker,
        &digest_suffix
    );

    debug!("rename_work_file Date {}, digest {}, filename: {}", date_str, digest_str, backup_file_name);
    let mut backup_file_path = backup_path.to_owned();
    backup_file_path.push(backup_file_name);

    let metadata = workfile_path.metadata()?;
    let filesize = metadata.len();

    // Last operation - rename. If this success
    fs::rename(workfile_path, &backup_file_path).await?;

    Ok((backup_file_path, digest_suffix, filesize))
}

pub async fn rotate_backup_files(domain_backup_path: &Path) -> Result<(), CommonError> {
    debug!("Rotation backup folders in {:?}", domain_backup_path);

    // 1. Create new backup_DATE folder (date is now).
    let now = Utc::now();
    let date_str = now.format("%Y%m%d%H%M%S").to_string();
    let new_backup_dir_name = format!("backup_{}", date_str);
    let new_backup_dir = domain_backup_path.join(new_backup_dir_name);

    if let Err(e) = fs::create_dir_all(&new_backup_dir).await {
        return Err(CommonError::String(format!("Failed to create backup directory {:?}: {:?}", new_backup_dir, e)));
    }
    debug!("New backup directory created {:?}", new_backup_dir);

    // 2. Move *.mgbak files from domain_backup_path to new_backup_dir
    let mut entries = fs::read_dir(domain_backup_path)
        .await
        .map_err(|e| CommonError::String(format!("Failed to read directory {:?}: {:?}", domain_backup_path, e)))?;

    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path.is_file() && path.extension().map_or(false, |ext| ext == "mgbak") {
            let dest = new_backup_dir.join(path.file_name().unwrap());
            debug!("Moving backup file {:?} to {:?}", path, dest);
            if let Err(e) = fs::rename(&path, &dest).await {
                return Err(CommonError::String(format!("Failed to move file {:?} to {:?}: {:?}", path, dest, e)));
            }
        }
    }

    // 3. List backup_DATE folders and keep only the most recent 2
    let mut entries = fs::read_dir(domain_backup_path)
        .await
        .map_err(|e| CommonError::String(format!("Failed to read directory {:?}: {:?}", domain_backup_path, e)))?;
    
    let mut backup_dirs = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path.is_dir() && path.file_name().map_or(false, |name| name.to_string_lossy().starts_with("backup_")) {
            backup_dirs.push(path);
        }
    }

    // Sort by name (which is date-based)
    backup_dirs.sort();

    // Keep the last 3
    const KEEP_LAST_N: usize = 3;
    debug!("Keeping last {} of sorted backup_dirs {:?}", KEEP_LAST_N, backup_dirs);
    if backup_dirs.len() > KEEP_LAST_N {
        let to_delete_count = backup_dirs.len() - KEEP_LAST_N;
        for i in 0..to_delete_count {
            if let Err(e) = fs::remove_dir_all(&backup_dirs[i]).await {
                return Err(CommonError::String(format!("Failed to delete old backup directory {:?}: {:?}", backup_dirs[i], e)));
            }
        }
    }

    Ok(())
}

pub async fn overwrite_backup_file_header(file_path: &Path, header: &HeaderFichierArchive) -> Result<(), CommonError> {
    // Open file in read/write mode
    let mut file = File::options().read(true).write(true).open(file_path).await?;

    // From beginning, read version (u16) and header length (u16)
    file.seek(SeekFrom::Start(0)).await?;
    let file_version = file.read_u16_le().await?;
    static FILE_VERSION: u16 = 1;
    if file_version != FILE_VERSION {
        return Err(CommonError::Str("Unsupported backup file version"))
    }
    let header_size = file.read_u16_le().await?;

    // Prepare new header, ensure it does not exceed existing header spacing in file
    let header_str = serde_json::to_string(&header)?;
    let header_updated_size = header_str.len() as u16;
    debug!("preparer_fichier_chiffrage Header taille mise a jour {}, valeur: {}", header_updated_size, header_str);
    if header_size < header_updated_size {
        Err("backup_v2.preparer_fichier_chiffrage Header mis a jour est plus grand que l'espace reserve")?;
    }

    // Fix file header with missing information, keep same version and header size info (bytes 0-3)
    // The unused header portion will be padded with 0s.
    file.seek(SeekFrom::Start(4)).await?;
    file.write_all(header_str.as_bytes()).await?;
    // Truncate by filling in 0s over the remaining original header
    let padding_size = (header_size - header_updated_size) as usize;
    if padding_size > 0 {
        file.write_all(&vec![0u8; padding_size]).await?;
    }
    file.shutdown().await?;

    Ok(())
}

pub async fn produce_final_file(
    chiffrage: &dyn ChiffrageService,
    concatenated_file: &FichierArchiveBackup
) -> Result<FichierArchiveBackup, CommonError> {
    // Apply file promotion. This changes header, calculates digest and renames.
    let mut final_file = promote_backup_file(chiffrage, &concatenated_file, TypeArchive::Final).await?;

    // Create backup domain "final/" dir if not already present
    let backup_dir = match final_file.path_fichier.parent() {
        Some(parent) => parent.to_path_buf(),
        None => return Err(CommonError::Str("Unable to get backup parent path"))
    };
    let final_dir = backup_dir.join("final");
    if let Err(e) = fs::create_dir_all(&final_dir).await {
        return Err(CommonError::String(format!("Failed to create backup directory {:?}: {:?}", final_dir, e)));
    }

    // Move new file to final/ dir.
    let dest = final_dir.join(final_file.path_fichier.file_name().expect("Failed to get file name"));
    if let Err(e) = fs::rename(final_file.path_fichier.as_path(), &dest).await {
        return Err(CommonError::String(format!("Failed to move file {:?} to {:?}: {:?}", final_file.path_fichier, dest, e)));
    }

    // Update file path and return
    final_file.path_fichier = dest;

    Ok(final_file)
}

/// Makes a list of all backup files in order. Includes files from the "final" subfolder.
pub async fn load_backup_file_list(backup_path: &Path, idmg: &str) -> Result<Vec<FichierArchiveBackup>, CommonError> {

    let mut backup_files = process_backup_folder(backup_path, idmg, true).await?;

    // Sort by first transaction date
    backup_files.sort_by(|a, b| {
        a.header.debut_backup
            .partial_cmp(&b.header.debut_backup)
            .expect("header partial_cmp")
    });

    debug!("Loading backup file list: {}", backup_files.len());

    // Check that there is no "overlap" on start dates.
    let mut date_transaction_precedente: DateTime<Utc> = chrono::DateTime::<Utc>::MIN_UTC;
    for fichier in &backup_files {
        if fichier.header.debut_backup < date_transaction_precedente {
            Err(format!("Backup files out of order, an older transaction was found in {:?}", fichier.path_fichier))?
        }
        date_transaction_precedente = fichier.header.fin_backup;
    }

    debug!("organiser_fichiers_backup Liste fichiers tries\n{:?}", backup_files);

    Ok(backup_files)
}

pub async fn process_backup_file(file_path: &Path, idmg: &str) -> Result<FichierArchiveBackup, CommonError> {
    let metadata = file_path.metadata()?;
    let file_len = metadata.len();
    let mut fp = File::open(file_path).await?;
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
        return Err(CommonError::String(format!("File {:?} for wrong system (IDMG: {}) archive version {}", file_path, header.idmg, version)))
    }

    // Extract the partial digest from the file name
    let digest_suffix = get_file_digest_suffix(file_path)?;

    let position_data = (4 + taille_header) as usize;  // 4 bytes (version u16, taille header u16) + header
    Ok(FichierArchiveBackup { path_fichier: file_path.to_owned(), header, position_data, digest_suffix, len: file_len })
}

pub fn get_file_digest_suffix(file_path: &Path) -> Result<String, CommonError> {
    let nom_fichier = match file_path.file_stem().expect("file stem").to_str() {
        Some(s) => s,
        None => return Err(CommonError::Str("Unable to get filename (stem)"))
    };
    let nom_fichier = match nom_fichier.split('.').next() {
        Some(s) => s,
        None => return Err(CommonError::Str("Unable to get filename (stem)"))
    };
    let mut split: Vec<&str> = nom_fichier.split('_').collect();
    let digest_suffix = match split.pop() {
        Some(s) => s.to_owned(),
        None => return Err(CommonError::Str("Unable to get suffix from filename"))
    };
    Ok(digest_suffix)
}

fn process_backup_folder<'a>(
    backup_path: &'a Path,
    idmg: &'a str,
    recurse: bool
) -> BoxFuture<'a, Result<Vec<FichierArchiveBackup>, CommonError>> {
    async move {
        let mgback_ext: OsString = "mgbak".into();
        let mut files = Vec::new();

        let mut paths = read_dir(backup_path).await?;

        loop {
            let entry = match paths.next_entry().await? {
                Some(inner) => inner,
                None => break
            };

            let file_type = entry.file_type().await?;

            if file_type.is_dir() {
                if entry.file_name().to_str() == Some("final") && recurse {
                    // Recurse into final folder, append the final archives to the list
                    let final_archives = process_backup_folder(entry.path().as_path(), idmg, false).await?;
                    files.extend(final_archives);
                } else {
                    // Skip this folder
                }
            } else if file_type.is_file() {
                if entry.path().extension() == Some(&mgback_ext) {
                    files.push(process_backup_file(entry.path().as_path(), idmg).await?);
                } else {
                    // Not a .mgbak file, skip
                }
            } else {
                // Not a type that is processed
            }
        }

        Ok(files)
    }.boxed()
}

/// Returns true if a ready.txt file exists in the backup path.
pub async fn is_system_ready(backup_path: &Path) -> Result<bool, CommonError> {
    const BACKUP_RUNFILE_NAME: &str = "ready.txt";
    let ready_path = backup_path.join(BACKUP_RUNFILE_NAME);
    Ok(ready_path.exists())
}

/// Verifies the file information. Parses the decrypted content in memory to verify integrity when key is provided.
/// Raises an Error if any part fails.
pub async fn verify_backup_file(backup_file: &Path, idmg: &str, key: Option<&DecryptedKey>) -> Result<(), CommonError> {
    debug!("Running full verification of backup file {:?}", backup_file);
    // Verify suffix digest
    let archive_info = process_backup_file(backup_file, idmg).await?;

    // Verify content digest
    check_backup_file_digests(&archive_info).await?;  // Raises error on issue

    if let Some(decipher_key) = key {
        verify_transactions(&archive_info, decipher_key).await?;    // Raises error on issue
    }

    debug!("backup file {:?}: OK", backup_file);
    Ok(())
}

async fn check_backup_file_digests(backup_file: &FichierArchiveBackup) -> Result<(), CommonError> {
    let mut file = File::open(backup_file.path_fichier.as_path()).await?;

    let mut buffer = [0u8; 64*1024];
    let mut file_digester = Hacheur::builder()
        .digester(Code::Blake2b512)
        .base(Base::Base58Btc)
        .build();

    // Read header only, this goes is the "complete file" digest
    file.read_exact(&mut buffer[0..backup_file.position_data]).await?;
    file_digester.update(&buffer[0..backup_file.position_data]);

    // file.seek(SeekFrom::Start(backup_file.position_data as u64)).await?;
    let mut content_digester = Hacheur::builder()
        .digester(Code::Blake2b512)
        .base(Base::Base58Btc)
        .build();
    loop {
        let len_read = file.read(&mut buffer).await?;
        if len_read == 0 {
            break;
        }
        file_digester.update(&buffer[..len_read]);
        content_digester.update(&buffer[..len_read]);
    }

    // Check the complete file digest (suffix in filename)
    let file_digest = file_digester.finalize();
    if ! file_digest.ends_with(backup_file.digest_suffix.as_str()) {
        return Err(CommonError::Str("File suffix digest mismatch"))
    }
    debug!("File suffix digest OK");

    // Check the encrypted content digest
    let new_content_digest = content_digester.finalize();
    match backup_file.header.content_digest.as_ref() {
        Some(content_digest) => {
            if content_digest != &new_content_digest {
                Err(CommonError::Str("Content digest mismatch"))
            } else {
                Ok(())
            }
        },
        None => Ok(())  // Nothing to check
    }
}

async fn verify_transactions(archive_info: &FichierArchiveBackup, key: &DecryptedKey) -> Result<(), CommonError> {
    // Parse all transactions and validate each decrypted entry
    let mut key_value: CleDechiffrageX25519Impl = key.try_into()?;
    key_value.nonce = Some(archive_info.header.nonce.clone());
    key_value.format = archive_info.header.format.as_str().try_into()?;
    let decipher = DecipherMgs4::new(&key_value)?;
    let mut file = File::open(archive_info.path_fichier.as_path()).await?;
    debug!("Processing backup file {:?}, starting at byte position {}", archive_info.path_fichier, archive_info.position_data);
    file.seek(SeekFrom::Start(archive_info.position_data as u64)).await?;

    // Set-up the streaming pipeline for decrypting/decompressing the transactions
    let decryptor = AsyncDecryptionReaderMgs4::new(file, decipher);
    let buf_reader = BufReader::new(decryptor);
    let decompressor = DeflateDecoder::new(buf_reader);
    let mut lines = BufReader::new(decompressor).lines();

    let mut transaction_count = 0;
    let mut first_transaction: DateTime<Utc> = DateTime::<Utc>::MIN_UTC;
    let mut last_transaction: DateTime<Utc> = DateTime::<Utc>::MIN_UTC;

    while let Some(transaction_data) = lines.next_line().await? {
        let mut t: TransactionOwned = match serde_json::from_str(transaction_data.as_str()) {
            Ok(t) => t,
            Err(e) => {
                if transaction_data.len() < 2_000 {
                    error!("Error processing transaction: {}", transaction_data);
                } else {
                    error!("Error processing transaction of len {}", transaction_data.len());
                }
                Err(e)?
            }
        };
        t.verifier_signature()?;    // Cryptographic check of the transaction

        let new_transaction_time = t.processed_date();
        if first_transaction == DateTime::<Utc>::MIN_UTC {
            first_transaction = new_transaction_time.to_owned();
        } else if &first_transaction > new_transaction_time {
            return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to first"))
        }
        if &last_transaction > new_transaction_time {
            return Err(CommonError::Str("Transactions are out of order - current transaction has time prior to previous transaction"))
        }
        last_transaction = new_transaction_time.to_owned();
        transaction_count += 1;

        if transaction_count % 1000 == 0 {
            debug!("Processing transaction {} / {}", transaction_count, archive_info.header.nombre_transactions);
        }
    }

    debug!("Processed {} transactions", transaction_count);

    if archive_info.header.nombre_transactions != transaction_count {
        return Err(CommonError::Str("Transaction count mismatch between header and content"))
    }

    Ok(())
}
