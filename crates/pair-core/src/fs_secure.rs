//! Symlink-safe and permission-checked filesystem helpers for key/policy/grant files.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use thiserror::Error;

/// Maximum bytes read from a local key, grant, invite, or policy file (4 MiB).
const MAX_SECURE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Errors returned by secure local file operations.
#[derive(Debug, Error)]
pub enum SecureFsError {
    /// Target path is a symbolic link, which is rejected to prevent link-following attacks.
    #[error("refusing to access symlink: {path}")]
    SymlinkRejected { path: String },
    /// Target path is not a regular file (e.g. FIFO, device, or directory).
    #[error("refusing to access non-regular file: {path}")]
    NotRegularFile { path: String },
    /// File permissions allow group or world write (or read when `reject_group_world_read` is set).
    #[error("insecure file permissions {mode:#o} on {path}")]
    InsecurePermissions { path: String, mode: u32 },
    /// File exceeded maximum permitted size.
    #[error("file {path} exceeds maximum size of {MAX_SECURE_FILE_BYTES} bytes")]
    FileTooLarge { path: String },
    /// Underlying I/O failure.
    #[error("filesystem error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Reads a local secret file without following symlinks, verifying on the opened file descriptor
/// that it is a regular file with strict owner-only permissions (`mode & 0o077 == 0` on Unix).
pub fn read_secret_file_0600(path: &Path) -> Result<Vec<u8>, SecureFsError> {
    read_verified_bytes(path, true)
}

/// Opens `path` without following symlinks and verifies regular-file type and permissions on the
/// opened file descriptor (`fstat`), closing TOCTOU windows.
///
/// When `reject_group_world_read` is true, any permission bit in `0o077` is rejected (`0600` max).
/// When false, group/world write bits (`0o022`) are rejected (suitable for OS-managed `0644` policy files).
pub(crate) fn read_verified_bytes(
    path: &Path,
    reject_group_world_read: bool,
) -> Result<Vec<u8>, SecureFsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Open directly with O_NOFOLLOW | O_NONBLOCK so symlinks fail atomically with ELOOP
        // and a malicious FIFO cannot hang the caller before fstat rejects non-regular files.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| map_nofollow_err(path, source))?;

        let meta = file.metadata().map_err(|source| SecureFsError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if !meta.file_type().is_file() {
            return Err(SecureFsError::NotRegularFile {
                path: path.display().to_string(),
            });
        }

        let mode = meta.permissions().mode() & 0o777;
        let forbidden_mask = if reject_group_world_read {
            0o077
        } else {
            0o022
        };
        if (mode & forbidden_mask) != 0 {
            return Err(SecureFsError::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }

        read_bounded_file(path, file, meta.len())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let _ = reject_group_world_read;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|source| SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })?;
        let meta = file.metadata().map_err(|source| SecureFsError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(SecureFsError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(SecureFsError::NotRegularFile {
                path: path.display().to_string(),
            });
        }
        read_bounded_file(path, file, meta.len())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = reject_group_world_read;
        let meta = fs::symlink_metadata(path).map_err(|source| SecureFsError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(SecureFsError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(SecureFsError::NotRegularFile {
                path: path.display().to_string(),
            });
        }
        let file =
            OpenOptions::new()
                .read(true)
                .open(path)
                .map_err(|source| SecureFsError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
        read_bounded_file(path, file, meta.len())
    }
}

fn read_bounded_file(path: &Path, file: fs::File, meta_len: u64) -> Result<Vec<u8>, SecureFsError> {
    if meta_len > MAX_SECURE_FILE_BYTES {
        return Err(SecureFsError::FileTooLarge {
            path: path.display().to_string(),
        });
    }
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_SECURE_FILE_BYTES + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|source| SecureFsError::Io {
            path: path.display().to_string(),
            source,
        })?;
    if (buf.len() as u64) > MAX_SECURE_FILE_BYTES {
        return Err(SecureFsError::FileTooLarge {
            path: path.display().to_string(),
        });
    }
    Ok(buf)
}

/// Atomically writes `contents` to `path` with `0600` permissions on Unix, rejecting symlinks.
pub fn write_secret_file_0600(path: &Path, contents: &[u8]) -> Result<(), SecureFsError> {
    write_atomic_0600(path, contents)
}

/// Atomically writes `contents` to `path` with `0600` permissions, rejecting symlinks.
pub(crate) fn write_atomic_0600(path: &Path, contents: &[u8]) -> Result<(), SecureFsError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SecureFsError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent).map_err(|source| SecureFsError::Io {
            path: parent.display().to_string(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
                SecureFsError::Io {
                    path: parent.display().to_string(),
                    source,
                }
            })?;
        }
    }

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|err| SecureFsError::Io {
        path: path.display().to_string(),
        source: std::io::Error::other(err.to_string()),
    })?;
    let suffix_hex = data_encoding::HEXLOWER.encode(&suffix);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix_hex}"));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&tmp_path)
        .map_err(|source| SecureFsError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(source) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SecureFsError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
    }

    if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SecureFsError::Io {
            path: tmp_path.display().to_string(),
            source,
        });
    }
    drop(file);

    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SecureFsError::Io {
            path: path.display().to_string(),
            source,
        });
    }

    Ok(())
}

#[cfg(unix)]
fn map_nofollow_err(path: &Path, source: std::io::Error) -> SecureFsError {
    if source.raw_os_error() == Some(libc::ELOOP) {
        SecureFsError::SymlinkRejected {
            path: path.display().to_string(),
        }
    } else {
        SecureFsError::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
