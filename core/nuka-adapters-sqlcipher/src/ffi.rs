//! Isolated FFI boundary for SQLite process-wide settings and static `sqlite-vec` registration.
//! This is the ONLY module in `nuka-adapters-sqlcipher` permitted to use `unsafe`.

use crate::error::StorageError;

/// Process-wide SQLite soft heap limit: 96 MiB (`100_663_296` bytes).
pub const SOFT_HEAP_LIMIT_BYTES: i64 = 96 * 1024 * 1024;

#[cfg(feature = "sqlite-vec")]
static SQLITE_VEC_INIT_RESULT: std::sync::OnceLock<Result<(), i32>> = std::sync::OnceLock::new();

/// Registers `sqlite-vec` (`sqlite3_vec_init`) statically via `sqlite3_auto_extension` once per process.
#[allow(unsafe_code)]
pub fn register_sqlite_vec_extension() -> Result<(), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    {
        let res = SQLITE_VEC_INIT_RESULT.get_or_init(|| {
            // SAFETY: `sqlite_vec::sqlite3_vec_init` is the statically linked C entry point
            // matching SQLite's `sqlite3_auto_extension` callback ABI. Transmuting a function
            // pointer with matching C calling convention to `Option<unsafe extern "C" fn(...)>`
            // is sound, and `OnceLock` guarantees registration executes exactly once.
            let rc = unsafe {
                type AutoExtFn = unsafe extern "C" fn(
                    *mut rusqlite::ffi::sqlite3,
                    *mut *mut std::os::raw::c_char,
                    *const rusqlite::ffi::sqlite3_api_routines,
                ) -> std::os::raw::c_int;
                let init_fn: AutoExtFn = std::mem::transmute::<*const (), AutoExtFn>(
                    sqlite_vec::sqlite3_vec_init as *const (),
                );
                rusqlite::ffi::sqlite3_auto_extension(Some(init_fn))
            };
            if rc == rusqlite::ffi::SQLITE_OK {
                Ok(())
            } else {
                Err(rc)
            }
        });
        match *res {
            Ok(()) => Ok(()),
            Err(rc) => Err(StorageError::Sqlite(format!(
                "sqlite3_auto_extension(sqlite3_vec_init) failed with code {rc}"
            ))),
        }
    }
    #[cfg(not(feature = "sqlite-vec"))]
    {
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
}

/// Ensures `vec0` is registered both globally (for future connections via `sqlite3_auto_extension`)
/// and on an already-open `conn` (which SQLite would otherwise have opened prior to registration).
#[allow(unsafe_code)]
pub fn ensure_sqlite_vec_on_conn(conn: &rusqlite::Connection) -> Result<(), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    {
        register_sqlite_vec_extension()?;
        let loaded: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_module_list WHERE name = 'vec0');",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if loaded {
            return Ok(());
        }
        // SAFETY: `conn.handle()` returns a valid live `sqlite3*` owned by `conn`.
        // `sqlite_vec::sqlite3_vec_init` is compiled with `SQLITE_CORE` for static linkage
        // and registers the `vec0` module and scalar functions without requiring `pApi`.
        let rc = unsafe {
            type InitFn = unsafe extern "C" fn(
                *mut rusqlite::ffi::sqlite3,
                *mut *mut std::os::raw::c_char,
                *const rusqlite::ffi::sqlite3_api_routines,
            ) -> std::os::raw::c_int;
            let init_fn: InitFn =
                std::mem::transmute::<*const (), InitFn>(sqlite_vec::sqlite3_vec_init as *const ());
            let mut err_msg: *mut std::os::raw::c_char = std::ptr::null_mut();
            let code = init_fn(conn.handle(), &mut err_msg, std::ptr::null());
            if !err_msg.is_null() {
                rusqlite::ffi::sqlite3_free(err_msg.cast::<std::os::raw::c_void>());
            }
            code
        };
        if rc == rusqlite::ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(StorageError::Sqlite(format!(
                "sqlite3_vec_init on existing connection failed with code {rc}"
            )))
        }
    }
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = conn;
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
}

/// Applies `sqlite3_soft_heap_limit64(96 MiB)` and returns the previous limit in bytes.
#[allow(unsafe_code)]
pub fn enforce_soft_heap_limit_96_mib() -> i64 {
    // SAFETY: `sqlite3_soft_heap_limit64` is thread-safe and accepts any non-negative byte limit.
    unsafe { rusqlite::ffi::sqlite3_soft_heap_limit64(SOFT_HEAP_LIMIT_BYTES) }
}

/// Queries the current SQLite soft heap limit without modifying it.
#[allow(unsafe_code)]
pub fn current_soft_heap_limit() -> i64 {
    // SAFETY: Passing a negative value to `sqlite3_soft_heap_limit64` reads the current limit
    // without modifying process state.
    unsafe { rusqlite::ffi::sqlite3_soft_heap_limit64(-1) }
}

/// Queries available unprivileged filesystem bytes for `path` via `libc::statvfs`.
/// Walks up to the nearest existing parent directory if `path` does not yet exist.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn statvfs_free_bytes(path: &std::path::Path) -> Result<u64, StorageError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut target = path;
    while !target.exists() {
        match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => target = parent,
            _ => {
                target = std::path::Path::new(".");
                break;
            }
        }
    }

    let c_path = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| StorageError::InvalidArgument("path contains interior NUL byte".to_owned()))?;
    let mut stat: std::mem::MaybeUninit<libc::statvfs> = std::mem::MaybeUninit::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a properly aligned writable
    // `libc::statvfs` output buffer. On return code 0, the kernel has initialized `stat`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(StorageError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: `rc == 0` guarantees `stat` was initialized by `statvfs`.
    let st = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let blocks = st.f_bavail as u64;
    #[allow(clippy::unnecessary_cast)]
    let frsize = st.f_frsize as u64;
    Ok(blocks.saturating_mul(frsize))
}

#[cfg(not(unix))]
pub fn statvfs_free_bytes(_path: &std::path::Path) -> Result<u64, StorageError> {
    Err(StorageError::UnsupportedFeature("statvfs"))
}
