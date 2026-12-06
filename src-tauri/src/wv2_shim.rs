use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::GetCurrentThreadId;

static WV2_DLL_BYTES: &[u8] = include_bytes!(env!("FUNSCAN_WV2_DLL_PATH"));
const WV2_DLL_HASH: u64 = fnv1a_64(WV2_DLL_BYTES);

static WV2_MODULE: AtomicUsize = AtomicUsize::new(0);
static WV2_INIT_LOCK: Mutex<()> = Mutex::new(());

const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0usize;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3u64);
        i += 1;
    }
    hash
}

fn versioned_dll_filename() -> String {
    format!(
        "WebView2Loader_{}_{:016x}.dll",
        WV2_DLL_BYTES.len(),
        WV2_DLL_HASH
    )
}

fn ordered_cache_dirs(
    elevated: bool,
    local_appdata: Option<PathBuf>,
    temp_dir: PathBuf,
) -> Vec<PathBuf> {
    let temp_wv2 = temp_dir.join("FunScan").join("wv2");
    let local_wv2 = local_appdata.map(|p| p.join("FunScan").join("wv2"));

    let mut dirs = Vec::with_capacity(2);
    if elevated {
        dirs.push(temp_wv2);
        if let Some(local) = local_wv2 {
            dirs.push(local);
        }
    } else {
        if let Some(local) = local_wv2 {
            dirs.push(local);
        }
        dirs.push(temp_wv2);
    }
    dirs
}

fn file_matches_embedded(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != WV2_DLL_BYTES.len() as u64 {
        return false;
    }
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes.len() == WV2_DLL_BYTES.len() && fnv1a_64(&bytes) == WV2_DLL_HASH
}

fn load_library_path(path: &Path) -> Result<usize, String> {
    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let hmod: HMODULE = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| format!("LoadLibraryW({}) failed: {e}", path.display()))?;
    if hmod.is_invalid() || hmod.0.is_null() {
        Err(format!(
            "LoadLibraryW({}) returned null handle",
            path.display()
        ))
    } else {
        Ok(hmod.0 as usize)
    }
}

fn ensure_webview2_module() -> usize {
    let cached = WV2_MODULE.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }

    let _guard = WV2_INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cached = WV2_MODULE.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }

    // 1. Check next-to-exe WebView2Loader.dll ONLY if size and FNV-1a hash match embedded bytes.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_dll = dir.join("WebView2Loader.dll");
            if file_matches_embedded(&exe_dll) {
                match load_library_path(&exe_dll) {
                    Ok(handle) => {
                        WV2_MODULE.store(handle, Ordering::Release);
                        return handle;
                    }
                    Err(err) => crate::log_diagnostic(&format!("wv2_shim: {err}")),
                }
            }
        }
    }

    // 2. Check or atomically extract versioned DLL in integrity-appropriate cache directories.
    let elevated = crate::elevation::is_elevated();
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let cache_dirs = ordered_cache_dirs(elevated, local_appdata, std::env::temp_dir());
    let dll_name = versioned_dll_filename();
    let pid = std::process::id();
    let tid = unsafe { GetCurrentThreadId() };

    for dir in cache_dirs {
        let dest = dir.join(&dll_name);
        if file_matches_embedded(&dest) {
            match load_library_path(&dest) {
                Ok(handle) => {
                    WV2_MODULE.store(handle, Ordering::Release);
                    return handle;
                }
                Err(err) => {
                    crate::log_diagnostic(&format!("wv2_shim: cached load failed: {err}"));
                    continue;
                }
            }
        }

        if let Err(err) = fs::create_dir_all(&dir) {
            crate::log_diagnostic(&format!(
                "wv2_shim: failed to create dir {}: {err}",
                dir.display()
            ));
            continue;
        }

        let tmp = dir.join(format!("WebView2Loader_tmp_{pid}_{tid}.dll"));
        if let Err(err) = fs::write(&tmp, WV2_DLL_BYTES) {
            crate::log_diagnostic(&format!(
                "wv2_shim: failed to write temp DLL {}: {err}",
                tmp.display()
            ));
            let _ = fs::remove_file(&tmp);
            continue;
        }

        if let Err(rename_err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            let existing_ok = fs::metadata(&dest)
                .map(|m| m.is_file() && m.len() == WV2_DLL_BYTES.len() as u64)
                .unwrap_or(false);
            if !existing_ok {
                crate::log_diagnostic(&format!(
                    "wv2_shim: rename {} -> {} failed: {rename_err}",
                    tmp.display(),
                    dest.display()
                ));
                continue;
            }
        }

        match load_library_path(&dest) {
            Ok(handle) => {
                WV2_MODULE.store(handle, Ordering::Release);
                return handle;
            }
            Err(err) => crate::log_diagnostic(&format!("wv2_shim: {err}")),
        }
    }

    crate::log_diagnostic("wv2_shim: exhausted all WebView2Loader.dll load candidates");
    0
}

#[no_mangle]
pub unsafe extern "C" fn funscan_wv2_proc(name: *const core::ffi::c_char) -> *const core::ffi::c_void {
    if name.is_null() {
        return core::ptr::null();
    }
    let handle = ensure_webview2_module();
    if handle == 0 {
        return core::ptr::null();
    }
    let hmod = HMODULE(handle as *mut core::ffi::c_void);
    match unsafe { GetProcAddress(hmod, PCSTR(name as *const u8)) } {
        Some(proc_fn) => proc_fn as *const core::ffi::c_void,
        None => core::ptr::null(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_matches_standard_test_vectors() {
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn versioned_filename_contains_len_and_16hex_hash() {
        let name = versioned_dll_filename();
        assert!(name.starts_with(&format!("WebView2Loader_{}_", WV2_DLL_BYTES.len())));
        assert!(name.ends_with(".dll"));
        let hex_part = name
            .strip_prefix(&format!("WebView2Loader_{}_", WV2_DLL_BYTES.len()))
            .and_then(|s| s.strip_suffix(".dll"))
            .unwrap();
        assert_eq!(hex_part.len(), 16);
        assert!(hex_part.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn cache_dir_ordering_respects_elevation() {
        let local = Some(PathBuf::from(r"C:\Users\Test\AppData\Local"));
        let temp = PathBuf::from(r"C:\Users\Test\AppData\Local\Temp");

        let admin_dirs = ordered_cache_dirs(true, local.clone(), temp.clone());
        assert_eq!(admin_dirs[0], temp.join("FunScan").join("wv2"));
        assert_eq!(admin_dirs[1], local.as_ref().unwrap().join("FunScan").join("wv2"));

        let user_dirs = ordered_cache_dirs(false, local.clone(), temp.clone());
        assert_eq!(user_dirs[0], local.unwrap().join("FunScan").join("wv2"));
        assert_eq!(user_dirs[1], temp.join("FunScan").join("wv2"));
    }
}
