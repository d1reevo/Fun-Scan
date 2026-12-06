use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_webview2_loader_dll(arch: &str) -> Option<PathBuf> {
    let mut roots = Vec::new();
    if let Some(cargo_home) = env::var_os("CARGO_HOME") {
        roots.push(PathBuf::from(cargo_home).join("registry").join("src"));
    }
    if let Some(profile) = env::var_os("USERPROFILE") {
        roots.push(
            PathBuf::from(profile)
                .join(".cargo")
                .join("registry")
                .join("src"),
        );
    }
    for root in roots {
        let Ok(registries) = fs::read_dir(&root) else {
            continue;
        };
        for reg in registries.filter_map(|e| e.ok()) {
            let Ok(crates) = fs::read_dir(reg.path()) else {
                continue;
            };
            let mut candidates: Vec<PathBuf> = crates
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .map(|n| n.starts_with("webview2-com-sys-"))
                        .unwrap_or(false)
                })
                .map(|e| e.path().join(arch).join("WebView2Loader.dll"))
                .filter(|p| p.is_file())
                .collect();
            candidates.sort();
            if let Some(found) = candidates.pop() {
                return Some(found);
            }
        }
    }
    None
}

fn find_mingw_gcc() -> PathBuf {
    for candidate in [
        r"C:\msys64\mingw64\bin\x86_64-w64-mingw32-gcc.exe",
        r"C:\msys64\mingw64\bin\gcc.exe",
        r"C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe",
        r"C:\mingw64\bin\gcc.exe",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            if dir.ends_with("self-contained") {
                continue;
            }
            for exe in ["x86_64-w64-mingw32-gcc.exe", "gcc.exe"] {
                let candidate = dir.join(exe);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("x86_64-w64-mingw32-gcc")
}

fn setup_gnu_standalone_webview2() {
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x64",
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => return,
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let src_dll = find_webview2_loader_dll(arch)
        .expect("WebView2Loader.dll not found in cargo registry for webview2-com-sys");
    let dst_dll = out_dir.join("WebView2Loader.dll");
    fs::copy(&src_dll, &dst_dll).expect("failed to copy WebView2Loader.dll to OUT_DIR");
    println!("cargo:rustc-env=FUNSCAN_WV2_DLL_PATH={}", dst_dll.display());

    // Satisfy `-lWebView2Loader.dll` with an empty static archive so no IAT DLL import is emitted.
    let empty_ar = b"!<arch>\n";
    let _ = fs::write(out_dir.join("libWebView2Loader.dll.a"), empty_ar);
    let _ = fs::write(out_dir.join("WebView2Loader.dll.lib"), empty_ar);
    println!("cargo:rustc-link-search=native={}", out_dir.display());

    // Compile the 5 WebView2Loader forwarding symbols + __imp_ pointers into an object file.
    let shim_c = out_dir.join("wv2_shim.c");
    let shim_o = out_dir.join("wv2_shim.o");
    let c_source = r#"
#include <stdint.h>

extern void* funscan_wv2_proc(const char* name);

typedef int32_t (__attribute__((ms_abi)) *fn_cmp)(const uint16_t*, const uint16_t*, int32_t*);
typedef int32_t (__attribute__((ms_abi)) *fn_create1)(void*);
typedef int32_t (__attribute__((ms_abi)) *fn_create4)(const uint16_t*, const uint16_t*, void*, void*);
typedef int32_t (__attribute__((ms_abi)) *fn_ver2)(const uint16_t*, uint16_t**);
typedef int32_t (__attribute__((ms_abi)) *fn_ver3)(const uint16_t*, void*, uint16_t**);

int32_t __attribute__((ms_abi)) CompareBrowserVersions(const uint16_t* v1, const uint16_t* v2, int32_t* res) {
    fn_cmp p = (fn_cmp)funscan_wv2_proc("CompareBrowserVersions");
    return p ? p(v1, v2, res) : (int32_t)0x80004005u;
}

int32_t __attribute__((ms_abi)) CreateCoreWebView2Environment(void* handler) {
    fn_create1 p = (fn_create1)funscan_wv2_proc("CreateCoreWebView2Environment");
    return p ? p(handler) : (int32_t)0x80004005u;
}

int32_t __attribute__((ms_abi)) CreateCoreWebView2EnvironmentWithOptions(const uint16_t* folder, const uint16_t* user_data, void* opts, void* handler) {
    fn_create4 p = (fn_create4)funscan_wv2_proc("CreateCoreWebView2EnvironmentWithOptions");
    return p ? p(folder, user_data, opts, handler) : (int32_t)0x80004005u;
}

int32_t __attribute__((ms_abi)) GetAvailableCoreWebView2BrowserVersionString(const uint16_t* folder, uint16_t** version) {
    fn_ver2 p = (fn_ver2)funscan_wv2_proc("GetAvailableCoreWebView2BrowserVersionString");
    return p ? p(folder, version) : (int32_t)0x80004005u;
}

int32_t __attribute__((ms_abi)) GetAvailableCoreWebView2BrowserVersionStringWithOptions(const uint16_t* folder, void* opts, uint16_t** version) {
    fn_ver3 p = (fn_ver3)funscan_wv2_proc("GetAvailableCoreWebView2BrowserVersionStringWithOptions");
    return p ? p(folder, opts, version) : (int32_t)0x80004005u;
}

const void* __imp_CompareBrowserVersions = (const void*)&CompareBrowserVersions;
const void* __imp_CreateCoreWebView2Environment = (const void*)&CreateCoreWebView2Environment;
const void* __imp_CreateCoreWebView2EnvironmentWithOptions = (const void*)&CreateCoreWebView2EnvironmentWithOptions;
const void* __imp_GetAvailableCoreWebView2BrowserVersionString = (const void*)&GetAvailableCoreWebView2BrowserVersionString;
const void* __imp_GetAvailableCoreWebView2BrowserVersionStringWithOptions = (const void*)&GetAvailableCoreWebView2BrowserVersionStringWithOptions;
"#;
    fs::write(&shim_c, c_source).expect("failed to write wv2_shim.c");

    let gcc = find_mingw_gcc();
    let mut cmd = Command::new(&gcc);
    cmd.args([
        "-O2",
        "-c",
        shim_c.to_str().unwrap(),
        "-o",
        shim_o.to_str().unwrap(),
    ]);
    if let Some(gcc_dir) = gcc.parent() {
        let existing = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![gcc_dir.to_path_buf()];
        paths.extend(env::split_paths(&existing));
        if let Ok(joined) = env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
    }
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", gcc.display()));
    assert!(status.success(), "mingw gcc failed compiling wv2_shim.c");

    println!("cargo:rustc-link-arg={}", shim_o.display());
    println!("cargo:rerun-if-changed={}", Path::new("build.rs").display());
}

fn ensure_mingw_bin_first_for_build_tools() {
    let mingw_bin = Path::new(r"C:\msys64\mingw64\bin");
    if !mingw_bin.is_dir() {
        return;
    }
    let existing = env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![mingw_bin.to_path_buf()];
    paths.extend(env::split_paths(&existing).filter(|p| p != mingw_bin));
    if let Ok(joined) = env::join_paths(paths) {
        env::set_var("PATH", joined);
    }
}

fn main() {
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
        && env::var("CARGO_CFG_WINDOWS").is_ok()
    {
        ensure_mingw_bin_first_for_build_tools();
        setup_gnu_standalone_webview2();
    }
    tauri_build::build();
}
