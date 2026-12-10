//! Dynamic Windows 11 Cloud Files API (`cfapi.dll`) + Explorer Sidebar Namespace registration.
//!
//! Operates 100% in user space (`%LOCALAPPDATA%` + `HKCU`), requiring zero UAC Administrator
//! elevation and zero third-party kernel drivers — fully compliant with Microsoft Store MSIX rules.

#![allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, transmute};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use gbridge_proto::v1;
use gbridge_vfs::VfsEngine;

use crate::abi::{
    CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA,
    CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CF_CALLBACK_TYPE_NONE,
    CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION, CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
    CF_OPERATION_TYPE_TRANSFER_DATA, CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
    CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC, CF_PROVIDER_CLSID_STR, CF_PROVIDER_GUID,
    CF_REGISTER_FLAG_MARK_IN_SYNC_ON_ROOT, CF_REGISTER_FLAG_UPDATE, CfCallbackFetchDataParams,
    CfCallbackInfo, CfCallbackRegistration, CfConnectionKey, CfOpTransferData,
    CfOpTransferPlaceholders, CfOperationInfo, CfOperationParametersTransferData,
    CfOperationParametersTransferPlaceholders, CfPlaceholderCreateInfo, CfSyncPolicies,
    CfSyncRegistration, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    SHELL_FOLDER_TARGET_CLSID, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
    extract_file_from_icon_resource, file_entry_to_cf_metadata, format_desktop_ini_contents,
    local_to_virtual_path, plan_aligned_hydration_ranges, resolve_cfapi_app_icon_resource,
    to_wide_null,
};
use crate::{CfApiError, CfApiMountConfig};

type HModule = *mut c_void;
type FarProc = *const c_void;
type HResult = i32;
type HKey = *mut c_void;

const HKEY_CURRENT_USER: HKey = 0x8000_0001usize as HKey;
const KEY_WRITE: u32 = 0x20006;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
const SHCNE_UPDATEITEM: i32 = 0x0000_2000;
const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
const SHCNF_IDLIST: u32 = 0x0000;
const SHCNF_PATHW: u32 = 0x0005;

// Windows Cloud Filter reparse / dehydration attributes (never open these during local writeback scan!)
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
const FILE_ATTRIBUTE_UNPINNED: u32 = 0x0010_0000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

unsafe extern "system" {
    #[link_name = "LoadLibraryW"]
    fn load_library_w(file_name: *const u16) -> HModule;
    #[link_name = "GetProcAddress"]
    fn get_proc_address(module: HModule, proc_name: *const u8) -> FarProc;
    #[link_name = "FreeLibrary"]
    fn free_library(module: HModule) -> i32;
    #[link_name = "GetFileAttributesW"]
    fn get_file_attributes_w(file_name: *const u16) -> u32;
    #[link_name = "SetFileAttributesW"]
    fn set_file_attributes_w(file_name: *const u16, file_attributes: u32) -> i32;
}

type FnCfRegisterSyncRoot = unsafe extern "system" fn(
    sync_root_path: *const u16,
    registration: *const CfSyncRegistration,
    policies: *const CfSyncPolicies,
    register_flags: u32,
) -> HResult;

type FnCfUnregisterSyncRoot = unsafe extern "system" fn(sync_root_path: *const u16) -> HResult;

type FnCfConnectSyncRoot = unsafe extern "system" fn(
    sync_root_path: *const u16,
    callback_table: *const CfCallbackRegistration,
    callback_context: *const c_void,
    connect_flags: u32,
    connection_key: *mut CfConnectionKey,
) -> HResult;

type FnCfDisconnectSyncRoot = unsafe extern "system" fn(connection_key: CfConnectionKey) -> HResult;

type FnCfExecute =
    unsafe extern "system" fn(op_info: *const CfOperationInfo, op_params: *mut c_void) -> HResult;

type FnRegCreateKeyExW = unsafe extern "system" fn(
    hkey: HKey,
    sub_key: *const u16,
    reserved: u32,
    class: *const u16,
    options: u32,
    sam_desired: u32,
    security_attrs: *const c_void,
    result: *mut HKey,
    disposition: *mut u32,
) -> i32;

type FnRegSetValueExW = unsafe extern "system" fn(
    hkey: HKey,
    value_name: *const u16,
    reserved: u32,
    dw_type: u32,
    data: *const u8,
    cb_data: u32,
) -> i32;

type FnRegDeleteTreeW = unsafe extern "system" fn(hkey: HKey, sub_key: *const u16) -> i32;
type FnRegDeleteValueW = unsafe extern "system" fn(hkey: HKey, value_name: *const u16) -> i32;
type FnRegCloseKey = unsafe extern "system" fn(hkey: HKey) -> i32;

type FnSHChangeNotify = unsafe extern "system" fn(
    event_id: i32,
    flags: u32,
    item1: *const c_void,
    item2: *const c_void,
);

struct CfApiDll {
    module: HModule,
    register_sync_root: FnCfRegisterSyncRoot,
    unregister_sync_root: FnCfUnregisterSyncRoot,
    connect_sync_root: FnCfConnectSyncRoot,
    disconnect_sync_root: FnCfDisconnectSyncRoot,
    execute: FnCfExecute,
}

unsafe impl Send for CfApiDll {}
unsafe impl Sync for CfApiDll {}

impl CfApiDll {
    fn shared() -> Result<Arc<Self>, CfApiError> {
        static CACHED_CFAPI: std::sync::OnceLock<Option<Arc<CfApiDll>>> =
            std::sync::OnceLock::new();
        CACHED_CFAPI
            .get_or_init(|| Self::load_fresh().ok().map(Arc::new))
            .clone()
            .ok_or(CfApiError::PlatformUnavailable)
    }

    fn load_fresh() -> Result<Self, CfApiError> {
        let wide = to_wide_null("cfapi.dll");
        let module = unsafe { load_library_w(wide.as_ptr()) };
        if module.is_null() {
            return Err(CfApiError::PlatformUnavailable);
        }
        unsafe {
            let load_sym = |name: &'static std::ffi::CStr| -> Result<FarProc, CfApiError> {
                let p = get_proc_address(module, name.as_ptr().cast::<u8>());
                if p.is_null() {
                    Err(CfApiError::SymbolMissing(
                        name.to_string_lossy().into_owned(),
                    ))
                } else {
                    Ok(p)
                }
            };
            let res = (|| {
                Ok(Self {
                    module,
                    register_sync_root: transmute::<FarProc, FnCfRegisterSyncRoot>(load_sym(
                        c"CfRegisterSyncRoot",
                    )?),
                    unregister_sync_root: transmute::<FarProc, FnCfUnregisterSyncRoot>(load_sym(
                        c"CfUnregisterSyncRoot",
                    )?),
                    connect_sync_root: transmute::<FarProc, FnCfConnectSyncRoot>(load_sym(
                        c"CfConnectSyncRoot",
                    )?),
                    disconnect_sync_root: transmute::<FarProc, FnCfDisconnectSyncRoot>(load_sym(
                        c"CfDisconnectSyncRoot",
                    )?),
                    execute: transmute::<FarProc, FnCfExecute>(load_sym(c"CfExecute")?),
                })
            })();
            if res.is_err() {
                let _ = free_library(module);
            }
            res
        }
    }
}

impl Drop for CfApiDll {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                let _ = free_library(self.module);
            }
        }
    }
}

pub fn probe_cfapi_dll() -> bool {
    CfApiDll::shared().is_ok()
}

static CF_CALLBACK_TABLE: [CfCallbackRegistration; 4] = [
    CfCallbackRegistration {
        callback_type: CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
        callback: Some(cb_fetch_placeholders),
    },
    CfCallbackRegistration {
        callback_type: CF_CALLBACK_TYPE_FETCH_DATA,
        callback: Some(cb_fetch_data),
    },
    CfCallbackRegistration {
        callback_type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
        callback: Some(cb_cancel_fetch_data),
    },
    CfCallbackRegistration {
        callback_type: CF_CALLBACK_TYPE_NONE,
        callback: None,
    },
];

struct CfRuntimeContext {
    api: Arc<CfApiDll>,
    engine: Arc<VfsEngine>,
    hydrated_ledger: std::sync::Mutex<HashMap<String, (u64, u64)>>,
}

/// Active Windows 11 Cloud Files Sync Root & Explorer Sidebar Navigation entry.
pub struct MountedCfApi {
    sync_root: PathBuf,
    api: Option<Arc<CfApiDll>>,
    conn_key: Option<CfConnectionKey>,
    ctx_ptr: usize,
    alive: Arc<AtomicBool>,
    watcher_join: Option<std::thread::JoinHandle<()>>,
}

impl MountedCfApi {
    /// Register and connect the Windows 11 Cloud Files Sync Root and pin it to File Explorer.
    ///
    /// # Errors
    /// Returns [`CfApiError::Io`] if the local `%LOCALAPPDATA%` directory cannot be created.
    pub fn mount(engine: &Arc<VfsEngine>, cfg: &CfApiMountConfig) -> Result<Self, CfApiError> {
        fs::create_dir_all(&cfg.sync_root_dir)
            .map_err(|e| CfApiError::Io(format!("failed to create sync root dir: {e}")))?;

        let local_app_data = std::env::var_os("LOCALAPPDATA");
        let current_exe = std::env::current_exe().ok();
        let (icon_reg, icon_file) = resolve_cfapi_app_icon_resource(
            cfg.icon_resource.as_deref(),
            local_app_data.as_deref().map(Path::new),
            current_exe.as_deref(),
        );
        register_explorer_sidebar_pin(&cfg.volume_label, &cfg.sync_root_dir, &icon_reg);
        if let Some(ref icon_path) = icon_file {
            write_sync_root_desktop_ini(&cfg.sync_root_dir, icon_path, &cfg.volume_label);
        }

        let alive = Arc::new(AtomicBool::new(true));
        let mut mounted = Self {
            sync_root: cfg.sync_root_dir.clone(),
            api: None,
            conn_key: None,
            ctx_ptr: 0,
            alive: Arc::clone(&alive),
            watcher_join: None,
        };

        if let Ok(api) = CfApiDll::shared() {
            let root_wide = to_wide_null(&cfg.sync_root_dir.to_string_lossy());
            let provider_name = to_wide_null(&cfg.volume_label);
            let provider_ver = to_wide_null("3.0.1");
            let sync_root_id = b"gbridge-sync-root-v3";
            let root_file_id = b"/";

            let reg = CfSyncRegistration {
                struct_size: size_of::<CfSyncRegistration>() as u32,
                provider_name: provider_name.as_ptr(),
                provider_version: provider_ver.as_ptr(),
                sync_root_identity: sync_root_id.as_ptr().cast::<c_void>(),
                sync_root_identity_length: sync_root_id.len() as u32,
                file_identity: root_file_id.as_ptr().cast::<c_void>(),
                file_identity_length: root_file_id.len() as u32,
                provider_id: CF_PROVIDER_GUID,
            };
            let policies = CfSyncPolicies::for_gbridge();
            let reg_hr = unsafe {
                (api.register_sync_root)(
                    root_wide.as_ptr(),
                    &raw const reg,
                    &raw const policies,
                    CF_REGISTER_FLAG_UPDATE | CF_REGISTER_FLAG_MARK_IN_SYNC_ON_ROOT,
                )
            };

            if reg_hr >= 0 {
                let boxed_ctx = Box::new(CfRuntimeContext {
                    api: Arc::clone(&api),
                    engine: Arc::clone(engine),
                    hydrated_ledger: std::sync::Mutex::new(HashMap::new()),
                });
                let raw_ctx = Box::into_raw(boxed_ctx);

                let mut conn_key = CfConnectionKey::default();
                let conn_hr = unsafe {
                    (api.connect_sync_root)(
                        root_wide.as_ptr(),
                        CF_CALLBACK_TABLE.as_ptr(),
                        raw_ctx.cast::<c_void>(),
                        CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH
                            | CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
                        &raw mut conn_key,
                    )
                };

                if conn_hr >= 0 {
                    mounted.api = Some(api);
                    mounted.conn_key = Some(conn_key);
                    mounted.ctx_ptr = raw_ctx as usize;
                } else {
                    unsafe {
                        let _ = Box::from_raw(raw_ctx);
                    }
                }
            }
        }

        // Background OS thread (never a Tokio async thread, so `*_blocking` VFS calls are 100% safe):
        // 1. Seeds top-level folders if running on a stripped Windows VM where `cldflt.sys` is absent.
        // 2. Periodically syncs newly dropped or user-edited files back to the Pixel.
        let need_fallback_seed = mounted.conn_key.is_none();
        let root_for_watch = cfg.sync_root_dir.clone();
        let eng_for_watch = Arc::clone(engine);
        let ctx_addr = mounted.ctx_ptr;
        mounted.watcher_join = Some(std::thread::spawn(move || {
            if need_fallback_seed && let Ok(entries) = eng_for_watch.read_dir_blocking("/") {
                for entry in entries {
                    if entry.kind == v1::FileKind::Directory as i32 && !entry.name.is_empty() {
                        let _ = fs::create_dir_all(root_for_watch.join(&entry.name));
                    }
                }
            }
            let mut local_ledger: HashMap<String, (u64, u64)> = HashMap::new();
            while alive.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(2400));
                if !alive.load(Ordering::Relaxed) {
                    break;
                }
                sync_local_mutations_to_phone(
                    &root_for_watch,
                    &root_for_watch,
                    &eng_for_watch,
                    ctx_addr,
                    &mut local_ledger,
                    0,
                );
            }
        }));

        notify_explorer_shell(&cfg.sync_root_dir);
        Ok(mounted)
    }

    #[must_use]
    pub fn sync_root_path(&self) -> &Path {
        &self.sync_root
    }

    pub fn unmount(mut self) {
        self.teardown();
    }

    fn teardown(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        if let Some(handle) = self.watcher_join.take() {
            let _ = handle.join();
        }
        if let (Some(api), Some(key)) = (&self.api, self.conn_key.take()) {
            unsafe {
                let _ = (api.disconnect_sync_root)(key);
                let root_wide = to_wide_null(&self.sync_root.to_string_lossy());
                let _ = (api.unregister_sync_root)(root_wide.as_ptr());
            }
        }
        if self.ctx_ptr != 0 {
            let raw = self.ctx_ptr as *mut CfRuntimeContext;
            self.ctx_ptr = 0;
            unsafe {
                let _ = Box::from_raw(raw);
            }
        }
        unregister_explorer_sidebar_pin();
        notify_explorer_shell(&self.sync_root);
    }
}

impl Drop for MountedCfApi {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Removes any leftover Windows 11 Cloud Files Sync Root and Explorer Navigation Sidebar CLSID
/// pin so mounting a native `WinFsp` drive letter (`P:`) never produces two duplicate
/// `"Google Pixel 10 Pro"` entries in Windows Explorer!
pub fn cleanup_stale_cfapi_registration(volume_label: &str) {
    let sync_root = crate::abi::default_sync_root_dir(volume_label);
    if let Ok(api) = CfApiDll::shared() {
        let root_wide = to_wide_null(&sync_root.to_string_lossy());
        unsafe {
            let _ = (api.unregister_sync_root)(root_wide.as_ptr());
        }
    }
    unregister_explorer_sidebar_pin();
    notify_explorer_shell(&sync_root);
}

fn decode_virtual_identity(info: &CfCallbackInfo) -> String {
    if info.file_identity.is_null() || info.file_identity_length == 0 {
        return "/".to_owned();
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            info.file_identity.cast::<u8>(),
            info.file_identity_length as usize,
        )
    };
    let rel = String::from_utf8_lossy(bytes).trim_matches('/').to_owned();
    if rel.is_empty() {
        "/".to_owned()
    } else {
        format!("/{rel}")
    }
}

unsafe extern "system" fn cb_cancel_fetch_data(
    _info: *const CfCallbackInfo,
    _params: *const c_void,
) {
}

unsafe extern "system" fn cb_fetch_placeholders(
    info_ptr: *const CfCallbackInfo,
    params_ptr: *const c_void,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        cb_fetch_placeholders_inner(info_ptr, params_ptr);
    }));
}

unsafe fn cb_fetch_placeholders_inner(info_ptr: *const CfCallbackInfo, _params_ptr: *const c_void) {
    if info_ptr.is_null() {
        return;
    }
    let info = unsafe { &*info_ptr };
    if info.callback_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(info.callback_context.cast::<CfRuntimeContext>()) };
    let vpath = decode_virtual_identity(info);

    let op_info = CfOperationInfo {
        struct_size: size_of::<CfOperationInfo>() as u32,
        operation_type: CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
        connection_key: info.connection_key,
        transfer_key: info.transfer_key,
        correlation_vector: info.correlation_vector,
        sync_status: ptr::null(),
        request_key: info.request_key,
    };

    let Ok(entries) = ctx.engine.read_dir_blocking(&vpath) else {
        let mut fail_params = CfOperationParametersTransferPlaceholders {
            param_size: CfOperationParametersTransferPlaceholders::param_size_bytes(),
            placeholders: CfOpTransferPlaceholders {
                flags: 0,
                completion_status: STATUS_UNSUCCESSFUL,
                placeholder_total_count: 0,
                placeholder_array: ptr::null_mut(),
                placeholder_count: 0,
                entries_processed: 0,
            },
        };
        unsafe {
            let _ = (ctx.api.execute)(&raw const op_info, (&raw mut fail_params).cast::<c_void>());
        }
        return;
    };

    let prefix = vpath.trim_matches('/');
    let mut wide_names: Vec<Vec<u16>> = Vec::with_capacity(entries.len());
    let mut identities: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    let mut placeholders: Vec<CfPlaceholderCreateInfo> = Vec::with_capacity(entries.len());

    for entry in &entries {
        if entry.name.is_empty() {
            continue;
        }
        let child_id = if prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{prefix}/{}", entry.name)
        };
        wide_names.push(to_wide_null(&entry.name));
        identities.push(child_id.into_bytes());
    }

    let mut valid_idx = 0usize;
    for entry in &entries {
        if entry.name.is_empty() {
            continue;
        }
        let name_buf = &wide_names[valid_idx];
        let id_buf = &identities[valid_idx];
        valid_idx += 1;

        placeholders.push(CfPlaceholderCreateInfo {
            relative_file_name: name_buf.as_ptr(),
            fs_metadata: file_entry_to_cf_metadata(entry),
            file_identity: id_buf.as_ptr().cast::<c_void>(),
            file_identity_length: id_buf.len() as u32,
            flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
            result: 0,
            create_usn: 0,
        });
    }

    let count = placeholders.len() as u32;
    let mut ok_params = CfOperationParametersTransferPlaceholders {
        param_size: CfOperationParametersTransferPlaceholders::param_size_bytes(),
        placeholders: CfOpTransferPlaceholders {
            flags: crate::abi::CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
            completion_status: STATUS_SUCCESS,
            placeholder_total_count: i64::from(count),
            placeholder_array: if count == 0 {
                ptr::null_mut()
            } else {
                placeholders.as_mut_ptr()
            },
            placeholder_count: count,
            entries_processed: 0,
        },
    };
    unsafe {
        let _ = (ctx.api.execute)(&raw const op_info, (&raw mut ok_params).cast::<c_void>());
    }
}

unsafe extern "system" fn cb_fetch_data(
    info_ptr: *const CfCallbackInfo,
    params_ptr: *const c_void,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        cb_fetch_data_inner(info_ptr, params_ptr);
    }));
}

unsafe fn cb_fetch_data_inner(info_ptr: *const CfCallbackInfo, params_ptr: *const c_void) {
    if info_ptr.is_null() || params_ptr.is_null() {
        return;
    }
    let info = unsafe { &*info_ptr };
    if info.callback_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(info.callback_context.cast::<CfRuntimeContext>()) };
    let params = unsafe { &*(params_ptr.cast::<CfCallbackFetchDataParams>()) };
    let vpath = decode_virtual_identity(info);

    let op_info = CfOperationInfo {
        struct_size: size_of::<CfOperationInfo>() as u32,
        operation_type: CF_OPERATION_TYPE_TRANSFER_DATA,
        connection_key: info.connection_key,
        transfer_key: info.transfer_key,
        correlation_vector: info.correlation_vector,
        sync_status: ptr::null(),
        request_key: info.request_key,
    };

    let total_size = info.file_size.max(0) as u64;
    let req_offset = params.required_file_offset.max(0) as u64;
    let req_len = params.required_length.max(0) as u64;
    let slices = plan_aligned_hydration_ranges(req_offset, req_len, total_size);

    if slices.is_empty() {
        let mut empty_op = CfOperationParametersTransferData {
            param_size: CfOperationParametersTransferData::param_size_bytes(),
            data: CfOpTransferData {
                flags: 0,
                completion_status: STATUS_SUCCESS,
                buffer: ptr::null(),
                offset: req_offset as i64,
                length: 0,
            },
        };
        unsafe {
            let _ = (ctx.api.execute)(&raw const op_info, (&raw mut empty_op).cast::<c_void>());
        }
        return;
    }

    for (offset, length) in slices {
        if let Ok(mut bytes) = ctx
            .engine
            .read_range_blocking(&vpath, offset, length as usize)
        {
            // Ensure exact expected length for cldflt.sys range satisfaction
            let expected = (total_size.saturating_sub(offset)).min(u64::from(length)) as usize;
            if bytes.len() < expected {
                bytes.resize(expected, 0);
            }
            let mut data_op = CfOperationParametersTransferData {
                param_size: CfOperationParametersTransferData::param_size_bytes(),
                data: CfOpTransferData {
                    flags: 0,
                    completion_status: STATUS_SUCCESS,
                    buffer: bytes.as_ptr().cast::<c_void>(),
                    offset: offset as i64,
                    length: bytes.len() as i64,
                },
            };
            let hr = unsafe {
                (ctx.api.execute)(&raw const op_info, (&raw mut data_op).cast::<c_void>())
            };
            if hr < 0 {
                return;
            }
        } else {
            let mut err_op = CfOperationParametersTransferData {
                param_size: CfOperationParametersTransferData::param_size_bytes(),
                data: CfOpTransferData {
                    flags: 0,
                    completion_status: STATUS_UNSUCCESSFUL,
                    buffer: ptr::null(),
                    offset: offset as i64,
                    length: i64::from(length),
                },
            };
            unsafe {
                let _ = (ctx.api.execute)(&raw const op_info, (&raw mut err_op).cast::<c_void>());
            }
            return;
        }
    }

    // Record hydrated file fingerprint so writeback watcher ignores unmodified hydrated files
    if let Ok(st) = ctx.engine.stat_blocking(&vpath) {
        let rel = vpath.trim_start_matches('/').to_owned();
        if let Ok(mut g) = ctx.hydrated_ledger.lock() {
            let mod_sec = (st.modified_unix_ns.max(0) as u64) / 1_000_000_000;
            g.insert(rel, (st.size, mod_sec));
        }
    }
}

fn sync_local_mutations_to_phone(
    sync_root: &Path,
    dir: &Path,
    engine: &VfsEngine,
    ctx_addr: usize,
    local_ledger: &mut HashMap<String, (u64, u64)>,
    depth: usize,
) {
    if depth > 4 || engine.is_read_only() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for item in rd.flatten() {
        let path = item.path();
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let attrs = meta.file_attributes();
        // Skip hidden/system Explorer metadata files (e.g. `desktop.ini`, `Thumbs.db`)
        if (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0 {
            continue;
        }
        // Never touch dehydrated placeholders!
        let dehydrated_mask = FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if (attrs & dehydrated_mask) != 0 {
            continue;
        }
        // Skip untouched cloud placeholders marked unpinned without local edits
        if (attrs & FILE_ATTRIBUTE_UNPINNED) != 0 && (attrs & FILE_ATTRIBUTE_PINNED) == 0 {
            continue;
        }

        let Some(rel) = local_to_virtual_path(sync_root, &path) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let leaf_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(leaf_lower.as_str(), "desktop.ini" | "thumbs.db") {
            continue;
        }
        let vpath = format!("/{rel}");

        if meta.is_dir() {
            sync_local_mutations_to_phone(
                sync_root,
                &path,
                engine,
                ctx_addr,
                local_ledger,
                depth + 1,
            );
            continue;
        }

        let size = meta.len();
        let mtime_sec = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());

        if local_ledger.get(&rel) == Some(&(size, mtime_sec)) {
            continue;
        }
        if ctx_addr != 0 {
            let ctx = unsafe { &*(ctx_addr as *const CfRuntimeContext) };
            if let Ok(g) = ctx.hydrated_ledger.lock()
                && let Some(&(h_size, _)) = g.get(&rel)
                && h_size == size
                && !local_ledger.contains_key(&rel)
            {
                local_ledger.insert(rel, (size, mtime_sec));
                continue;
            }
        }

        // Check if phone already has identical size before uploading
        if !local_ledger.contains_key(&rel)
            && let Ok(remote_st) = engine.stat_blocking(&vpath)
            && remote_st.size == size
        {
            local_ledger.insert(rel, (size, mtime_sec));
            continue;
        }

        // Upload new or locally edited file to Pixel in 256 KiB chunks
        if let Ok(bytes) = fs::read(&path) {
            if engine.stat_blocking(&vpath).is_err() {
                // Ensure parent folders exist on phone
                let parts: Vec<&str> = rel.split('/').collect();
                if parts.len() > 1 {
                    let mut cur = String::new();
                    for seg in &parts[..parts.len() - 1] {
                        cur.push('/');
                        cur.push_str(seg);
                        let _ = engine.mkdir_blocking(&cur, 0o755);
                    }
                }
                let _ = engine.create_file_blocking(&vpath, false, 0o644);
            }
            if bytes.is_empty() {
                let _ = engine.truncate_blocking(&vpath, 0);
                local_ledger.insert(rel, (size, mtime_sec));
            } else {
                let mut offset = 0u64;
                let mut ok = true;
                for chunk in bytes.chunks(262_144) {
                    let is_last = (offset as usize + chunk.len()) >= bytes.len();
                    if engine
                        .write_range_blocking(&vpath, offset, chunk, is_last)
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                    offset += chunk.len() as u64;
                }
                if ok {
                    local_ledger.insert(rel, (size, mtime_sec));
                }
            }
        }
    }
}

fn register_explorer_sidebar_pin(label: &str, target_dir: &Path, icon_path: &str) {
    let adv_wide = to_wide_null("advapi32.dll");
    let module = unsafe { load_library_w(adv_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_create = get_proc_address(module, c"RegCreateKeyExW".as_ptr().cast::<u8>());
        let p_set = get_proc_address(module, c"RegSetValueExW".as_ptr().cast::<u8>());
        let p_close = get_proc_address(module, c"RegCloseKey".as_ptr().cast::<u8>());
        if p_create.is_null() || p_set.is_null() || p_close.is_null() {
            let _ = free_library(module);
            return;
        }
        let reg_create = transmute::<FarProc, FnRegCreateKeyExW>(p_create);
        let reg_set = transmute::<FarProc, FnRegSetValueExW>(p_set);
        let reg_close = transmute::<FarProc, FnRegCloseKey>(p_close);

        let set_sz = |subkey: &str, name: Option<&str>, val: &str, reg_type: u32| {
            let sk = to_wide_null(subkey);
            let mut hk: HKey = ptr::null_mut();
            if reg_create(
                HKEY_CURRENT_USER,
                sk.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &raw mut hk,
                ptr::null_mut(),
            ) == 0
            {
                let vn = name.map(to_wide_null);
                let vw = to_wide_null(val);
                let _ = reg_set(
                    hk,
                    vn.as_ref().map_or(ptr::null(), Vec::as_ptr),
                    0,
                    reg_type,
                    vw.as_ptr().cast::<u8>(),
                    (vw.len() * 2) as u32,
                );
                let _ = reg_close(hk);
            }
        };

        let set_dword = |subkey: &str, name: &str, val: u32| {
            let sk = to_wide_null(subkey);
            let mut hk: HKey = ptr::null_mut();
            if reg_create(
                HKEY_CURRENT_USER,
                sk.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &raw mut hk,
                ptr::null_mut(),
            ) == 0
            {
                let vn = to_wide_null(name);
                let bytes = val.to_le_bytes();
                let _ = reg_set(hk, vn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4);
                let _ = reg_close(hk);
            }
        };

        let clsid_base = format!("Software\\Classes\\CLSID\\{CF_PROVIDER_CLSID_STR}");
        set_sz(&clsid_base, None, label, REG_SZ);
        set_dword(&clsid_base, "System.IsPinnedToNameSpaceTree", 1);
        set_dword(&clsid_base, "SortOrderIndex", 0x42);

        set_sz(
            &format!("{clsid_base}\\DefaultIcon"),
            None,
            icon_path,
            REG_SZ,
        );
        let inproc = format!("{clsid_base}\\InProcServer32");
        set_sz(
            &inproc,
            None,
            "%SystemRoot%\\system32\\shell32.dll",
            REG_EXPAND_SZ,
        );
        set_sz(&inproc, Some("ThreadingModel"), "Apartment", REG_SZ);

        let shell_folder = format!("{clsid_base}\\ShellFolder");
        set_dword(&shell_folder, "FolderValueFlags", 0x28);
        set_dword(&shell_folder, "Attributes", 0xF080_004D);

        let instance = format!("{clsid_base}\\Instance");
        set_sz(&instance, Some("CLSID"), SHELL_FOLDER_TARGET_CLSID, REG_SZ);

        let bag = format!("{instance}\\InitPropertyBag");
        set_dword(&bag, "Attributes", 0x11);
        set_sz(
            &bag,
            Some("TargetFolderPath"),
            &target_dir.to_string_lossy(),
            REG_SZ,
        );

        let ns = format!(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\{CF_PROVIDER_CLSID_STR}"
        );
        set_sz(&ns, None, label, REG_SZ);

        let hide = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel";
        set_dword(hide, CF_PROVIDER_CLSID_STR, 1);

        let _ = free_library(module);
    }
}

fn unregister_explorer_sidebar_pin() {
    let adv_wide = to_wide_null("advapi32.dll");
    let module = unsafe { load_library_w(adv_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_del_tree = get_proc_address(module, c"RegDeleteTreeW".as_ptr().cast::<u8>());
        let p_create = get_proc_address(module, c"RegCreateKeyExW".as_ptr().cast::<u8>());
        let p_del_val = get_proc_address(module, c"RegDeleteValueW".as_ptr().cast::<u8>());
        let p_close = get_proc_address(module, c"RegCloseKey".as_ptr().cast::<u8>());

        if !p_del_tree.is_null() {
            let del_tree = transmute::<FarProc, FnRegDeleteTreeW>(p_del_tree);
            let ns = to_wide_null(&format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\{CF_PROVIDER_CLSID_STR}"
            ));
            let clsid = to_wide_null(&format!(
                "Software\\Classes\\CLSID\\{CF_PROVIDER_CLSID_STR}"
            ));
            let _ = del_tree(HKEY_CURRENT_USER, ns.as_ptr());
            let _ = del_tree(HKEY_CURRENT_USER, clsid.as_ptr());
        }

        if !p_create.is_null() && !p_del_val.is_null() && !p_close.is_null() {
            let reg_create = transmute::<FarProc, FnRegCreateKeyExW>(p_create);
            let del_val = transmute::<FarProc, FnRegDeleteValueW>(p_del_val);
            let reg_close = transmute::<FarProc, FnRegCloseKey>(p_close);
            let hide = to_wide_null(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel",
            );
            let mut hk: HKey = ptr::null_mut();
            if reg_create(
                HKEY_CURRENT_USER,
                hide.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &raw mut hk,
                ptr::null_mut(),
            ) == 0
            {
                let vn = to_wide_null(CF_PROVIDER_CLSID_STR);
                let _ = del_val(hk, vn.as_ptr());
                let _ = reg_close(hk);
            }
        }
        let _ = free_library(module);
    }
}

fn notify_explorer_shell(path: &Path) {
    let sh_wide = to_wide_null("shell32.dll");
    let module = unsafe { load_library_w(sh_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_notify = get_proc_address(module, c"SHChangeNotify".as_ptr().cast::<u8>());
        if !p_notify.is_null() {
            let sh_notify = transmute::<FarProc, FnSHChangeNotify>(p_notify);
            let pw = to_wide_null(&path.to_string_lossy());
            sh_notify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                pw.as_ptr().cast::<c_void>(),
                ptr::null(),
            );
            sh_notify(
                SHCNE_UPDATEITEM,
                SHCNF_PATHW,
                pw.as_ptr().cast::<c_void>(),
                ptr::null(),
            );
            sh_notify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, ptr::null(), ptr::null());
        }
        let _ = free_library(module);
    }
}

fn write_sync_root_desktop_ini(sync_root_dir: &Path, icon_file: &Path, volume_label: &str) {
    let ini_path = sync_root_dir.join("desktop.ini");
    let ini_wide = to_wide_null(&ini_path.to_string_lossy());
    // Clear hidden/system bits temporarily if `desktop.ini` already exists so `fs::write` succeeds.
    unsafe {
        let cur = get_file_attributes_w(ini_wide.as_ptr());
        if cur != u32::MAX {
            let _ = set_file_attributes_w(
                ini_wide.as_ptr(),
                cur & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY),
            );
        }
    }
    let contents = format_desktop_ini_contents(icon_file, volume_label);
    if fs::write(&ini_path, contents).is_ok() {
        let dir_wide = to_wide_null(&sync_root_dir.to_string_lossy());
        unsafe {
            let _ = set_file_attributes_w(
                ini_wide.as_ptr(),
                FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            );
            let dir_attrs = get_file_attributes_w(dir_wide.as_ptr());
            if dir_attrs != u32::MAX {
                let _ =
                    set_file_attributes_w(dir_wide.as_ptr(), dir_attrs | FILE_ATTRIBUTE_READONLY);
            }
        }
    }
}

/// Live-update the `gbridge` app icon on the Windows 11 Explorer Navigation Sidebar pin & Sync Root folder.
pub fn refresh_sidebar_icon(sync_root_dir: &Path, volume_label: &str, icon_resource: &str) {
    register_explorer_sidebar_pin(volume_label, sync_root_dir, icon_resource);
    if let Some(icon_file) = extract_file_from_icon_resource(icon_resource) {
        write_sync_root_desktop_ini(sync_root_dir, &icon_file, volume_label);
    }
    notify_explorer_shell(sync_root_dir);
}
