//! Audited minimal MIT dynamic FFI binding to `winfsp-x64.dll` / `winfsp-a64.dll` (`ADR-0003`).
//!
//! Uses Win32 `LoadLibraryW` + `GetProcAddress` so `gbridge` links zero GPL crates and gracefully
//! reports [`crate::WinFspError::DriverNotInstalled`] when `WinFsp` is not present on the host.

#![allow(
    unsafe_code,
    clippy::too_many_arguments,
    clippy::cast_possible_truncation,
    clippy::similar_names
)]

use std::ffi::{CStr, c_void};
use std::mem::{size_of, transmute};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use gbridge_proto::v1;
use gbridge_vfs::{VfsEngine, VfsError};

use crate::abi::{
    FILE_DIRECTORY_FILE, FSP_CLEANUP_DELETE, FSP_FSCTL_DISK_DEVICE_NAME, FspFileSystemHeader,
    FspFileSystemInterface, FspFsctlDirInfoHeader, FspFsctlFileInfo, FspFsctlVolumeInfo,
    FspFsctlVolumeParams, STATUS_ACCESS_DENIED, STATUS_DEVICE_NOT_CONNECTED,
    STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    default_winfsp_dll_candidates, explorer_drive_default_icon_subkey,
    explorer_drive_registry_subkey, file_entry_to_winfsp_info, normalize_drive_letter,
    resolve_default_app_icon_resource, stable_path_index, to_wide_null, win32_path_to_virtual_path,
};
use crate::{WinFspError, WinFspMountConfig};

type HModule = *mut c_void;
type FarProc = *const c_void;
type NtStatus = u32;
type HKey = *mut c_void;

const HKEY_CURRENT_USER: HKey = 0x8000_0001usize as HKey;
const KEY_WRITE: u32 = 0x20006;
const REG_SZ: u32 = 1;

const SHCNE_DRIVEADD: i32 = 0x0000_0100;
const SHCNE_UPDATEITEM: i32 = 0x0000_2000;
const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
const SHCNF_IDLIST: u32 = 0x0000;
const SHCNF_PATHW: u32 = 0x0005;

unsafe extern "system" {
    #[link_name = "LoadLibraryW"]
    fn load_library_w(file_name: *const u16) -> HModule;
    #[link_name = "GetProcAddress"]
    fn get_proc_address(module: HModule, proc_name: *const u8) -> FarProc;
    #[link_name = "FreeLibrary"]
    fn free_library(module: HModule) -> i32;
}

type FnFspFileSystemCreate = unsafe extern "system" fn(
    device_path: *const u16,
    volume_params: *const FspFsctlVolumeParams,
    interface: *const FspFileSystemInterface,
    file_system: *mut *mut c_void,
) -> NtStatus;
type FnFspFileSystemDelete = unsafe extern "system" fn(file_system: *mut c_void);
type FnFspFileSystemSetMountPoint =
    unsafe extern "system" fn(file_system: *mut c_void, mount_point: *const u16) -> NtStatus;
type FnFspFileSystemStartDispatcher =
    unsafe extern "system" fn(file_system: *mut c_void, thread_count: u32) -> NtStatus;
type FnFspFileSystemStopDispatcher = unsafe extern "system" fn(file_system: *mut c_void);
type FnFspFileSystemAddDirInfo = unsafe extern "system" fn(
    dir_info: *mut FspFsctlDirInfoHeader,
    buffer: *mut c_void,
    length: u32,
    bytes_transferred: *mut u32,
) -> u8;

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
type FnRegCloseKey = unsafe extern "system" fn(hkey: HKey) -> i32;
type FnSHChangeNotify = unsafe extern "system" fn(
    event_id: i32,
    flags: u32,
    item1: *const c_void,
    item2: *const c_void,
);

struct WinFspApi {
    module: HModule,
    create: FnFspFileSystemCreate,
    delete: FnFspFileSystemDelete,
    set_mount_point: FnFspFileSystemSetMountPoint,
    start_dispatcher: FnFspFileSystemStartDispatcher,
    stop_dispatcher: FnFspFileSystemStopDispatcher,
    add_dir_info: FnFspFileSystemAddDirInfo,
}

// SAFETY: Loaded DLL function pointers are immutable process-wide symbols valid until `FreeLibrary`.
unsafe impl Send for WinFspApi {}
// SAFETY: WinFsp API functions are explicitly thread-safe per WinFsp documentation.
unsafe impl Sync for WinFspApi {}

impl WinFspApi {
    fn shared() -> Result<Arc<Self>, WinFspError> {
        static CACHED_WINFSP: Mutex<Option<Arc<WinFspApi>>> = Mutex::new(None);
        if let Ok(mut guard) = CACHED_WINFSP.lock() {
            if let Some(ref existing) = *guard {
                return Ok(Arc::clone(existing));
            }
            let loaded = Arc::new(Self::load_fresh()?);
            *guard = Some(Arc::clone(&loaded));
            return Ok(loaded);
        }
        Self::load_fresh().map(Arc::new)
    }

    fn load_fresh() -> Result<Self, WinFspError> {
        let mut module = ptr::null_mut();
        for candidate in default_winfsp_dll_candidates() {
            let wide = to_wide_null(&candidate.to_string_lossy());
            // SAFETY: `wide` is NUL-terminated UTF-16 valid for the duration of `LoadLibraryW`.
            let handle = unsafe { load_library_w(wide.as_ptr()) };
            if !handle.is_null() {
                module = handle;
                break;
            }
        }
        if module.is_null() {
            return Err(WinFspError::DriverNotInstalled);
        }

        let load_sym = |name: &CStr| -> Result<FarProc, WinFspError> {
            // SAFETY: `module` is a valid loaded HMODULE and `name` is NUL-terminated ASCII.
            let sym = unsafe { get_proc_address(module, name.as_ptr().cast::<u8>()) };
            if sym.is_null() {
                Err(WinFspError::SymbolMissing(
                    name.to_string_lossy().into_owned(),
                ))
            } else {
                Ok(sym)
            }
        };

        let result = (|| -> Result<Self, WinFspError> {
            let create = load_sym(c"FspFileSystemCreate")?;
            let delete = load_sym(c"FspFileSystemDelete")?;
            let set_mount_point = load_sym(c"FspFileSystemSetMountPoint")?;
            let start_dispatcher = load_sym(c"FspFileSystemStartDispatcher")?;
            let stop_dispatcher = load_sym(c"FspFileSystemStopDispatcher")?;
            let add_dir_info = load_sym(c"FspFileSystemAddDirInfo")?;

            // SAFETY: Function pointer signatures match upstream `inc/winfsp/winfsp.h` (`FSP_API`).
            Ok(Self {
                module,
                create: unsafe { transmute::<FarProc, FnFspFileSystemCreate>(create) },
                delete: unsafe { transmute::<FarProc, FnFspFileSystemDelete>(delete) },
                set_mount_point: unsafe {
                    transmute::<FarProc, FnFspFileSystemSetMountPoint>(set_mount_point)
                },
                start_dispatcher: unsafe {
                    transmute::<FarProc, FnFspFileSystemStartDispatcher>(start_dispatcher)
                },
                stop_dispatcher: unsafe {
                    transmute::<FarProc, FnFspFileSystemStopDispatcher>(stop_dispatcher)
                },
                add_dir_info: unsafe {
                    transmute::<FarProc, FnFspFileSystemAddDirInfo>(add_dir_info)
                },
            })
        })();

        if result.is_err() {
            // SAFETY: `module` was returned by `LoadLibraryW` and is not stored anywhere else.
            unsafe {
                free_library(module);
            }
        }
        result
    }
}

impl Drop for WinFspApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: `self.module` is owned exclusively by `WinFspApi` and released after dispatcher stop.
            unsafe {
                free_library(self.module);
            }
            self.module = ptr::null_mut();
        }
    }
}

struct FsContext {
    engine: Arc<VfsEngine>,
    volume_label: String,
    api: Arc<WinFspApi>,
    stopped: AtomicBool,
}

struct OpenHandle {
    virtual_path: String,
    is_dir: bool,
    delete_on_close: AtomicBool,
}

/// Active Windows `WinFsp` virtual drive handle (`P:\` "Google Pixel").
pub struct MountedWinFsp {
    mount_point: String,
    api: Arc<WinFspApi>,
    fs_ptr: *mut c_void,
    ctx_ptr: *mut FsContext,
    _interface: Box<FspFileSystemInterface>,
}

// SAFETY: `MountedWinFsp` owns its WinFsp filesystem handle and cleans it up in `Drop`.
unsafe impl Send for MountedWinFsp {}

impl MountedWinFsp {
    /// Mount `engine` onto a Windows drive letter (e.g., `"P:"`) using `WinFsp`.
    ///
    /// # Errors
    /// Returns [`WinFspError`] if `WinFsp` is not installed, the drive letter is invalid, or
    /// mounting/starting the dispatcher fails.
    pub fn mount(engine: Arc<VfsEngine>, cfg: &WinFspMountConfig) -> Result<Self, WinFspError> {
        let mount_point =
            normalize_drive_letter(&cfg.drive_letter).map_err(WinFspError::InvalidMountPoint)?;
        let api = WinFspApi::shared()?;

        let metadata_ms = u32::try_from(engine.metadata_ttl().as_millis()).unwrap_or(10_000);
        let volume_params = FspFsctlVolumeParams::for_gbridge(engine.is_read_only(), metadata_ms);
        let interface = Box::new(build_interface());
        let device_wide = to_wide_null(FSP_FSCTL_DISK_DEVICE_NAME);

        let mut fs_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: All pointers are valid for the duration of `FspFileSystemCreate`; `interface`
        // lives inside the returned `MountedWinFsp` for the entire lifetime of `fs_ptr`.
        let create_status = unsafe {
            (api.create)(
                device_wide.as_ptr(),
                &raw const volume_params,
                &raw const *interface,
                &raw mut fs_ptr,
            )
        };
        if create_status != STATUS_SUCCESS || fs_ptr.is_null() {
            return Err(WinFspError::NtStatus {
                op: "FspFileSystemCreate",
                status: create_status,
            });
        }

        let ctx = Box::new(FsContext {
            engine,
            volume_label: cfg.volume_label.clone(),
            api: Arc::clone(&api),
            stopped: AtomicBool::new(false),
        });
        let ctx_ptr = Box::into_raw(ctx);
        // SAFETY: `FspFileSystemHeader` matches the leading `Version`/`UserContext` fields of `FSP_FILE_SYSTEM`.
        unsafe {
            (*fs_ptr.cast::<FspFileSystemHeader>()).user_context = ctx_ptr.cast::<c_void>();
        }

        let local_app_data = std::env::var_os("LOCALAPPDATA");
        let current_exe = std::env::current_exe().ok();
        let icon_resource = resolve_default_app_icon_resource(
            cfg.icon_resource.as_deref(),
            local_app_data.as_deref().map(Path::new),
            current_exe.as_deref(),
        );
        // Register per-user `HKCU\...\Explorer.exe\Drives\<LETTER>\DefaultIcon` BEFORE mounting so
        // Windows Explorer immediately picks up the `gbridge` app icon on initial `WM_DEVICECHANGE`.
        register_explorer_drive_icon(&mount_point, &icon_resource);

        let mount_wide = to_wide_null(&mount_point);
        // SAFETY: `fs_ptr` is initialized and `mount_wide` is NUL-terminated UTF-16.
        let mount_status = unsafe { (api.set_mount_point)(fs_ptr, mount_wide.as_ptr()) };
        if mount_status != STATUS_SUCCESS {
            unregister_explorer_drive_icon(&mount_point);
            // SAFETY: Cleaning up `fs_ptr` and `ctx_ptr` before returning error.
            unsafe {
                (api.delete)(fs_ptr);
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(WinFspError::NtStatus {
                op: "FspFileSystemSetMountPoint",
                status: mount_status,
            });
        }

        // SAFETY: `fs_ptr` has a valid mount point and interface callbacks.
        let start_status = unsafe { (api.start_dispatcher)(fs_ptr, cfg.dispatcher_threads) };
        if start_status != STATUS_SUCCESS {
            unregister_explorer_drive_icon(&mount_point);
            // SAFETY: Cleaning up `fs_ptr` and `ctx_ptr` before returning error.
            unsafe {
                (api.delete)(fs_ptr);
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(WinFspError::NtStatus {
                op: "FspFileSystemStartDispatcher",
                status: start_status,
            });
        }

        notify_explorer_drive_changed(&mount_point, true);

        Ok(Self {
            mount_point,
            api,
            fs_ptr,
            ctx_ptr,
            _interface: interface,
        })
    }

    /// Mounted drive letter (e.g., `"P:"`).
    #[must_use]
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    /// Explicitly stop the `WinFsp` dispatcher and unmount the drive cleanly.
    pub fn unmount(self) {
        drop(self);
    }
}

impl Drop for MountedWinFsp {
    fn drop(&mut self) {
        if !self.ctx_ptr.is_null() {
            // SAFETY: `ctx_ptr` is valid while `MountedWinFsp` is alive; marking `stopped = true`
            // ensures in-flight or newly queued callbacks immediately reject further VFS RPCs.
            unsafe {
                (*self.ctx_ptr).stopped.store(true, Ordering::SeqCst);
            }
        }
        if !self.fs_ptr.is_null() {
            // SAFETY: Stopping dispatcher waits for all worker callbacks to exit before deleting `fs_ptr`
            // and freeing `ctx_ptr`.
            unsafe {
                (self.api.stop_dispatcher)(self.fs_ptr);
                (self.api.delete)(self.fs_ptr);
            }
            self.fs_ptr = ptr::null_mut();
        }
        if !self.ctx_ptr.is_null() {
            // SAFETY: Dispatcher has stopped so no callback can dereference `ctx_ptr` anymore.
            unsafe {
                drop(Box::from_raw(self.ctx_ptr));
            }
            self.ctx_ptr = ptr::null_mut();
        }
        unregister_explorer_drive_icon(&self.mount_point);
    }
}

/// Live-update the `gbridge` app icon on an already-mounted Windows Explorer drive letter
/// (e.g. when the user changes their Windows 11 taskbar/accent color).
pub fn refresh_mounted_drive_icon(mount_point: &str, icon_resource: &str) {
    register_explorer_drive_icon(mount_point, icon_resource);
    notify_explorer_drive_changed(mount_point, false);
}

fn register_explorer_drive_icon(mount_point: &str, icon_resource: &str) {
    let Ok(subkey) = explorer_drive_default_icon_subkey(mount_point) else {
        return;
    };
    let adv_wide = to_wide_null("advapi32.dll");
    // SAFETY: `adv_wide` is NUL-terminated UTF-16.
    let module = unsafe { load_library_w(adv_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_create = get_proc_address(module, c"RegCreateKeyExW".as_ptr().cast::<u8>());
        let p_set = get_proc_address(module, c"RegSetValueExW".as_ptr().cast::<u8>());
        let p_close = get_proc_address(module, c"RegCloseKey".as_ptr().cast::<u8>());
        if !p_create.is_null() && !p_set.is_null() && !p_close.is_null() {
            let reg_create = transmute::<FarProc, FnRegCreateKeyExW>(p_create);
            let reg_set = transmute::<FarProc, FnRegSetValueExW>(p_set);
            let reg_close = transmute::<FarProc, FnRegCloseKey>(p_close);

            let sk_wide = to_wide_null(&subkey);
            let mut hk: HKey = ptr::null_mut();
            if reg_create(
                HKEY_CURRENT_USER,
                sk_wide.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &raw mut hk,
                ptr::null_mut(),
            ) == 0
            {
                let val_wide = to_wide_null(icon_resource);
                let _ = reg_set(
                    hk,
                    ptr::null(),
                    0,
                    REG_SZ,
                    val_wide.as_ptr().cast::<u8>(),
                    (val_wide.len() * 2) as u32,
                );
                let _ = reg_close(hk);
            }
        }
        let _ = free_library(module);
    }
}

fn unregister_explorer_drive_icon(mount_point: &str) {
    let Ok(subkey) = explorer_drive_registry_subkey(mount_point) else {
        return;
    };
    let adv_wide = to_wide_null("advapi32.dll");
    // SAFETY: `adv_wide` is NUL-terminated UTF-16.
    let module = unsafe { load_library_w(adv_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_del_tree = get_proc_address(module, c"RegDeleteTreeW".as_ptr().cast::<u8>());
        if !p_del_tree.is_null() {
            let del_tree = transmute::<FarProc, FnRegDeleteTreeW>(p_del_tree);
            let sk_wide = to_wide_null(&subkey);
            let _ = del_tree(HKEY_CURRENT_USER, sk_wide.as_ptr());
        }
        let _ = free_library(module);
    }
}

fn notify_explorer_drive_changed(mount_point: &str, newly_added: bool) {
    let Ok(normalized) = normalize_drive_letter(mount_point) else {
        return;
    };
    let root_path = format!("{normalized}\\");
    let sh_wide = to_wide_null("shell32.dll");
    // SAFETY: `sh_wide` is NUL-terminated UTF-16.
    let module = unsafe { load_library_w(sh_wide.as_ptr()) };
    if module.is_null() {
        return;
    }
    unsafe {
        let p_notify = get_proc_address(module, c"SHChangeNotify".as_ptr().cast::<u8>());
        if !p_notify.is_null() {
            let sh_notify = transmute::<FarProc, FnSHChangeNotify>(p_notify);
            let root_wide = to_wide_null(&root_path);
            if newly_added {
                sh_notify(
                    SHCNE_DRIVEADD,
                    SHCNF_PATHW,
                    root_wide.as_ptr().cast::<c_void>(),
                    ptr::null(),
                );
            }
            sh_notify(
                SHCNE_UPDATEITEM,
                SHCNF_PATHW,
                root_wide.as_ptr().cast::<c_void>(),
                ptr::null(),
            );
            sh_notify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, ptr::null(), ptr::null());
        }
        let _ = free_library(module);
    }
}

/// Returns `true` if `winfsp-x64.dll` / `winfsp-a64.dll` can be loaded dynamically on this host.
#[must_use]
pub fn probe_winfsp_dll() -> bool {
    WinFspApi::shared().is_ok()
}

#[inline]
fn ffi_status<F: FnOnce() -> NtStatus>(f: F) -> NtStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(STATUS_DEVICE_NOT_CONNECTED)
}

#[inline]
fn ffi_void<F: FnOnce()>(f: F) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
}

fn build_interface() -> FspFileSystemInterface {
    FspFileSystemInterface {
        get_volume_info: cb_get_volume_info as *const c_void,
        get_security_by_name: cb_get_security_by_name as *const c_void,
        create: cb_create as *const c_void,
        open: cb_open as *const c_void,
        overwrite: cb_overwrite as *const c_void,
        cleanup: cb_cleanup as *const c_void,
        close: cb_close as *const c_void,
        read: cb_read as *const c_void,
        write: cb_write as *const c_void,
        flush: cb_flush as *const c_void,
        get_file_info: cb_get_file_info as *const c_void,
        set_basic_info: cb_set_basic_info as *const c_void,
        set_file_size: cb_set_file_size as *const c_void,
        can_delete: cb_can_delete as *const c_void,
        rename: cb_rename as *const c_void,
        get_security: cb_get_security as *const c_void,
        read_directory: cb_read_directory as *const c_void,
        set_delete: cb_set_delete as *const c_void,
        dispatcher_stopped: cb_dispatcher_stopped as *const c_void,
        ..FspFileSystemInterface::default()
    }
}

unsafe fn fs_context<'a>(fs: *mut c_void) -> Option<&'a FsContext> {
    if fs.is_null() {
        return None;
    }
    // SAFETY: Caller passes the `FSP_FILE_SYSTEM*` created in `MountedWinFsp::mount`.
    let ptr = unsafe {
        (*fs.cast::<FspFileSystemHeader>())
            .user_context
            .cast::<FsContext>()
    };
    // SAFETY: `ctx_ptr` remains alive until after `FspFileSystemStopDispatcher`.
    let ctx = unsafe { ptr.as_ref() }?;
    if ctx.stopped.load(Ordering::Acquire) {
        return None;
    }
    Some(ctx)
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: WinFsp guarantees `PWSTR` arguments are NUL-terminated UTF-16 strings.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
        if len > 4096 {
            break;
        }
    }
    // SAFETY: `ptr` points to `len` initialized UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

unsafe extern "system" fn cb_get_volume_info(
    fs: *mut c_void,
    volume_info: *mut FspFsctlVolumeInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        if volume_info.is_null() {
            return STATUS_ACCESS_DENIED;
        }
        match ctx.engine.stat_fs_blocking() {
            Ok(info) => {
                // SAFETY: WinFsp guarantees `volume_info` is writable and aligned.
                unsafe {
                    *volume_info = FspFsctlVolumeInfo::from_stat_fs(&info, &ctx.volume_label);
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_get_security_by_name(
    fs: *mut c_void,
    file_name: *const u16,
    p_file_attributes: *mut u32,
    _security_descriptor: *mut c_void,
    p_security_descriptor_size: *mut usize,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        let vpath = win32_path_to_virtual_path(&unsafe { wide_ptr_to_string(file_name) });
        match ctx.engine.stat_blocking(&vpath) {
            Ok(entry) => {
                let info = file_entry_to_winfsp_info(&entry, stable_path_index(&vpath));
                if !p_file_attributes.is_null() {
                    // SAFETY: Non-null output pointer supplied by WinFsp.
                    unsafe {
                        *p_file_attributes = info.file_attributes;
                    }
                }
                if !p_security_descriptor_size.is_null() {
                    // SAFETY: Returning 0-byte SD is valid when `PersistentAcls == 0`.
                    unsafe {
                        *p_security_descriptor_size = 0;
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_create(
    fs: *mut c_void,
    file_name: *const u16,
    create_options: u32,
    _granted_access: u32,
    _file_attributes: u32,
    _security_descriptor: *mut c_void,
    _allocation_size: u64,
    p_file_context: *mut *mut c_void,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        let vpath = win32_path_to_virtual_path(&unsafe { wide_ptr_to_string(file_name) });
        let is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;

        let entry = if is_dir {
            if let Err(err) = ctx.engine.mkdir_blocking(&vpath, 0o755) {
                return err.to_ntstatus();
            }
            match ctx.engine.stat_blocking(&vpath) {
                Ok(e) => e,
                Err(err) => return err.to_ntstatus(),
            }
        } else {
            match ctx.engine.create_file_blocking(&vpath, true, 0o644) {
                Ok(e) => e,
                Err(err) => return err.to_ntstatus(),
            }
        };

        if !file_info.is_null() {
            // SAFETY: Output pointer supplied by WinFsp.
            unsafe {
                *file_info = file_entry_to_winfsp_info(&entry, stable_path_index(&vpath));
            }
        }
        let handle = Box::new(OpenHandle {
            virtual_path: vpath,
            is_dir,
            delete_on_close: AtomicBool::new(false),
        });
        if !p_file_context.is_null() {
            // SAFETY: Ownership transfers to WinFsp until `cb_close`.
            unsafe {
                *p_file_context = Box::into_raw(handle).cast::<c_void>();
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_open(
    fs: *mut c_void,
    file_name: *const u16,
    _create_options: u32,
    _granted_access: u32,
    p_file_context: *mut *mut c_void,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        let vpath = win32_path_to_virtual_path(&unsafe { wide_ptr_to_string(file_name) });
        match ctx.engine.stat_blocking(&vpath) {
            Ok(entry) => {
                let is_dir = entry.kind == v1::FileKind::Directory as i32;
                if !file_info.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *file_info = file_entry_to_winfsp_info(&entry, stable_path_index(&vpath));
                    }
                }
                let handle = Box::new(OpenHandle {
                    virtual_path: vpath,
                    is_dir,
                    delete_on_close: AtomicBool::new(false),
                });
                if !p_file_context.is_null() {
                    // SAFETY: Ownership transfers to WinFsp until `cb_close`.
                    unsafe {
                        *p_file_context = Box::into_raw(handle).cast::<c_void>();
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_overwrite(
    fs: *mut c_void,
    file_context: *mut c_void,
    _file_attributes: u32,
    _replace_file_attributes: u8,
    _allocation_size: u64,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` was allocated by `cb_open`/`cb_create`.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if let Err(err) = ctx.engine.truncate_blocking(&handle.virtual_path, 0) {
            return err.to_ntstatus();
        }
        match ctx.engine.stat_blocking(&handle.virtual_path) {
            Ok(entry) => {
                if !file_info.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *file_info = file_entry_to_winfsp_info(
                            &entry,
                            stable_path_index(&handle.virtual_path),
                        );
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_cleanup(
    fs: *mut c_void,
    file_context: *mut c_void,
    _file_name: *const u16,
    flags: u32,
) {
    ffi_void(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return;
        };
        // SAFETY: `file_context` was created in `cb_open`/`cb_create`.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return;
        };
        let should_delete =
            (flags & FSP_CLEANUP_DELETE) != 0 || handle.delete_on_close.load(Ordering::Acquire);
        if should_delete {
            if handle.is_dir {
                let _ = ctx.engine.rmdir_blocking(&handle.virtual_path);
            } else {
                let _ = ctx.engine.unlink_blocking(&handle.virtual_path);
            }
        }
    });
}

unsafe extern "system" fn cb_close(_fs: *mut c_void, file_context: *mut c_void) {
    ffi_void(|| {
        if !file_context.is_null() {
            // SAFETY: `file_context` was produced by `Box::into_raw` and `cb_close` runs exactly once.
            unsafe {
                drop(Box::from_raw(file_context.cast::<OpenHandle>()));
            }
        }
    });
}

unsafe extern "system" fn cb_read(
    fs: *mut c_void,
    file_context: *mut c_void,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    p_bytes_transferred: *mut u32,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if handle.is_dir {
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        match ctx
            .engine
            .read_range_blocking(&handle.virtual_path, offset, length as usize)
        {
            Ok(data) if data.is_empty() => {
                if !p_bytes_transferred.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *p_bytes_transferred = 0;
                    }
                }
                STATUS_END_OF_FILE
            }
            Ok(data) => {
                let to_copy = data.len().min(length as usize);
                if !buffer.is_null() && to_copy > 0 {
                    // SAFETY: WinFsp guarantees `buffer` has capacity `length` bytes.
                    unsafe {
                        ptr::copy_nonoverlapping(data.as_ptr(), buffer.cast::<u8>(), to_copy);
                    }
                }
                if !p_bytes_transferred.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *p_bytes_transferred = to_copy as u32;
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_write(
    fs: *mut c_void,
    file_context: *mut c_void,
    buffer: *const c_void,
    offset: u64,
    length: u32,
    write_to_end_of_file: u8,
    constrained_io: u8,
    p_bytes_transferred: *mut u32,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if handle.is_dir {
            return STATUS_FILE_IS_A_DIRECTORY;
        }

        let mut actual_offset = offset;
        let mut actual_len = length as usize;
        if write_to_end_of_file != 0 || constrained_io != 0 {
            let entry = match ctx.engine.stat_blocking(&handle.virtual_path) {
                Ok(e) => e,
                Err(err) => return err.to_ntstatus(),
            };
            if write_to_end_of_file != 0 {
                actual_offset = entry.size;
            }
            if constrained_io != 0 {
                if actual_offset >= entry.size {
                    if !p_bytes_transferred.is_null() {
                        // SAFETY: Output pointer supplied by WinFsp.
                        unsafe {
                            *p_bytes_transferred = 0;
                        }
                    }
                    return STATUS_SUCCESS;
                }
                let remaining = usize::try_from(entry.size - actual_offset).unwrap_or(actual_len);
                actual_len = actual_len.min(remaining);
            }
        }

        let slice = if buffer.is_null() || actual_len == 0 {
            &[]
        } else {
            // SAFETY: WinFsp guarantees `buffer` holds at least `length` readable bytes.
            unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), actual_len) }
        };

        match ctx
            .engine
            .write_range_blocking(&handle.virtual_path, actual_offset, slice, false)
        {
            Ok((written, _)) => {
                if !p_bytes_transferred.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *p_bytes_transferred = written;
                    }
                }
                if !file_info.is_null()
                    && let Ok(entry) = ctx.engine.stat_blocking(&handle.virtual_path)
                {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *file_info = file_entry_to_winfsp_info(
                            &entry,
                            stable_path_index(&handle.virtual_path),
                        );
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_flush(
    fs: *mut c_void,
    file_context: *mut c_void,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        if file_context.is_null() {
            return STATUS_SUCCESS;
        }
        // SAFETY: `file_context` is a valid `OpenHandle`.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_SUCCESS;
        };
        if !file_info.is_null()
            && let Ok(entry) = ctx.engine.stat_blocking(&handle.virtual_path)
        {
            // SAFETY: Output pointer supplied by WinFsp.
            unsafe {
                *file_info =
                    file_entry_to_winfsp_info(&entry, stable_path_index(&handle.virtual_path));
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_get_file_info(
    fs: *mut c_void,
    file_context: *mut c_void,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        match ctx.engine.stat_blocking(&handle.virtual_path) {
            Ok(entry) => {
                if !file_info.is_null() {
                    // SAFETY: Output pointer supplied by WinFsp.
                    unsafe {
                        *file_info = file_entry_to_winfsp_info(
                            &entry,
                            stable_path_index(&handle.virtual_path),
                        );
                    }
                }
                STATUS_SUCCESS
            }
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_set_basic_info(
    fs: *mut c_void,
    file_context: *mut c_void,
    _file_attributes: u32,
    _creation_time: u64,
    _last_access_time: u64,
    _last_write_time: u64,
    _change_time: u64,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    unsafe { cb_get_file_info(fs, file_context, file_info) }
}

unsafe extern "system" fn cb_set_file_size(
    fs: *mut c_void,
    file_context: *mut c_void,
    new_size: u64,
    set_allocation_size: u8,
    file_info: *mut FspFsctlFileInfo,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if set_allocation_size == 0
            && let Err(err) = ctx.engine.truncate_blocking(&handle.virtual_path, new_size)
        {
            return err.to_ntstatus();
        }
        unsafe { cb_get_file_info(fs, file_context, file_info) }
    })
}

unsafe extern "system" fn cb_can_delete(
    fs: *mut c_void,
    file_context: *mut c_void,
    _file_name: *const u16,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        if ctx.engine.is_read_only() {
            return VfsError::ReadOnly.to_ntstatus();
        }
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if handle.is_dir {
            match ctx.engine.read_dir_blocking(&handle.virtual_path) {
                Ok(entries) if !entries.is_empty() => return STATUS_DIRECTORY_NOT_EMPTY,
                Ok(_) => {}
                Err(err) => return err.to_ntstatus(),
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_set_delete(
    fs: *mut c_void,
    file_context: *mut c_void,
    file_name: *const u16,
    delete_file: u8,
) -> NtStatus {
    ffi_status(|| {
        if delete_file != 0 {
            let can = unsafe { cb_can_delete(fs, file_context, file_name) };
            if can != STATUS_SUCCESS {
                return can;
            }
        }
        // SAFETY: `file_context` is valid for open handle callbacks.
        if let Some(handle) = unsafe { file_context.cast::<OpenHandle>().as_ref() } {
            handle
                .delete_on_close
                .store(delete_file != 0, Ordering::Release);
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_rename(
    fs: *mut c_void,
    _file_context: *mut c_void,
    file_name: *const u16,
    new_file_name: *const u16,
    replace_if_exists: u8,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        let from = win32_path_to_virtual_path(&unsafe { wide_ptr_to_string(file_name) });
        let to = win32_path_to_virtual_path(&unsafe { wide_ptr_to_string(new_file_name) });
        match ctx
            .engine
            .rename_blocking(&from, &to, replace_if_exists != 0)
        {
            Ok(()) => STATUS_SUCCESS,
            Err(err) => err.to_ntstatus(),
        }
    })
}

unsafe extern "system" fn cb_get_security(
    _fs: *mut c_void,
    _file_context: *mut c_void,
    _security_descriptor: *mut c_void,
    p_security_descriptor_size: *mut usize,
) -> NtStatus {
    ffi_status(|| {
        if !p_security_descriptor_size.is_null() {
            // SAFETY: Output pointer supplied by WinFsp.
            unsafe {
                *p_security_descriptor_size = 0;
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_read_directory(
    fs: *mut c_void,
    file_context: *mut c_void,
    _pattern: *const u16,
    marker: *const u16,
    buffer: *mut c_void,
    length: u32,
    p_bytes_transferred: *mut u32,
) -> NtStatus {
    ffi_status(|| {
        let Some(ctx) = (unsafe { fs_context(fs) }) else {
            return STATUS_DEVICE_NOT_CONNECTED;
        };
        // SAFETY: `file_context` is valid for open handle callbacks.
        let Some(handle) = (unsafe { file_context.cast::<OpenHandle>().as_ref() }) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if !handle.is_dir {
            return STATUS_NOT_A_DIRECTORY;
        }

        let entries = match ctx.engine.read_dir_blocking(&handle.virtual_path) {
            Ok(e) => e,
            Err(err) => return err.to_ntstatus(),
        };
        let marker_str = if marker.is_null() {
            None
        } else {
            Some(unsafe { wide_ptr_to_string(marker) })
        };

        let mut rows: Vec<(String, FspFsctlFileInfo)> = Vec::with_capacity(entries.len() + 2);
        if !handle.virtual_path.is_empty()
            && let Ok(dir_entry) = ctx.engine.stat_blocking(&handle.virtual_path)
        {
            let dir_info =
                file_entry_to_winfsp_info(&dir_entry, stable_path_index(&handle.virtual_path));
            rows.push((".".to_owned(), dir_info));
            rows.push(("..".to_owned(), dir_info));
        }
        for entry in &entries {
            let info = file_entry_to_winfsp_info(entry, stable_path_index(&entry.path));
            rows.push((entry.name.clone(), info));
        }

        let mut skip_until_passed = marker_str.is_some();
        for (name, file_info) in rows {
            if skip_until_passed {
                if marker_str.as_deref() == Some(name.as_str()) {
                    skip_until_passed = false;
                }
                continue;
            }
            if !append_dir_info(
                &ctx.api,
                &name,
                file_info,
                buffer,
                length,
                p_bytes_transferred,
            ) {
                return STATUS_SUCCESS;
            }
        }

        // Signal end of directory stream by passing a NULL `DirInfo` to `FspFileSystemAddDirInfo`.
        // SAFETY: Passing NULL `dir_info` is the documented WinFsp EOF marker.
        unsafe {
            (ctx.api.add_dir_info)(ptr::null_mut(), buffer, length, p_bytes_transferred);
        }
        STATUS_SUCCESS
    })
}

fn append_dir_info(
    api: &WinFspApi,
    name: &str,
    file_info: FspFsctlFileInfo,
    buffer: *mut c_void,
    length: u32,
    p_bytes_transferred: *mut u32,
) -> bool {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let header_size = size_of::<FspFsctlDirInfoHeader>();
    let total_size = header_size + utf16.len() * 2;
    let Ok(size_u16) = u16::try_from(total_size) else {
        return true;
    };

    // Allocate 8-byte aligned storage holding `FspFsctlDirInfoHeader` + trailing UTF-16 `FileNameBuf`.
    let words = total_size.div_ceil(size_of::<u64>());
    let mut backing = vec![0u64; words];
    let hdr_ptr = backing.as_mut_ptr().cast::<FspFsctlDirInfoHeader>();
    let raw_ptr = backing.as_mut_ptr().cast::<u8>();
    let header = FspFsctlDirInfoHeader {
        size: size_u16,
        file_info,
        next_offset: 0,
        padding: [0; 16],
    };
    // SAFETY: `backing` is 8-byte aligned and at least `header_size + utf16.len() * 2` bytes long.
    unsafe {
        ptr::write(hdr_ptr, header);
        ptr::copy_nonoverlapping(
            utf16.as_ptr().cast::<u8>(),
            raw_ptr.add(header_size),
            utf16.len() * 2,
        );
        (api.add_dir_info)(hdr_ptr, buffer, length, p_bytes_transferred) != 0
    }
}

unsafe extern "system" fn cb_dispatcher_stopped(fs: *mut c_void, _normally: u8) {
    ffi_void(|| {
        if !fs.is_null() {
            // SAFETY: Read raw `user_context` directly so `stopped` is set even if already true.
            let ptr = unsafe {
                (*fs.cast::<FspFileSystemHeader>())
                    .user_context
                    .cast::<FsContext>()
            };
            if let Some(ctx) = unsafe { ptr.as_ref() } {
                ctx.stopped.store(true, Ordering::Release);
            }
        }
    });
}
