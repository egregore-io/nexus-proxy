//! Which files and folders the proxy trusts. On Unix they belong to the user
//! and nobody else can change them; on Windows they are plain files and
//! folders without reparse points, owned by the current process user with
//! private DACLs and tracked by volume serial and file index.

use std::collections::HashSet;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::control_auth::wipe;
use crate::refusal::{Outcome, UNAVAILABLE};

const MAX_PATH_BYTES: usize = 4_096;

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const PRIVATE_DISALLOWED_MASK: u32 = 0x0001 // FILE_READ_DATA
    | 0x0002 // FILE_WRITE_DATA
    | 0x0004 // FILE_APPEND_DATA
    | 0x0008 // FILE_READ_EA
    | 0x0010 // FILE_WRITE_EA
    | 0x0020 // FILE_EXECUTE
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x2000_0000 // GENERIC_EXECUTE
    | 0x4000_0000 // GENERIC_WRITE
    | 0x8000_0000; // GENERIC_READ

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ANCESTOR_DISALLOWED_MASK: u32 = 0x0002 // FILE_WRITE_DATA
    | 0x0004 // FILE_APPEND_DATA
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// On a volume root, stock Windows grants Authenticated Users
/// `FILE_ADD_SUBDIRECTORY` (`FILE_APPEND_DATA`), which cannot rename or
/// replace existing top-level directories.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ROOT_ANCESTOR_DISALLOWED_MASK: u32 = ANCESTOR_DISALLOWED_MASK & !0x0004;

/// The path as Windows itself writes it: no `\\?\` prefix, one kind of slash,
/// no difference between upper and lower case.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn windows_form(path: &str) -> String {
    let plain = match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
    };
    let mut plain = plain.replace('/', r"\").to_lowercase();
    while plain.len() > 3 && plain.ends_with('\\') {
        plain.pop();
    }
    plain
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_canonical_equal_or_inside(candidate: &str, parent: &str) -> bool {
    let c = windows_form(candidate);
    let p = windows_form(parent);
    if c == p {
        return true;
    }
    if p.ends_with('\\') {
        c.starts_with(&p)
    } else {
        c.starts_with(&format!(r"{p}\"))
    }
}

/// Identify the `.nexus` / `NEXUS_HOME` private boundary governing `target`.
/// Paths strictly above this boundary are external OS ancestors; the boundary
/// itself and everything inside it stay fully strict.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn find_win32_strict_root(target: &str, nexus_home_hint: Option<&str>) -> Option<String> {
    let env_root = nexus_home_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|hint| is_canonical_equal_or_inside(target, hint))
        .map(|hint| {
            let norm = hint.replace('/', r"\");
            let trimmed = norm.trim_end_matches('\\');
            if trimmed.is_empty() { norm } else { trimmed.to_owned() }
        });
    let normalized = windows_form(target);
    let prefix = if normalized.len() >= 3 && normalized.as_bytes()[1] == b':' && normalized.as_bytes()[2] == b'\\' {
        &normalized[..3]
    } else if normalized.starts_with('\\') {
        r"\"
    } else {
        return env_root;
    };
    let rest = &normalized[prefix.len()..];
    let mut current = prefix.to_owned();
    let mut dot_nexus_root = None;
    for part in rest.split('\\').filter(|s| !s.is_empty()) {
        if !current.ends_with('\\') {
            current.push('\\');
        }
        current.push_str(part);
        if part == ".nexus" {
            dot_nexus_root = Some(current);
            break;
        }
    }
    match (env_root, dot_nexus_root) {
        (Some(env_r), Some(dot_r)) => {
            // Always pick the outermost private root so a nested NEXUS_HOME under `.nexus`
            // never demotes the enclosing `.nexus` directory to an external ancestor.
            if windows_form(&dot_r).len() <= windows_form(&env_r).len() {
                Some(dot_r)
            } else {
                Some(env_r)
            }
        }
        (None, Some(dot_r)) => Some(dot_r),
        (Some(env_r), None) => Some(env_r),
        (None, None) => None,
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn format_win32_acl_event(
    envelope: &str,
    code: &str,
    path: &str,
    reason: &str,
    sid: Option<&str>,
    mask_hex: Option<&str>,
    ace_type: Option<&str>,
) -> String {
    let mut fields = vec![
        format!("\"code\":{}", serde_json::to_string(code).unwrap_or_else(|_| "\"\"".to_owned())),
        format!("\"path\":{}", serde_json::to_string(path).unwrap_or_else(|_| "\"\"".to_owned())),
        format!("\"reason\":{}", serde_json::to_string(reason).unwrap_or_else(|_| "\"\"".to_owned())),
    ];
    if let Some(s) = sid.filter(|s| !s.is_empty()) {
        fields.push(format!("\"sid\":{}", serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())));
    }
    if let Some(m) = mask_hex.filter(|m| !m.is_empty()) {
        fields.push(format!("\"mask\":{}", serde_json::to_string(m).unwrap_or_else(|_| "\"\"".to_owned())));
    }
    if let Some(t) = ace_type.filter(|t| !t.is_empty()) {
        fields.push(format!("\"aceType\":{}", serde_json::to_string(t).unwrap_or_else(|_| "\"\"".to_owned())));
    }
    format!("{{\"{envelope}\":{{{}}}}}", fields.join(","))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn format_win32_refusal(
    path: &str,
    reason: &str,
    sid: Option<&str>,
    mask_hex: Option<&str>,
    ace_type: Option<&str>,
) -> String {
    format_win32_acl_event("error", "win32_acl_refused", path, reason, sid, mask_hex, ace_type)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn record_win32_warning(
    path: &str,
    reason: &str,
    sid: Option<&str>,
    mask_hex: Option<&str>,
    ace_type: Option<&str>,
) -> Option<String> {
    static EMITTED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let key = format!(
        "{}|{}|{}|{}|{}",
        windows_form(path),
        reason,
        sid.unwrap_or(""),
        mask_hex.unwrap_or(""),
        ace_type.unwrap_or("")
    );
    let mut guard = EMITTED.get_or_init(|| Mutex::new(HashSet::new())).lock().ok()?;
    if !guard.insert(key) {
        return None;
    }
    Some(format_win32_acl_event(
        "warning",
        "win32_ancestor_ace_ignored",
        path,
        reason,
        sid,
        mask_hex,
        ace_type,
    ))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_external_win32_ancestor(ancestor: &str, target: &str, nexus_home_hint: Option<&str>) -> bool {
    let Some(strict_root) = find_win32_strict_root(target, nexus_home_hint) else {
        return false;
    };
    let a = windows_form(ancestor);
    let r = windows_form(&strict_root);
    a != r && is_canonical_equal_or_inside(&r, &a)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn should_refuse_win32_ace(
    ace_type: u8,
    ace_flags: u8,
    mask: u32,
    sid_trusted: bool,
    disallowed_mask: u32,
    external_ancestor: bool,
) -> (bool, bool) {
    // Returns (refuse, warn).
    if ace_flags & INHERIT_ONLY_ACE_FLAG != 0 {
        return (false, false);
    }
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;
    if matches!(
        ace_type,
        ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
    ) {
        return (false, false);
    }
    if matches!(ace_type, ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
        return (!external_ancestor, external_ancestor);
    }
    if matches!(ace_type, ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE) {
        if mask & disallowed_mask == 0 || sid_trusted {
            return (false, false);
        }
        return (!external_ancestor, external_ancestor);
    }
    // Unknown ACE types: refuse inside `.nexus` / strict paths, warn above `.nexus`.
    (!external_ancestor, external_ancestor)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn file_identity_parts(volume_serial: u32, index_high: u32, index_low: u32) -> (u64, u64) {
    (u64::from(volume_serial), (u64::from(index_high) << 32) | u64::from(index_low))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn ancestor_disallowed_mask(is_root: bool) -> u32 {
    if is_root { ROOT_ANCESTOR_DISALLOWED_MASK } else { ANCESTOR_DISALLOWED_MASK }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn ace_grants_disallowed(ace_type: u8, ace_flags: u8, mask: u32, disallowed_mask: u32) -> bool {
    if ace_flags & INHERIT_ONLY_ACE_FLAG != 0 {
        return false;
    }
    let is_allow = matches!(
        ace_type,
        ACCESS_ALLOWED_ACE_TYPE
            | ACCESS_ALLOWED_OBJECT_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
    );
    is_allow && (mask & disallowed_mask != 0)
}

fn is_canonical(path: &Path) -> bool {
    let Ok(real) = fs::canonicalize(path) else { return false };
    #[cfg(windows)]
    {
        let Some(expanded) = rules::long_path(path) else { return false };
        matches!(real.to_str(), Some(b) if windows_form(&expanded) == windows_form(b))
    }
    #[cfg(not(windows))]
    {
        real.as_os_str() == path.as_os_str()
    }
}

#[cfg(unix)]
mod rules {
    use super::*;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    fn user() -> u32 {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { libc::getuid() }
    }

    /// A folder above a private one. A shared sticky folder such as /tmp is
    /// fine, one that others may rename things in is not.
    pub fn safe_ancestor(stat: &Metadata) -> bool {
        stat.is_dir()
            && (stat.uid() == 0 || stat.uid() == user())
            && (stat.mode() & 0o022 == 0 || stat.mode() & 0o1000 != 0)
    }

    pub fn private_directory(stat: &Metadata) -> bool {
        stat.is_dir() && stat.uid() == user() && stat.mode() & 0o077 == 0
    }

    pub fn private_file(stat: &Metadata) -> bool {
        stat.is_file() && stat.uid() == user() && stat.mode() & 0o077 == 0 && stat.nlink() == 1
    }

    /// Changes when the file is replaced.
    pub fn identity(stat: &Metadata) -> (u64, u64) {
        (stat.dev(), stat.ino())
    }

    /// Changes when the file is replaced or written.
    pub fn version(stat: &Metadata) -> impl PartialEq + use<> {
        (identity(stat), stat.size(), stat.mtime(), stat.mtime_nsec(), stat.ctime(), stat.ctime_nsec())
    }

    pub struct Snapshot {
        pub len: u64,
        stat: Metadata,
    }

    impl Snapshot {
        pub fn same_version(&self, other: &Self) -> bool {
            version(&self.stat) == version(&other.stat)
        }
    }

    pub fn file_snapshot(file: &File) -> Outcome<Snapshot> {
        let stat = file.metadata().map_err(|_| UNAVAILABLE)?;
        Ok(Snapshot { len: stat.len(), stat })
    }

    pub fn path_snapshot(path: &Path) -> Outcome<Snapshot> {
        let stat = fs::symlink_metadata(path).map_err(|_| UNAVAILABLE)?;
        Ok(Snapshot { len: stat.len(), stat })
    }

    pub fn is_private_file_handle(file: &File, _path_label: &str) -> bool {
        file.metadata().is_ok_and(|stat| private_file(&stat))
    }

    pub fn check_private_file(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|stat| private_file(&stat))
    }

    pub fn check_optional_private_file(path: &Path) -> Outcome<()> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(stat) if private_file(&stat) => Ok(()),
            _ => Err(UNAVAILABLE),
        }
    }

    pub fn path_identity(path: &Path) -> Outcome<(u64, u64)> {
        let stat = fs::symlink_metadata(path).map_err(|_| UNAVAILABLE)?;
        Ok(identity(&stat))
    }

    pub fn file_identity(file: &File) -> Outcome<(u64, u64)> {
        let stat = file.metadata().map_err(|_| UNAVAILABLE)?;
        Ok(identity(&stat))
    }

    pub fn check_directory_tree(path: &Path) -> Outcome<Metadata> {
        for ancestor in path.ancestors() {
            let stat = fs::symlink_metadata(ancestor).map_err(|_| UNAVAILABLE)?;
            if !safe_ancestor(&stat) {
                return Err(UNAVAILABLE);
            }
        }
        let stat = fs::symlink_metadata(path).map_err(|_| UNAVAILABLE)?;
        if private_directory(&stat) { Ok(stat) } else { Err(UNAVAILABLE) }
    }

    pub fn open(path: &Path, write: bool, create: bool) -> std::io::Result<File> {
        fs::OpenOptions::new()
            .read(true)
            .write(write)
            .create_new(create)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
}

#[cfg(windows)]
mod rules {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, FALSE, GENERIC_READ,
        GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorDacl, GetTokenInformation, IsValidAcl, IsValidSid, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
        WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, CREATE_NEW, CreateDirectoryW, CreateFileW,
        FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, GetLongPathNameW, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL,
        SYNCHRONIZE, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn is_valid(&self) -> bool {
            !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.is_valid() {
                // SAFETY: we own this valid Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMem(*mut c_void);

    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer was allocated by LocalAlloc-family Win32 APIs.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct TokenInfo {
        _buf: Vec<u64>,
        sid: PSID,
    }

    fn to_wide(path: &Path) -> Option<Vec<u16>> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return None;
        }
        let mut terminated = wide;
        terminated.push(0);
        Some(terminated)
    }

    fn str_to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn equal_sid(a: PSID, b: PSID) -> bool {
        if a.is_null() || b.is_null() {
            return false;
        }
        // SAFETY: callers validate SIDs before passing them here.
        unsafe { EqualSid(a, b) != FALSE }
    }

    fn is_well_known(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
        // SAFETY: sid was validated with IsValidSid.
        unsafe { IsWellKnownSid(sid, kind) != FALSE }
    }

    fn is_system_or_admin(sid: PSID) -> bool {
        is_well_known(sid, WinLocalSystemSid) || is_well_known(sid, WinBuiltinAdministratorsSid)
    }

    fn is_trusted_installer(sid: PSID) -> bool {
        let wide = str_to_wide(TRUSTED_INSTALLER_SID);
        let mut target: PSID = std::ptr::null_mut();
        // SAFETY: wide is NUL-terminated; target is freed by LocalMem.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut target) } == FALSE || target.is_null() {
            return false;
        }
        let _guard = LocalMem(target);
        equal_sid(sid, target)
    }

    fn current_token_sid(class: i32) -> Option<TokenInfo> {
        let mut raw_token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; OpenProcessToken writes raw_token.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == FALSE {
            return None;
        }
        let token = OwnedHandle(raw_token);
        let mut needed = 0u32;
        // SAFETY: querying required buffer length with null buffer.
        unsafe { GetTokenInformation(token.0, class, std::ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let byte_len = (words * std::mem::size_of::<u64>()) as u32;
        // SAFETY: buf is 8-byte aligned and holds at least `needed` bytes.
        let ok = unsafe { GetTokenInformation(token.0, class, buf.as_mut_ptr().cast(), byte_len, &mut needed) };
        if ok == FALSE {
            return None;
        }
        let sid = if class == TokenUser {
            // SAFETY: GetTokenInformation populated a valid TOKEN_USER.
            unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        } else {
            // SAFETY: GetTokenInformation populated a valid TOKEN_OWNER.
            unsafe { (*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner }
        };
        if sid.is_null() || unsafe { IsValidSid(sid) } == FALSE {
            return None;
        }
        Some(TokenInfo { _buf: buf, sid })
    }

    pub fn owner_only_sddl() -> Option<String> {
        let user = current_token_sid(TokenUser)?;
        let sid_str = sid_to_string(user.sid)?;
        Some(format!("O:{sid_str}D:P(A;;FA;;;{sid_str})"))
    }
    fn owner_only_sd(is_dir: bool) -> Option<LocalMem> {
        let user = current_token_sid(TokenUser)?;
        let sid_str = sid_to_string(user.sid)?;
        let sddl = if is_dir {
            format!("O:{sid_str}D:P(A;OICI;FA;;;{sid_str})")
        } else {
            format!("O:{sid_str}D:P(A;;FA;;;{sid_str})")
        };
        let wide = str_to_wide(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: wide is NUL-terminated; sd is freed by LocalMem.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == FALSE || sd.is_null() {
            return None;
        }
        Some(LocalMem(sd))
    }

    fn apply_owner_only_dacl(handle: HANDLE, is_dir: bool) -> io::Result<()> {
        let sd = owner_only_sd(is_dir)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "failed to build security descriptor"))?;
        let mut present: BOOL = FALSE;
        let mut defaulted: BOOL = FALSE;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: sd.0 is a valid security descriptor allocated above.
        let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == FALSE || present == FALSE || dacl.is_null() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "missing DACL in security descriptor"));
        }
        // SAFETY: handle is valid with WRITE_DAC; dacl lives inside sd.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    fn open_metadata_handle(path: &Path) -> io::Result<OwnedHandle> {
        let wide = to_wide(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let access = FILE_READ_ATTRIBUTES | READ_CONTROL;
        let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
        // SAFETY: wide is NUL-terminated; handle is wrapped in OwnedHandle.
        let raw = unsafe {
            CreateFileW(wide.as_ptr(), access, SHARE_ALL, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut())
        };
        let handle = OwnedHandle(raw);
        if !handle.is_valid() {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    fn handle_info(handle: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
        // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain C struct of integer fields.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: handle is valid; info is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == FALSE {
            return None;
        }
        Some(info)
    }

    fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.is_null() || unsafe { IsValidSid(sid) } == FALSE {
            return None;
        }
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: valid SID; ConvertSidToStringSidW allocates a NUL-terminated UTF-16 buffer via LocalAlloc.
        if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == FALSE || raw.is_null() {
            return None;
        }
        let _guard = LocalMem(raw.cast());
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW guarantees NUL termination.
        unsafe {
            while *raw.add(len) != 0 {
                len += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(raw, len)).ok()
        }
    }

    fn emit_warning_once(
        path: &str,
        reason: &str,
        sid: Option<&str>,
        mask_hex: Option<&str>,
        ace_type: Option<&str>,
    ) {
        if let Some(line) = record_win32_warning(path, reason, sid, mask_hex, ace_type) {
            eprintln!("{line}");
        }
    }

    fn emit_refusal(
        path: &str,
        reason: &str,
        sid: Option<&str>,
        mask_hex: Option<&str>,
        ace_type: Option<&str>,
    ) {
        eprintln!("{}", format_win32_refusal(path, reason, sid, mask_hex, ace_type));
    }

    fn check_handle_security(
        handle: HANDLE,
        owner_allowed: impl Fn(PSID) -> bool,
        ace_allowed: impl Fn(PSID) -> bool,
        disallowed_mask: u32,
        external_ancestor: bool,
        path_label: &str,
    ) -> bool {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: handle is valid with READ_CONTROL; sd is freed by LocalMem.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            emit_refusal(path_label, "security_error", None, None, None);
            return false;
        }
        let _sd_guard = LocalMem(sd);
        if owner.is_null() || unsafe { IsValidSid(owner) } == FALSE || !owner_allowed(owner) {
            let owner_sid = sid_to_string(owner);
            emit_refusal(path_label, "bad_owner", owner_sid.as_deref(), None, None);
            return false;
        }
        // Reject NULL DACLs, which grant unrestricted access to everyone.
        if dacl.is_null() || unsafe { IsValidAcl(dacl) } == FALSE {
            emit_refusal(path_label, "null_dacl", None, None, None);
            return false;
        }
        let mut size_info = ACL_SIZE_INFORMATION { AceCount: 0, AclBytesInUse: 0, AclBytesFree: 0 };
        // SAFETY: dacl is validated; size_info matches AclSizeInformation.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                std::ptr::addr_of_mut!(size_info).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == FALSE {
            emit_refusal(path_label, "security_error", None, None, None);
            return false;
        }
        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        for index in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            // SAFETY: index < AceCount for valid dacl.
            if unsafe { GetAce(dacl, index, &mut ace_ptr) } == FALSE || ace_ptr.is_null() {
                emit_refusal(path_label, "security_error", None, None, None);
                return false;
            }
            // SAFETY: GetAce returned a valid pointer to at least an ACE_HEADER.
            let header = unsafe { ace_ptr.cast::<ACE_HEADER>().read_unaligned() };
            if header.AceFlags & INHERIT_ONLY_ACE_FLAG != 0 {
                continue;
            }
            match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    if (header.AceSize as usize) < sid_offset + 8 {
                        let t_str = header.AceType.to_string();
                        if external_ancestor {
                            emit_warning_once(path_label, "unsupported_ace", None, None, Some(&t_str));
                            continue;
                        }
                        emit_refusal(path_label, "unsupported_ace", None, None, Some(&t_str));
                        return false;
                    }
                    // SAFETY: AceSize covers Mask and the minimum 8-byte SID header.
                    let mask = unsafe { ace_ptr.cast::<ACCESS_ALLOWED_ACE>().read_unaligned().Mask };
                    if !ace_grants_disallowed(header.AceType, header.AceFlags, mask, disallowed_mask) {
                        continue;
                    }
                    // SAFETY: AceSize covers sid_offset.
                    let sid = unsafe { ace_ptr.cast::<u8>().add(sid_offset).cast::<c_void>() };
                    let sid_ok = unsafe { IsValidSid(sid) } != FALSE && ace_allowed(sid);
                    let (refuse, warn) = should_refuse_win32_ace(
                        header.AceType,
                        header.AceFlags,
                        mask,
                        sid_ok,
                        disallowed_mask,
                        external_ancestor,
                    );
                    if warn || refuse {
                        let sid_str = sid_to_string(sid);
                        let mask_hex = format!("0x{mask:08X}");
                        if warn {
                            emit_warning_once(path_label, "untrusted_ace", sid_str.as_deref(), Some(&mask_hex), None);
                        }
                        if refuse {
                            emit_refusal(path_label, "untrusted_ace", sid_str.as_deref(), Some(&mask_hex), None);
                            return false;
                        }
                    }
                }
                ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                    let (refuse, warn) = should_refuse_win32_ace(
                        header.AceType,
                        header.AceFlags,
                        0,
                        false,
                        disallowed_mask,
                        external_ancestor,
                    );
                    if warn || refuse {
                        let (mask_hex, sid_str) = if (header.AceSize as usize) >= 12 {
                            // SAFETY: ACCESS_ALLOWED_OBJECT_ACE starts with ACE_HEADER (4) + Mask (4) + Flags (4).
                            let mask = unsafe { ace_ptr.cast::<u8>().add(4).cast::<u32>().read_unaligned() };
                            let flags = unsafe { ace_ptr.cast::<u8>().add(8).cast::<u32>().read_unaligned() };
                            let mut off = 12usize;
                            if flags & 0x1 != 0 { off += 16; }
                            if flags & 0x2 != 0 { off += 16; }
                            let sid = if (header.AceSize as usize) >= off + 8 {
                                sid_to_string(unsafe { ace_ptr.cast::<u8>().add(off).cast::<c_void>() })
                            } else {
                                None
                            };
                            (Some(format!("0x{mask:08X}")), sid)
                        } else {
                            (None, None)
                        };
                        if warn {
                            emit_warning_once(
                                path_label,
                                "object_ace",
                                sid_str.as_deref(),
                                mask_hex.as_deref(),
                                None,
                            );
                        }
                        if refuse {
                            emit_refusal(
                                path_label,
                                "object_ace",
                                sid_str.as_deref(),
                                mask_hex.as_deref(),
                                None,
                            );
                            return false;
                        }
                    }
                }
                other => {
                    let (refuse, warn) = should_refuse_win32_ace(
                        other,
                        header.AceFlags,
                        0,
                        false,
                        disallowed_mask,
                        external_ancestor,
                    );
                    if warn || refuse {
                        let t_str = other.to_string();
                        if warn {
                            emit_warning_once(path_label, "unsupported_ace", None, None, Some(&t_str));
                        }
                        if refuse {
                            emit_refusal(path_label, "unsupported_ace", None, None, Some(&t_str));
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    fn process_owner_matches(owner: PSID, user: &TokenInfo, default_owner: Option<&TokenInfo>) -> bool {
        equal_sid(owner, user.sid) || default_owner.is_some_and(|def| equal_sid(owner, def.sid))
    }

    pub fn safe_ancestor_handle(handle: HANDLE, is_root: bool, external_ancestor: bool, path_label: &str) -> bool {
        let Some(info) = handle_info(handle) else { return false };
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return false;
        }
        let Some(user) = current_token_sid(TokenUser) else { return false };
        let default_owner = current_token_sid(TokenOwner);
        check_handle_security(
            handle,
            |owner| {
                process_owner_matches(owner, &user, default_owner.as_ref())
                    || is_system_or_admin(owner)
                    || is_trusted_installer(owner)
            },
            |sid| equal_sid(sid, user.sid) || is_system_or_admin(sid) || is_trusted_installer(sid),
            ancestor_disallowed_mask(is_root),
            external_ancestor,
            path_label,
        )
    }

    pub fn private_directory_handle(handle: HANDLE, path_label: &str) -> bool {
        let Some(info) = handle_info(handle) else { return false };
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            emit_refusal(path_label, "reparse_point", None, None, None);
            return false;
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            emit_refusal(path_label, "not_directory", None, None, None);
            return false;
        }
        let Some(user) = current_token_sid(TokenUser) else { return false };
        let default_owner = current_token_sid(TokenOwner);
        check_handle_security(
            handle,
            |owner| process_owner_matches(owner, &user, default_owner.as_ref()) || is_system_or_admin(owner),
            |sid| equal_sid(sid, user.sid) || is_system_or_admin(sid),
            PRIVATE_DISALLOWED_MASK,
            false,
            path_label,
        )
    }

    pub fn private_file_handle(handle: HANDLE, path_label: &str) -> bool {
        let Some(info) = handle_info(handle) else { return false };
        if let Some(reason) = private_file_shape_refusal(info.dwFileAttributes, info.nNumberOfLinks) {
            emit_refusal(path_label, reason, None, None, None);
            return false;
        }
        let Some(user) = current_token_sid(TokenUser) else { return false };
        let default_owner = current_token_sid(TokenOwner);
        check_handle_security(
            handle,
            |owner| process_owner_matches(owner, &user, default_owner.as_ref()) || is_system_or_admin(owner),
            |sid| equal_sid(sid, user.sid) || is_system_or_admin(sid),
            PRIVATE_DISALLOWED_MASK,
            false,
            path_label,
        )
    }

    fn info_identity(info: &BY_HANDLE_FILE_INFORMATION) -> (u64, u64) {
        file_identity_parts(info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow)
    }

    fn info_size(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
        (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow)
    }

    #[derive(PartialEq, Eq)]
    struct SnapshotVersion {
        identity: (u64, u64),
        len: u64,
        created: (u32, u32),
        modified: (u32, u32),
    }

    pub struct Snapshot {
        pub len: u64,
        version: SnapshotVersion,
    }

    impl Snapshot {
        pub fn same_version(&self, other: &Self) -> bool {
            self.version == other.version
        }
    }

    fn snapshot_from_info(info: &BY_HANDLE_FILE_INFORMATION) -> Snapshot {
        let len = info_size(info);
        let version = SnapshotVersion {
            identity: info_identity(info),
            len,
            created: (info.ftCreationTime.dwHighDateTime, info.ftCreationTime.dwLowDateTime),
            modified: (info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime),
        };
        Snapshot { len, version }
    }

    pub fn file_snapshot(file: &File) -> Outcome<Snapshot> {
        let info = handle_info(file.as_raw_handle().cast()).ok_or(UNAVAILABLE)?;
        Ok(snapshot_from_info(&info))
    }

    pub fn path_snapshot(path: &Path) -> Outcome<Snapshot> {
        let handle = open_metadata_handle(path).map_err(|_| UNAVAILABLE)?;
        let info = handle_info(handle.0).ok_or(UNAVAILABLE)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(UNAVAILABLE);
        }
        Ok(snapshot_from_info(&info))
    }

    pub fn is_private_file_handle(file: &File, path_label: &str) -> bool {
        private_file_handle(file.as_raw_handle().cast(), path_label)
    }

    pub fn check_private_file(path: &Path) -> bool {
        let label = path.to_string_lossy();
        open_metadata_handle(path).is_ok_and(|handle| private_file_handle(handle.0, &label))
    }

    pub fn check_optional_private_file(path: &Path) -> Outcome<()> {
        let label = path.to_string_lossy();
        match open_metadata_handle(path) {
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
                ) =>
            {
                Ok(())
            }
            Ok(handle) if private_file_handle(handle.0, &label) => Ok(()),
            _ => Err(UNAVAILABLE),
        }
    }

    pub fn path_identity(path: &Path) -> Outcome<(u64, u64)> {
        let handle = open_metadata_handle(path).map_err(|_| UNAVAILABLE)?;
        let info = handle_info(handle.0).ok_or(UNAVAILABLE)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(UNAVAILABLE);
        }
        Ok(info_identity(&info))
    }

    pub fn file_identity(file: &File) -> Outcome<(u64, u64)> {
        let info = handle_info(file.as_raw_handle().cast()).ok_or(UNAVAILABLE)?;
        Ok(info_identity(&info))
    }

    pub fn check_directory_tree(path: &Path) -> Outcome<Metadata> {
        // Absent NEXUS_HOME means no strict root override.
        let nexus_home = std::env::var("NEXUS_HOME").ok();
        let target_str = path.to_string_lossy();
        let strict_root = find_win32_strict_root(&target_str, nexus_home.as_deref());
        for ancestor in path.ancestors() {
            let handle = open_metadata_handle(ancestor).map_err(|_| UNAVAILABLE)?;
            let ancestor_str = ancestor.to_string_lossy();
            let inside_or_root = strict_root
                .as_deref()
                .is_some_and(|root| is_canonical_equal_or_inside(&ancestor_str, root));
            if inside_or_root {
                if !private_directory_handle(handle.0, &ancestor_str) {
                    return Err(UNAVAILABLE);
                }
            } else {
                let external = is_external_win32_ancestor(&ancestor_str, &target_str, nexus_home.as_deref());
                if !safe_ancestor_handle(handle.0, ancestor.parent().is_none(), external, &ancestor_str) {
                    return Err(UNAVAILABLE);
                }
            }
        }
        let handle = open_metadata_handle(path).map_err(|_| UNAVAILABLE)?;
        if !private_directory_handle(handle.0, &target_str) {
            return Err(UNAVAILABLE);
        }
        fs::symlink_metadata(path).map_err(|_| UNAVAILABLE)
    }

    /// Expand Windows 8.3 short path components without resolving symlinks or junctions.
    pub fn long_path(path: &Path) -> Option<String> {
        let wide = to_wide(path)?;
        // SAFETY: wide is NUL-terminated; null buffer queries required length.
        let needed = unsafe { GetLongPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: buf holds `needed` UTF-16 code units.
        let written = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), needed) };
        if written == 0 || written >= needed {
            return None;
        }
        String::from_utf16(&buf[..written as usize]).ok()
    }

    pub fn open(path: &Path, write: bool, create: bool) -> io::Result<File> {
        let wide = to_wide(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let mut access = GENERIC_READ | FILE_READ_ATTRIBUTES | READ_CONTROL;
        if write {
            access |= GENERIC_WRITE;
        }
        let disposition = if create { CREATE_NEW } else { OPEN_EXISTING };
        let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
        let sd = if create {
            Some(owner_only_sd(false).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "failed to build security descriptor")
            })?)
        } else {
            None
        };
        let sa = sd.as_ref().map(|sd| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        });
        let sa_ptr = sa.as_ref().map_or(std::ptr::null(), |sa| sa as *const SECURITY_ATTRIBUTES);
        // SAFETY: wide is NUL-terminated; sa_ptr (if non-null) outlives this call.
        let raw = unsafe {
            CreateFileW(wide.as_ptr(), access, SHARE_ALL, sa_ptr, disposition, flags, std::ptr::null_mut())
        };
        let handle = OwnedHandle(raw);
        if !handle.is_valid() {
            return Err(io::Error::last_os_error());
        }
        let info = handle_info(handle.0).ok_or_else(io::Error::last_os_error)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        let raw = handle.0;
        std::mem::forget(handle);
        // SAFETY: raw is a valid, uniquely owned handle transferred to File.
        Ok(unsafe { File::from_raw_handle(raw.cast()) })
    }

    /// Create or truncate a file with an owner-only protected DACL without following reparse points.
    pub fn open_private_write(path: &Path) -> io::Result<File> {
        let wide = to_wide(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let sd = owner_only_sd(false)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "failed to build security descriptor"))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        let access = GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC;
        let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: wide is NUL-terminated; sa outlives this call.
        let raw = unsafe {
            CreateFileW(wide.as_ptr(), access, SHARE_ALL, &sa, CREATE_ALWAYS, flags, std::ptr::null_mut())
        };
        // Capture immediately after CreateFileW before any other Win32 call can overwrite it.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let handle = OwnedHandle(raw);
        if !handle.is_valid() {
            return Err(io::Error::last_os_error());
        }
        let info = handle_info(handle.0).ok_or_else(io::Error::last_os_error)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        if existed {
            apply_owner_only_dacl(handle.0, false)?;
        }
        let raw = handle.0;
        std::mem::forget(handle);
        // SAFETY: raw is a valid, uniquely owned handle transferred to File.
        Ok(unsafe { File::from_raw_handle(raw.cast()) })
    }

    /// Replace `to` with `from` atomically and durably, retrying transient sharing/access denials.
    pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
        const MAX_ATTEMPTS: usize = 5;
        const RETRY_DELAY: Duration = Duration::from_millis(20);
        let from_wide = to_wide(from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let to_wide = to_wide(to)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        let mut attempt = 0;
        loop {
            // SAFETY: both paths are NUL-terminated UTF-16 buffers.
            if unsafe { MoveFileExW(from_wide.as_ptr(), to_wide.as_ptr(), flags) } != FALSE {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            let transient = matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
            );
            if transient && attempt + 1 < MAX_ATTEMPTS {
                attempt += 1;
                std::thread::sleep(RETRY_DELAY);
                continue;
            }
            return Err(error);
        }
    }

    fn verify_plain_directory(path: &Path) -> io::Result<()> {
        let handle = open_metadata_handle(path)?;
        let info = handle_info(handle.0).ok_or_else(io::Error::last_os_error)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        Ok(())
    }

    /// Create missing directories top-down with an owner-only protected DACL, rejecting reparse points.
    pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
        let mut missing = Vec::new();
        let mut cursor = path;
        loop {
            match open_metadata_handle(cursor) {
                Ok(handle) => {
                    let info = handle_info(handle.0).ok_or_else(io::Error::last_os_error)?;
                    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
                        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    {
                        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
                    }
                    break;
                }
                Err(error)
                    if matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
                    ) =>
                {
                    missing.push(cursor);
                    match cursor.parent() {
                        Some(parent) => cursor = parent,
                        None => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let sd = owner_only_sd(true)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "failed to build security descriptor"))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        for dir in missing.into_iter().rev() {
            let wide = to_wide(dir)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
            // SAFETY: wide is NUL-terminated; sa outlives this call.
            if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } == FALSE {
                let error = io::Error::last_os_error();
                if error.raw_os_error().map(|code| code as u32) == Some(ERROR_ALREADY_EXISTS) {
                    verify_plain_directory(dir)?;
                } else {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Open a regular log file for append without following reparse points, applying
    /// an owner-only protected DACL when creating a new file.
    pub fn open_private_append(path: &Path) -> io::Result<File> {
        let wide = to_wide(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))?;
        let sd = owner_only_sd(false)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "failed to build security descriptor"))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        let access = FILE_APPEND_DATA | SYNCHRONIZE | FILE_READ_ATTRIBUTES;
        let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: wide is NUL-terminated; sa outlives this call.
        let raw = unsafe {
            CreateFileW(wide.as_ptr(), access, SHARE_ALL, &sa, OPEN_ALWAYS, flags, std::ptr::null_mut())
        };
        let handle = OwnedHandle(raw);
        if !handle.is_valid() {
            return Err(io::Error::last_os_error());
        }
        let info = handle_info(handle.0).ok_or_else(io::Error::last_os_error)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
            || info.nNumberOfLinks != 1
        {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        let raw = handle.0;
        std::mem::forget(handle);
        // SAFETY: raw is a valid, uniquely owned handle transferred to File.
        Ok(unsafe { File::from_raw_handle(raw.cast()) })
    }
}

pub use rules::{check_optional_private_file, check_private_file, file_identity, open, path_identity};
#[cfg(windows)]
pub use rules::{create_private_dir_all, open_private_append, open_private_write, owner_only_sddl, replace_file};

/// A folder only the user can change, reached by a path nobody else can redirect.
pub fn check_private_directory(path: &Path) -> Outcome<Metadata> {
    if !path.is_absolute() || path.as_os_str().len() > MAX_PATH_BYTES {
        return Err(UNAVAILABLE);
    }
    let stat = rules::check_directory_tree(path)?;
    if is_canonical(path) { Ok(stat) } else { Err(UNAVAILABLE) }
}

/// Read a private file whole, or nothing. Errors never name the path.
pub fn read_private_file(path: &Path, maximum: usize) -> Outcome<Vec<u8>> {
    check_private_directory(path.parent().ok_or(UNAVAILABLE)?)?;
    if !is_canonical(path) {
        return Err(UNAVAILABLE);
    }
    let mut file = rules::open(path, false, false).map_err(|_| UNAVAILABLE)?;
    let before = rules::file_snapshot(&file)?;
    let disk_before = rules::path_snapshot(path)?;
    let path_label = path.to_string_lossy();
    if !rules::is_private_file_handle(&file, &path_label)
        || before.len > maximum as u64
        || !before.same_version(&disk_before)
    {
        return Err(UNAVAILABLE);
    }
    let mut bytes = vec![0; before.len as usize];
    let read = file.read_exact(&mut bytes).is_ok()
        && rules::file_snapshot(&file).is_ok_and(|after| after.same_version(&before))
        && rules::path_snapshot(path).is_ok_and(|after| after.same_version(&before));
    if read {
        Ok(bytes)
    } else {
        wipe(&mut bytes);
        Err(UNAVAILABLE)
    }
}

/// An absolute, already resolved folder path from the configuration.
pub fn resolved_directory(text: &str) -> Outcome<PathBuf> {
    let path = PathBuf::from(text);
    if path.is_absolute() && is_canonical(&path) { Ok(path) } else { Err(UNAVAILABLE) }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn private_file_shape_refusal(file_attributes: u32, link_count: u32) -> Option<&'static str> {
    const ATTR_DIRECTORY: u32 = 0x10;
    const ATTR_REPARSE_POINT: u32 = 0x400;
    if file_attributes & ATTR_REPARSE_POINT != 0 {
        Some("reparse_point")
    } else if file_attributes & ATTR_DIRECTORY != 0 {
        Some("not_regular_file")
    } else if link_count != 1 {
        Some("hard_link")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_shape_refusal_reports_distinct_reasons() {
        assert_eq!(private_file_shape_refusal(0x400, 1), Some("reparse_point"));
        assert_eq!(private_file_shape_refusal(0x10, 1), Some("not_regular_file"));
        assert_eq!(private_file_shape_refusal(0x80, 2), Some("hard_link"));
        assert_eq!(private_file_shape_refusal(0x80, 1), None);
    }

    #[test]
    fn read_private_file_refuses_broad_access_file() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nexus-proxy-private-file-test-{}-{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let target = dir.join("secret.key");
        fs::write(&target, b"secret-data").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            let status = std::process::Command::new("icacls")
                .arg(&target)
                .args(["/grant", "*S-1-1-0:(R)"])
                .status()
                .unwrap();
            assert!(status.success());
        }
        let res = read_private_file(&target, 1024);
        // Best-effort temp directory cleanup in test.
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err());
    }

    #[test]
    fn windows_paths_compare_without_prefix_slash_direction_and_case() {
        for same in [r"\\?\C:\Users\Alice\.nexus", "c:/users/alice/.nexus", r"C:\Users\Alice\.nexus\"] {
            assert_eq!(windows_form(same), r"c:\users\alice\.nexus", "{same}");
        }
        assert_eq!(windows_form(r"\\?\UNC\server\share"), windows_form(r"\\server\share"));
        assert_ne!(windows_form(r"C:\a\b"), windows_form(r"C:\a\bc"));
        assert_eq!(windows_form(r"C:\"), r"c:\");
    }

    #[test]
    fn file_identity_packs_volume_serial_and_64_bit_file_index() {
        assert_eq!(file_identity_parts(0x1234_5678, 0x0001_0002, 0x0003_0004), (0x1234_5678, 0x0001_0002_0003_0004));
        assert_ne!(file_identity_parts(1, 0, 10), file_identity_parts(1, 1, 10));
        assert_ne!(file_identity_parts(1, 0, 10), file_identity_parts(2, 0, 10));
    }

    #[test]
    fn format_win32_refusal_emits_structured_error_with_path_and_sid() {
        let line = format_win32_refusal(
            r"C:\Users\operator\.nexus",
            "untrusted_ace",
            Some("S-1-5-21-1000-2000-3000-1002"),
            Some("0x001F01FF"),
            None,
        );
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["error"]["code"], "win32_acl_refused");
        assert_eq!(parsed["error"]["path"], r"C:\Users\operator\.nexus");
        assert_eq!(parsed["error"]["reason"], "untrusted_ace");
        assert_eq!(parsed["error"]["sid"], "S-1-5-21-1000-2000-3000-1002");
        assert_eq!(parsed["error"]["mask"], "0x001F01FF");
        assert!(parsed["error"].get("aceType").is_none());

        let minimal = format_win32_refusal(r"C:\Users\operator\.nexus", "null_dacl", None, None, None);
        let parsed_min: serde_json::Value = serde_json::from_str(&minimal).expect("valid json");
        assert_eq!(parsed_min["error"]["reason"], "null_dacl");
        assert!(parsed_min["error"].get("sid").is_none());
    }

    #[test]
    fn ace_mask_helper_rejects_disallowed_allow_aces_and_ignores_inherit_only_and_deny() {
        const FILE_READ_DATA: u32 = 0x0001;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const FILE_WRITE_DATA: u32 = 0x0002;
        const ACCESS_DENIED_ACE_TYPE: u8 = 1;

        assert!(ace_grants_disallowed(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_READ_DATA, PRIVATE_DISALLOWED_MASK));
        assert!(ace_grants_disallowed(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, FILE_WRITE_DATA, PRIVATE_DISALLOWED_MASK));
        assert!(!ace_grants_disallowed(ACCESS_ALLOWED_ACE_TYPE, INHERIT_ONLY_ACE_FLAG, FILE_READ_DATA, PRIVATE_DISALLOWED_MASK));
        assert!(!ace_grants_disallowed(ACCESS_DENIED_ACE_TYPE, 0, FILE_READ_DATA, PRIVATE_DISALLOWED_MASK));

        // Root ancestors tolerate stock FILE_ADD_SUBDIRECTORY (`FILE_APPEND_DATA`) only.
        assert!(!ace_grants_disallowed(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_APPEND_DATA, ancestor_disallowed_mask(true)));
        assert!(ace_grants_disallowed(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_APPEND_DATA, ancestor_disallowed_mask(false)));
        assert!(ace_grants_disallowed(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_WRITE_DATA, ancestor_disallowed_mask(true)));
    }

    #[test]
    fn strict_root_boundary_and_external_ancestor_policy_match_js() {
        let target = r"C:\Users\operator\.nexus\gateway\hotcache\stream.db";
        assert_eq!(
            find_win32_strict_root(target, None).as_deref(),
            Some(r"c:\users\operator\.nexus"),
        );
        assert!(is_external_win32_ancestor(r"C:\", target, None));
        assert!(is_external_win32_ancestor(r"C:\Users", target, None));
        assert!(is_external_win32_ancestor(r"C:\Users\operator", target, None));
        assert!(!is_external_win32_ancestor(r"C:\Users\operator\.nexus", target, None));
        assert!(!is_external_win32_ancestor(r"C:\Users\operator\.nexus\gateway", target, None));

        // Explicit NEXUS_HOME boundary.
        let custom = r"C:\Users\operator\custom-home\proxy\control.sqlite3";
        assert_eq!(
            find_win32_strict_root(custom, Some(r"C:\Users\operator\custom-home")).as_deref(),
            Some(r"C:\Users\operator\custom-home"),
        );
        assert!(is_external_win32_ancestor(r"C:\Users\operator", custom, Some(r"C:\Users\operator\custom-home")));
        assert!(!is_external_win32_ancestor(r"C:\Users\operator\custom-home", custom, Some(r"C:\Users\operator\custom-home")));

        // Full control (0x001F01FF) and write+delete (0x00110116): warn above .nexus, refuse inside.
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0x001F_01FF, false, ANCESTOR_DISALLOWED_MASK, true), (false, true));
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0x001F_01FF, false, PRIVATE_DISALLOWED_MASK, false), (true, false));
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0x0011_0116, false, ANCESTOR_DISALLOWED_MASK, true), (false, true));
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0x0011_0116, false, PRIVATE_DISALLOWED_MASK, false), (true, false));

        // Read-only (0x00100081): neither refused nor warned above .nexus.
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0x0010_0081, false, ANCESTOR_DISALLOWED_MASK, true), (false, false));

        // Object and unknown ACE types: warn above .nexus, refuse inside.
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, 0, false, ANCESTOR_DISALLOWED_MASK, true), (false, true));
        assert_eq!(should_refuse_win32_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, 0, false, PRIVATE_DISALLOWED_MASK, false), (true, false));
        assert_eq!(should_refuse_win32_ace(17, 0, 0, false, ANCESTOR_DISALLOWED_MASK, true), (false, true));
        assert_eq!(should_refuse_win32_ace(17, 0, 0, false, PRIVATE_DISALLOWED_MASK, false), (true, false));

        // Nested NEXUS_HOME under `.nexus` must choose outermost `.nexus` (never demote `.nexus`).
        let nested_target = r"C:\Users\Me\.nexus\profile\control\auth";
        let nested_home = r"C:\Users\Me\.nexus\profile";
        assert_eq!(
            find_win32_strict_root(nested_target, Some(nested_home)).as_deref(),
            Some(r"c:\users\me\.nexus"),
        );
        assert!(is_external_win32_ancestor(r"C:\Users\Me", nested_target, Some(nested_home)));
        assert!(!is_external_win32_ancestor(r"C:\Users\Me\.nexus", nested_target, Some(nested_home)));
        assert!(!is_external_win32_ancestor(r"C:\Users\Me\.nexus\profile", nested_target, Some(nested_home)));

        // Warning deduplication includes SID and mask and emits each unique entry once.
        let first = record_win32_warning(
            r"C:\Users\Me",
            "untrusted_ace",
            Some("S-1-5-21-1-2-3-1002"),
            Some("0x001F01FF"),
            None,
        );
        assert!(first.as_deref().is_some_and(|s| s.contains("S-1-5-21-1-2-3-1002") && s.contains("0x001F01FF")));
        assert!(record_win32_warning(
            r"c:\users\me",
            "untrusted_ace",
            Some("S-1-5-21-1-2-3-1002"),
            Some("0x001F01FF"),
            None,
        ).is_none());
    }

    #[cfg(windows)]
    mod windows_checks {
        use super::*;
        use crate::control_store::tests::Folder;

        #[test]
        fn owner_and_file_index_identity_checks_work_on_real_files() {
            let folder = Folder::new();
            let first = folder.0.join("first.bin");
            let second = folder.0.join("second.bin");
            let file = open(&first, true, true).unwrap();
            drop(file);
            assert!(check_private_file(&first));
            assert_eq!(read_private_file(&first, 1024).unwrap(), Vec::<u8>::new());

            let id_first = path_identity(&first).unwrap();
            assert_ne!(id_first.1, 0, "file index must come from GetFileInformationByHandle");

            let opened_again = open(&first, false, false).unwrap();
            assert_eq!(file_identity(&opened_again).unwrap(), id_first);
            drop(opened_again);

            let other = open(&second, true, true).unwrap();
            drop(other);
            assert_ne!(path_identity(&second).unwrap(), id_first);
        }

        #[test]
        fn hardlinked_private_files_are_rejected() {
            let folder = Folder::new();
            let first = folder.0.join("orig.bin");
            let link = folder.0.join("link.bin");
            let file = open(&first, true, true).unwrap();
            drop(file);
            assert!(check_private_file(&first));

            fs::hard_link(&first, &link).unwrap();
            assert!(!check_private_file(&first));
            assert!(!check_private_file(&link));
            assert_eq!(read_private_file(&first, 1024).err(), Some(UNAVAILABLE));
        }

        #[test]
        fn private_write_replace_and_append_helpers_succeed() {
            let folder = Folder::new();
            let target = folder.0.join("events.jsonl");
            let mut tmp = open_private_write(&target).unwrap();
            std::io::Write::write_all(&mut tmp, b"first").unwrap();
            tmp.sync_all().unwrap();
            drop(tmp);

            let staged = folder.0.join("events.jsonl.tmp");
            let mut staged_file = open_private_write(&staged).unwrap();
            std::io::Write::write_all(&mut staged_file, b"second").unwrap();
            staged_file.sync_all().unwrap();
            drop(staged_file);

            replace_file(&staged, &target).unwrap();
            assert_eq!(read_private_file(&target, 1024).unwrap(), b"second");

            let nested = folder.0.join("nested").join("logs");
            create_private_dir_all(&nested).unwrap();
            let log_file = nested.join("spool-proxy.jsonl");
            let mut handle = open_private_append(&log_file).unwrap();
            std::io::Write::write_all(&mut handle, b"line\n").unwrap();
            drop(handle);
            assert_eq!(fs::read(&log_file).unwrap(), b"line\n");
        }
    }
}
