//! Owner-only access control for key files on Windows. The decision over a
//! parsed ACL is plain Rust (tested on every platform); the Windows calls
//! that create protected files and folders and read an ACL back are below,
//! `cfg(windows)`.
#![cfg_attr(not(windows), allow(dead_code))]

/// What an access control entry does, as far as the check cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AceKind {
    Allow,
    Deny,
    /// Any other entry type (object, callback, …).
    Other,
}

/// One parsed access control entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ace {
    pub kind: AceKind,
    /// Applies only to children, not to this file or folder.
    pub inherit_only: bool,
    pub mask: u32,
    /// The entry's SID is the current user's.
    pub for_user: bool,
}

/// True when only the current user can use the object: it owns it, there
/// is a DACL (none would allow everyone), and no entry that applies to the
/// object grants anyone else anything.
pub(crate) fn owner_only(owner_is_user: bool, dacl: Option<&[Ace]>) -> bool {
    let Some(aces) = dacl.filter(|_| owner_is_user) else {
        return false;
    };
    aces.iter()
        .all(|ace| ace.inherit_only || ace.for_user || ace.mask == 0 || ace.kind == AceKind::Deny)
}

#[cfg(windows)]
pub(crate) use os::{
    create_dir, create_file, owner_only_file, protect_dir, single_link_owned_by_user,
};

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
        GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, GetFileInformationByHandle,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{Ace, AceKind, owner_only};

    /// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE` (winnt.h).
    const ALLOWED_ACE: u8 = 0;
    const DENIED_ACE: u8 = 1;

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Memory the OS allocated with `LocalAlloc`, freed on drop.
    struct Local(*mut c_void);

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from an API that says to free it
                // with LocalFree, and is freed once.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    /// The current user's SID, kept in its `TOKEN_USER` buffer.
    struct UserSid {
        buf: Vec<u64>,
    }

    impl UserSid {
        fn current() -> io::Result<UserSid> {
            let mut token: HANDLE = ptr::null_mut();
            // SAFETY: the pseudo handle of this process and an out pointer.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            // SAFETY: a size query (null buffer, length 0) on our token.
            unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len) };
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            let size = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
            // SAFETY: the buffer is `size` bytes, 8-byte aligned.
            let ok = unsafe {
                GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut len)
            };
            let err = io::Error::last_os_error();
            // SAFETY: the token handle is ours and closed once.
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(err);
            }
            Ok(UserSid { buf })
        }

        fn psid(&self) -> PSID {
            // SAFETY: GetTokenInformation(TokenUser) filled the buffer with
            // a TOKEN_USER whose SID points into the same buffer.
            unsafe { (*self.buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }

        fn is(&self, sid: PSID) -> bool {
            // SAFETY: both are valid SIDs (or `sid` is null, checked).
            !sid.is_null() && unsafe { EqualSid(sid, self.psid()) } != 0
        }

        fn to_sddl(&self) -> io::Result<String> {
            let mut text: *mut u16 = ptr::null_mut();
            // SAFETY: a valid SID and an out pointer.
            if unsafe { ConvertSidToStringSidW(self.psid(), &mut text) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let _free = Local(text.cast());
            let mut len = 0;
            // SAFETY: the OS returned a NUL-terminated string.
            while unsafe { *text.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `len` u16s before the NUL are initialised.
            let units = unsafe { std::slice::from_raw_parts(text, len) };
            Ok(String::from_utf16_lossy(units))
        }
    }

    /// Owner: the user; DACL protected (nothing inherited) with one entry,
    /// full access for the user.
    fn owner_only_descriptor(user: &UserSid) -> io::Result<Local> {
        let sid = user.to_sddl()?;
        let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: a NUL-terminated string and an out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Local(sd))
    }

    fn attributes(sd: &Local) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        }
    }

    /// Creates a new file that only the user can use from its first
    /// moment (`CREATE_NEW`: an existing file or link is an error).
    pub(crate) fn create_file(path: &Path) -> io::Result<File> {
        let user = UserSid::current()?;
        let sd = owner_only_descriptor(&user)?;
        let sa = attributes(&sd);
        let name = wide_path(path);
        // SAFETY: a NUL-terminated path and attributes that outlive the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new, valid handle that the File now owns.
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    /// Creates the folder owner-only; an existing one is left for
    /// [`protect_dir`].
    pub(crate) fn create_dir(dir: &Path) -> io::Result<()> {
        let user = UserSid::current()?;
        let sd = owner_only_descriptor(&user)?;
        let sa = attributes(&sd);
        let name = wide_path(dir);
        // SAFETY: a NUL-terminated path and attributes that outlive the call.
        if unsafe { CreateDirectoryW(name.as_ptr(), &sa) } == 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Replaces the folder's DACL with the owner-only one, protected from
    /// inheritance (the caller checked that it is a plain folder).
    pub(crate) fn protect_dir(dir: &Path) -> io::Result<()> {
        let user = UserSid::current()?;
        let sd = owner_only_descriptor(&user)?;
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: a valid descriptor and out pointers; the DACL points into it.
        if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(io::Error::other(
                "The owner-only access list could not be built",
            ));
        }
        let name = wide_path(dir);
        // SAFETY: a NUL-terminated path and a DACL that outlives the call.
        let code = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(-1),
            ));
        }
        Ok(())
    }

    /// The open file's owner and DACL, parsed.
    fn read_security(file: &File, user: &UserSid) -> io::Result<(bool, Option<Vec<Ace>>)> {
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: a valid handle (opened with read access, so READ_CONTROL)
        // and out pointers; owner and DACL point into `sd`.
        let code = unsafe {
            GetSecurityInfo(
                file.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(-1),
            ));
        }
        let _free = Local(sd);
        let owner_is_user = user.is(owner);
        if dacl.is_null() {
            return Ok((owner_is_user, None));
        }
        let mut info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        // SAFETY: a valid ACL and a buffer of the stated size.
        if unsafe {
            GetAclInformation(
                dacl,
                (&raw mut info).cast(),
                u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
                AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut aces = Vec::new();
        for i in 0..info.AceCount {
            let mut entry: *mut c_void = ptr::null_mut();
            // SAFETY: `i` is below the ACL's entry count.
            if unsafe { GetAce(dacl, i, &mut entry) } == 0 || entry.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every entry starts with an ACE_HEADER.
            let header = unsafe { ptr::read_unaligned(entry.cast::<ACE_HEADER>()) };
            let kind = match header.AceType {
                ALLOWED_ACE => AceKind::Allow,
                DENIED_ACE => AceKind::Deny,
                _ => AceKind::Other,
            };
            let allowed = entry.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: allow and deny entries share the ACCESS_ALLOWED_ACE
            // layout (header, mask, SID); other kinds also have the mask
            // right after the header, and their SID is never read.
            let mask = unsafe { ptr::read_unaligned(&raw const (*allowed).Mask) };
            let for_user = kind != AceKind::Other && {
                // SAFETY: as above, the SID starts at `SidStart`.
                let sid = unsafe { &raw const (*allowed).SidStart };
                user.is(sid.cast_mut().cast())
            };
            aces.push(Ace {
                kind,
                inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                mask,
                for_user,
            });
        }
        Ok((owner_is_user, Some(aces)))
    }

    /// True when the open file belongs to the user and its DACL grants
    /// nobody else anything.
    pub(crate) fn owner_only_file(file: &File) -> io::Result<bool> {
        let user = UserSid::current()?;
        let (owner_is_user, aces) = read_security(file, &user)?;
        Ok(owner_only(owner_is_user, aces.as_deref()))
    }

    /// True when the open file has one name and belongs to the user.
    pub(crate) fn single_link_owned_by_user(file: &File) -> bool {
        // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a valid handle and an out struct.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0
            || info.nNumberOfLinks != 1
        {
            return false;
        }
        UserSid::current()
            .and_then(|user| read_security(file, &user))
            .is_ok_and(|(owner_is_user, _)| owner_is_user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(kind: AceKind, for_user: bool) -> Ace {
        Ace {
            kind,
            inherit_only: false,
            mask: 0x001f_01ff,
            for_user,
        }
    }

    #[test]
    fn only_the_users_own_entry_is_owner_only() {
        let user = ace(AceKind::Allow, true);
        assert!(owner_only(true, Some(&[user])));
        // Deny entries for anyone never widen access.
        assert!(owner_only(true, Some(&[ace(AceKind::Deny, false), user])));
        // An empty DACL allows nobody.
        assert!(owner_only(true, Some(&[])));
        // An entry for children only doesn't apply to the object.
        let children = Ace {
            inherit_only: true,
            ..ace(AceKind::Allow, false)
        };
        assert!(owner_only(true, Some(&[user, children])));
        // An entry granting nothing.
        let nothing = Ace {
            mask: 0,
            ..ace(AceKind::Allow, false)
        };
        assert!(owner_only(true, Some(&[user, nothing])));
    }

    #[test]
    fn anyone_else_or_a_foreign_owner_is_refused() {
        let user = ace(AceKind::Allow, true);
        // Another owner.
        assert!(!owner_only(false, Some(&[user])));
        // No DACL at all: everyone has full access.
        assert!(!owner_only(true, None));
        // Another SID allowed (Users, SYSTEM, Administrators, anyone).
        assert!(!owner_only(true, Some(&[user, ace(AceKind::Allow, false)])));
        // An entry type we don't parse, for someone else.
        assert!(!owner_only(true, Some(&[user, ace(AceKind::Other, false)])));
    }
}
