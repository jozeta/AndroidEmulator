//! Canned device output (as printed by Android 16 toybox and adb) for parser tests.

pub const PM_LIST_PACKAGES_F: &str = "\
package:/data/app/~~Qm9vYmFy0Xk3Tz1hZw==/com.example.notes-8mX3d2bQ9yT0lEJx3pF0nA==/base.apk=com.example.notes
package:/system/priv-app/Settings/Settings.apk=com.android.settings
package:/data/app/~~aGVsbG8=/org.example.weird=name-1/base.apk=org.example.weird
";

pub const PM_PATH_SPLIT: &str = "\
package:/data/app/~~Qm9v==/com.example.notes-8mX3==/base.apk
package:/data/app/~~Qm9v==/com.example.notes-8mX3==/split_config.arm64_v8a.apk
";

pub const PS_A: &str = "  PID  PPID USER           S NAME
    1     0 root           S init
  412     1 root           S zygote64
 1830   412 system         S system_server
 4021   412 u0_a190        R com.example.notes
 4100   412 u0_a190        S com.example.notes:sync
 4377     1 shell          S adbd
";

/// `ps -A -o PID,PPID,USER,S,RSS,%CPU,NAME`, written from the toybox format
/// (RSS in KiB, %CPU averaged over the process's life). The rows are made
/// up; the command and its columns were checked on an Android 16 device.
pub const PS_A_EXTENDED: &str = "  PID  PPID USER           S    RSS %CPU NAME
    1     0 root           S  11204  0.0 init
  412     1 root           S 145820  0.3 zygote64
 1830   412 system         S 312448 12.5 system_server
 4021   412 u0_a190        R  98304  3.1 com.example.notes
 4100   412 u0_a190        S  51200  0.0 com.example.notes:sync
 4377     1 shell          S   8192  0.0 adbd
";

pub const LS_LA_SDCARD: &str = "\
total 52
drwxrws--- 10 u0_a181 media_rw  3452 2026-12-15 10:02 .
drwx--x--x  4 root    root      4096 2026-12-15 09:58 ..
drwxrws---  2 u0_a181 media_rw  3452 2026-12-15 09:59 Alarms
drwxrws---  5 u0_a181 media_rw  3452 2026-12-15 09:59 Android
drwxrws---  2 u0_a181 media_rw  3452 2026-12-15 10:01 My Documents
-rw-rw----  1 u0_a181 media_rw 18234 2026-12-15 10:02 notes.txt
lrwxrwxrwx  1 root    root        21 2026-12-15 09:58 sdcard -> /storage/self/primary
crw-rw-rw-  1 root    root      1,   3 2026-12-15 09:58 null
";

/// `ls -labZ` of an app's data folder, written from the AOSP toybox format
/// (`mode links owner group context size date name`). NOT captured from a
/// device: check the column order against a live Research device.
pub const LS_LABZ_APPDATA: &str = "\
total 24
drwx------  6 u0_a190 u0_a190 u:object_r:app_data_file:s0       4096 2026-12-15 09:58 .
drwxrwx--x 98 system  system  u:object_r:system_data_file:s0   4096 2026-12-15 09:58 ..
drwxrwx--x  4 u0_a190 u0_a190 u:object_r:app_data_file:s0       4096 2026-12-15 09:59 databases
-rw-rw----  1 u0_a190 u0_a190 u:object_r:app_data_file:s0       8192 2026-12-15 10:02 notes.db
lrwxrwxrwx  1 u0_a190 u0_a190 u:object_r:app_data_file:s0         12 2026-12-15 10:02 current -> notes.db
-rw-rw----  1 u0_a190 u0_a190 ?                                   17 2026-12-15 10:03 odd label.txt
";

pub const LOGCAT_THREADTIME: &str = "\
--------- beginning of main
12-15 10:23:45.678  1830  1851 I ActivityManager: Start proc 4021:com.example.notes/u0a190 for pre-top-activity {com.example.notes/com.example.notes.MainActivity}
12-15 10:23:45.912  4021  4021 D NotesApp: onCreate savedInstanceState=null
12-15 10:23:46.001  4021  4033 W NotesApp: slow query took 812ms
12-15 10:23:46.120  4021  4021 E AndroidRuntime: FATAL EXCEPTION: main
12-15 10:23:46.121  1830  2101 F libc    : Fatal signal 6 (SIGABRT)
";

pub const LOGCAT_CRASH: &str = "\
--------- beginning of main
12-15 10:23:45.678  1830  1851 I ActivityManager: Start proc 4021:com.example.notes/u0a190 for pre-top-activity {com.example.notes/com.example.notes.MainActivity}
12-15 10:23:45.912  4021  4021 D NotesApp: onCreate savedInstanceState=null
12-15 10:23:46.001  4021  4033 W NotesApp: slow query took 812ms
12-15 10:23:46.120  4021  4021 E AndroidRuntime: FATAL EXCEPTION: main
12-15 10:23:46.121  4021  4021 E AndroidRuntime: Process: com.example.notes, PID: 4021
12-15 10:23:46.122  4021  4021 E AndroidRuntime: java.lang.IllegalStateException: boom
12-15 10:23:46.123  4021  4021 E AndroidRuntime: \tat com.example.notes.MainActivity.onCreate(MainActivity.java:42)
12-15 10:23:46.200  1830  1851 I ActivityManager: Process com.example.notes (pid 4021) has died: fg TOP
12-15 10:23:46.300  4099  4099 D NotesApp: next line of another pid
12-15 10:23:47.000  1830  1860 E ActivityManager: ANR in com.example.notes (com.example.notes/.MainActivity)
12-15 10:23:47.001  1830  1860 E ActivityManager: PID: 4021
12-15 10:23:47.002  1830  1860 E ActivityManager: Reason: Input dispatching timed out
12-15 10:23:48.000  4021  4033 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 in tid 4033 (RenderThread), pid 4021 (com.example.notes)
12-15 10:23:48.050  4150  4150 I crash_dump64: performing dump of process 4021 (target tid = 4033)
12-15 10:23:48.100  4150  4150 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
12-15 10:23:48.101  4150  4150 F DEBUG   : pid: 4021, tid: 4033, name: RenderThread  >>> com.example.notes <<<
12-15 10:23:48.102  4150  4150 F DEBUG   : backtrace:
12-15 10:23:48.103  1840  1840 I tombstoned: received crash request for pid 4021
12-15 10:23:48.104  4150  4150 F DEBUG   :       #00 pc 0000000000012345  /system/lib64/libc.so (abort+168)
12-15 10:23:48.200  4099  4099 D NotesApp: after the native crash
";

pub const INSTALL_SUCCESS: &str = "\
Performing Streamed Install
Success
";

pub const INSTALL_NO_ABIS: &str = "\
Performing Streamed Install
adb: failed to install /tmp/app.apk: Failure [INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113]
";

/// An excerpt of `dumpsys package com.example.notes` (Android 16, API 36).
pub const DUMPSYS_PACKAGE_NOTES: &str = "\
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        a1b2c3 com.example.notes/.MainActivity filter 5d6e7f8
Packages:
  Package [com.example.notes] (a1b2c3):
    userId=10190
    pkg=Package{9f8e7d6 com.example.notes}
    codePath=/data/app/~~Qm9v==/com.example.notes-8mX3==
    resourcePath=/data/app/~~Qm9v==/com.example.notes-8mX3==
    legacyNativeLibraryDir=/data/app/~~Qm9v==/com.example.notes-8mX3==/lib
    extractNativeLibs=false
    primaryCpuAbi=arm64-v8a
    secondaryCpuAbi=null
    versionCode=42 minSdk=26 targetSdk=36
    minExtensionVersions=[]
    versionName=1.4.2
    usesNonSdkApi=false
    splits=[base]
    apkSigningVersion=3
    flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ]
    pkgFlags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    forceQueryable=false
    queriesPackages=[]
    dataDir=/data/user/0/com.example.notes
    supportsScreens=small, medium, large, xlarge, resizeable, anyDensity
    timeStamp=2026-12-15 09:58:11
    lastUpdateTime=2026-12-15 10:14:40
    firstInstallTime=2026-12-15 09:58:12
    installerPackageName=null
    signatures=PackageSignatures{4f3a1c2 version:3, signatures:[9d8e7f6a], past signatures:[]}
    installPermissionsFixed=true
    requested permissions:
      android.permission.INTERNET
      android.permission.CAMERA
      android.permission.ACCESS_FINE_LOCATION
      android.permission.READ_CONTACTS
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: ceDataInode=131247 installed=true hidden=false suspended=false distractionFlags=0 stopped=false notLaunched=false enabled=0 instant=false virtual=false
      gids=[3003]
      runtime permissions:
        android.permission.CAMERA: granted=true, flags=[ USER_SET]
        android.permission.ACCESS_FINE_LOCATION: granted=false, flags=[ USER_SET]
Shared users:
  SharedUser [android.uid.system] (1c2d3e):
    userId=1000
";

/// `cmd appops get com.example.notes`: one line per op that was used or set.
pub const APPOPS_GET_NOTES: &str = "\
Uid mode: RUN_IN_BACKGROUND: allow
CAMERA: allow; time=+2h3m ago
COARSE_LOCATION: ignore
READ_CLIPBOARD: allow; rejectTime=+1d ago
";

/// The same package seen by two users: the first section is the one to read.
pub const DUMPSYS_PACKAGE_TWO_USERS: &str = "\
Packages:
  Package [com.example.notes] (a1b2c3):
    userId=10190
    codePath=/data/app/~~Qm9v==/com.example.notes-8mX3==
    versionCode=42 minSdk=26 targetSdk=36
    versionName=1.4.2
    pkgFlags=[ HAS_CODE ALLOW_BACKUP ]
    dataDir=/data/user/0/com.example.notes
    installerPackageName=com.android.vending
  Package [com.example.notes] (d4e5f6):
    userId=1010190
    codePath=/data/app/~~Zm9v==/com.example.notes-2yK9==
    versionCode=7 minSdk=21 targetSdk=30
    versionName=0.9
    pkgFlags=[ HAS_CODE ]
    dataDir=/data/user/10/com.example.notes
";

/// `find <dir> -type f -mmin -N -exec ls -labZ {} +` output: every row names
/// the file by its full path, spaces escaped as `ls -b` prints them. Written
/// from the toybox format, NOT captured from a device.
pub const FIND_RECENT_LS: &str = "\
-rw-rw----  1 u0_a181 media_rw u:object_r:sdcardfs:s0     18234 2026-12-15 10:02 /sdcard/Download/notes.txt
-rw-rw----  1 u0_a181 media_rw u:object_r:sdcardfs:s0       412 2026-12-15 10:31 /sdcard/My\\ Documents/to\\ do.txt
-rw-rw----  1 u0_a181 media_rw u:object_r:sdcardfs:s0        88 2026-12-15 10:45 /sdcard/Download/a:b.txt
-rw-rw----  1 u0_a181 media_rw u:object_r:sdcardfs:s0         9 2026-12-15 10:50 /sdcard/Download/x\\101y.txt
";

/// What the device's search script printed: for each file a NUL, its path
/// and a NUL, then grep's `line:text` rows (NUL bytes inside the text are
/// removed on the device). A plain hit, a path with a colon, a hit only the
/// device's case-insensitive rules make (the host rules refuse it) and a
/// binary-looking line.
pub const GREP_SECRET_OUT: &str = concat!(
    "\0/sdcard/Download/config.json\0",
    "12:  \"password\": \"hunter2hunter2\",\n", // secret-scan:allow
    "\0/sdcard/Download/a:b.txt\0",
    "7:api_key=abcd1234efgh\n", // secret-scan:allow
    "\0/sdcard/Download/log.txt\0",
    "5:key akiaabcdefghijklmnop\n", // secret-scan:allow
    "\0/sdcard/Download/blob.dat\0",
    "9:\u{1}\u{2}\u{7f}token=abcdef123456tail\n", // secret-scan:allow
);

/// A fake device's answer to the process-detail script: shell for a scripted
/// adb rule's `then`, which reads the call's marker (the last argument) and
/// prints the sections with it. The command line carries a forged section
/// line; the socket table holds the process's own inode (12345) and one that
/// is not its own. `fdacc` is `ok` or `denied`.
pub fn proc_detail_sh(fdacc: &str) -> String {
    format!(
        "for a; do m=$a; done; eval \"m=$m\"; \
printf '\\n%scmdline\\ncom.example.notes:sync \\n---status\\n' \"$m\"; \
printf '\\n%sstatus\\nUid:\\t10190\\t10190\\t10190\\t10190\\nPPid:\\t300\\n' \"$m\"; \
printf '\\n%sparent\\nzygote64' \"$m\"; \
printf '\\n%sfdacc\\n{fdacc}' \"$m\"; \
printf '\\n%sfdtotal\\n2\\n' \"$m\"; \
printf '\\n%sfd\\n0 -> /dev/null\\000' \"$m\"; \
printf '3 -> socket:[12345]\\000' ; \
printf '\\n%suidpk\\npackage:com.example.notes uid:10190\\n' \"$m\"; \
printf '\\n%stcp\\n' \"$m\"; \
printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\\n'; \
printf '   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10190        0 12345 1 0 100 0 0 10 0\\n'; \
printf '   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1 0 100 0 0 10 0\\n'; \
for t in tcp6 udp udp6 end; do printf '\\n%s%s\\n' \"$m\" $t; done"
    )
}

/// A fake adb body for `Adb::process_properties`: takes the marker (the
/// last argument) and prints the sections of an app process read as root.
pub fn proc_props_sh() -> String {
    "for a; do m=$a; done; eval \"m=$m\"; \
printf '\\n%sstat\\n4021 (e.notes) S 300 300 0 0 -1 0 0 0 0 0 50 25 0 0 20 0 12 0 1000 2000000 100\\n' \"$m\"; \
printf '\\n%sstatus\\nName:\\te.notes\\nState:\\tS (sleeping)\\nPPid:\\t300\\nUid:\\t10190\\t10190\\t10190\\t10190\\nThreads:\\t12\\nVmRSS:\\t  4096 kB\\n' \"$m\"; \
printf '\\n%suser\\nu0_a190\\n' \"$m\"; \
printf '\\n%sclock\\n100\\nbtime 1797553056\\n600.00 100.00\\n+0000\\n' \"$m\"; \
printf '\\n%slabel\\nu:r:untrusted_app:s0' \"$m\"; \
printf '\\n%sexe\\n/system/bin/app_process64\\n' \"$m\"; \
printf '\\n%sexestat\\n51776|755|-rwxr-xr-x|root|shell|0|2000|1791781689|u:object_r:zygote_exec:s0\\n' \"$m\"; \
printf '\\n%scwd\\n/\\n' \"$m\"; \
printf '\\n%sroot\\n/\\n' \"$m\"; \
printf '\\n%sfds\\n42\\n' \"$m\"; \
printf '\\n%send\\n' \"$m\""
        .to_owned()
}

/// One raw ustar entry: header plus data padded to whole blocks. `kind` is
/// the type flag (`b'0'` file, `b'5'` folder, `b'2'` symlink, `b'3'` device).
/// Written by hand because the `tar` crate's builder refuses hostile names.
/// `name` is at most 100 bytes.
pub fn tar_entry(name: &str, kind: u8, data: &[u8]) -> Vec<u8> {
    assert!(name.len() <= 100, "ustar names are at most 100 bytes");
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut v = h.to_vec();
    v.extend_from_slice(data);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

/// The entries followed by the two zero blocks that end a tar.
pub fn tar_of(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v = entries.concat();
    v.extend_from_slice(&[0u8; 1024]);
    v
}

/// An Android backup stream around `tar`: the header `ANDROID BACKUP`,
/// version 5, the compression flag and `none` (no encryption), then the tar,
/// zlib-compressed when `compressed`.
pub fn backup_of(tar: &[u8], compressed: bool) -> Vec<u8> {
    use std::io::Write;
    let flag = u8::from(compressed);
    let mut v = format!("ANDROID BACKUP\n5\n{flag}\nnone\n").into_bytes();
    if compressed {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(tar).expect("compress in memory");
        v.extend(z.finish().expect("compress in memory"));
    } else {
        v.extend_from_slice(tar);
    }
    v
}

/// The package of [`backup_fixture`].
pub const BACKUP_PACKAGE: &str = "com.example.notes";

/// The tar of [`backup_fixture`]: `apps/com.example.notes/` with its
/// `_manifest`, `db/notes.db` and `sp/prefs.xml`.
pub fn backup_fixture_tar() -> Vec<u8> {
    tar_of(&[
        tar_entry(
            "apps/com.example.notes/_manifest",
            b'0',
            b"1\ncom.example.notes\n42\n36\n",
        ),
        tar_entry(
            "apps/com.example.notes/db/notes.db",
            b'0',
            b"SQLite format 3\0notes",
        ),
        tar_entry(
            "apps/com.example.notes/sp/prefs.xml",
            b'0',
            b"<map><string name=\"theme\">dark</string></map>",
        ),
    ])
}

/// A backup of `com.example.notes` as `bu backup -noapk` sends it (see
/// [`backup_fixture_tar`]), zlib-compressed when `compressed`.
pub fn backup_fixture(compressed: bool) -> Vec<u8> {
    backup_of(&backup_fixture_tar(), compressed)
}

/// SHA-256 of the test CA file (`aemu-certs` `tests/data/fixture-ca.crt`),
/// whose device file name is `92fe6ff2.0`.
pub const FIXTURE_CA_SHA256: &str =
    "489d1ae47b5a5860f5f9515ec4703d55cfacbf8eaee6f93c2a0d947350e70880";

/// `aemu-certs` `status.sh` output (marker already stripped) on an API 36
/// device before injection: the Conscrypt store, nothing of ours.
pub const CERT_STATUS_API36_FRESH: &str = "\
tmpfs no
system 00673b5b.0
system 04f60c28.0
end
";

/// `status.sh` on an API 36 device after `92fe6ff2.0` was injected: our
/// tmpfs, our list, and the SHA-256 of the copy in the Conscrypt store and
/// in zygote's view.
pub const CERT_STATUS_API36_INJECTED: &str = "\
tmpfs yes
ours 92fe6ff2.0
system 00673b5b.0
system 04f60c28.0
system 92fe6ff2.0
sha 92fe6ff2.0 489d1ae47b5a5860f5f9515ec4703d55cfacbf8eaee6f93c2a0d947350e70880
zsha 92fe6ff2.0 489d1ae47b5a5860f5f9515ec4703d55cfacbf8eaee6f93c2a0d947350e70880
end
";

/// `status.sh` on an API 33 device (classic `/system/etc/security/cacerts`)
/// after `92fe6ff2.0` was injected.
pub const CERT_STATUS_API33_INJECTED: &str = CERT_STATUS_API36_INJECTED;

/// `inject.sh` output (marker stripped) of a first injection on an API 36
/// device (`rbind` mode, one zygote64).
pub const INJECT_OUT_API36_OK: &str = "\
ok check arguments
ok check root
ok prepare staging
ok stage certificates
ok check staged hashes
ok remove pushed copies
ok check nsenter
ok check conscrypt
ok read label
ok unmount stale copy
ok copy system certificates
ok mount tmpfs
ok restore system certificates
ok check tmpfs
ok check free names
ok update list
ok remove old certificates
ok copy certificates
ok check copied hashes
ok set labels
ok write list
ok bind shell
ok bind zygote64
ok find zygote
ok bind apps
done
";

/// `inject.sh` output when `nsenter` fails for zygote64.
pub const INJECT_OUT_NSENTER_FAILED: &str = "\
ok check arguments
ok check root
ok prepare staging
ok stage certificates
ok check staged hashes
ok remove pushed copies
ok check nsenter
ok check conscrypt
ok read label
ok unmount stale copy
ok copy system certificates
ok mount tmpfs
ok restore system certificates
ok check tmpfs
ok check free names
ok update list
ok remove old certificates
ok copy certificates
ok check copied hashes
ok set labels
ok write list
ok bind shell
fail bind zygote64
";

/// `/proc/net/tcp` written from the kernel's format (`%4d: %08X:%04X
/// %08X:%04X %02X ...`, addresses in the device's byte order, so 10.0.2.2
/// is `0202000A`). Rows: a listener on 127.0.0.1:5037, an app (uid 10190)
/// connected from 10.0.2.15:50000 to the proxy at 10.0.2.2:41138, a
/// `TIME_WAIT` row to the proxy (uid 0), and an app (uid 10191) on
/// 8.8.8.8:443.
pub const PROC_NET_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:C350 0202000A:A0B2 01 00000000:00000000 00:00000000 00000000 10190        0 54321 1 0000000000000000 20 4 30 10 -1
   2: 0F02000A:C34F 0202000A:A0B2 06 00000000:00000000 03:00001579 00000000     0        0 0 3 0000000000000000
   3: 0F02000A:C352 08080808:01BB 01 00000000:00000000 00:00000000 00000000 10191        0 54323 1 0000000000000000 20 4 30 10 -1
";

/// `/proc/net/tcp6` in the same format (IPv6 as four words in the device's
/// byte order): an app (uid 10200) connected through a dual-stack socket
/// to `::ffff:10.0.2.2:41138`.
pub const PROC_NET_TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000F02000A:C351 0000000000000000FFFF00000202000A:A0B2 01 00000000:00000000 00:00000000 00000000 10200        0 54322 1 0000000000000000 20 4 30 10 -1
";

/// `pm list packages -U`: one app on its own uid, two system packages
/// sharing uid 1000, an app installed for two users.
pub const PM_LIST_PACKAGES_U: &str = "\
package:com.example.notes uid:10190
package:com.android.settings uid:1000
package:com.android.providers.settings uid:1000
package:com.example.chat uid:10200,1010200
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_whitespace_is_kept() {
        assert!(PS_A.starts_with("  PID  PPID USER           S NAME\n    1     0 root"));
        assert!(LS_LA_SDCARD.starts_with("total 52\n"));
        assert!(LS_LA_SDCARD.contains("\ndrwx--x--x  4 root"));
        assert!(LOGCAT_THREADTIME.starts_with("--------- beginning of main\n12-15"));
    }
}
