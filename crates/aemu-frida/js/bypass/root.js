// The root-detection bypass (the Root part of a bypass run, imported by the
// generated `/bypass/main.js`). Generic hooks, each in its own try and
// retried for classes the app loads later (`hookWhenLoaded`):
//
// - every RootBeer boolean check answers false, RootBeerNative.checkForRoot 0;
// - File.exists answers false for su, busybox and magisk names and
//   /sbin/.magisk;
// - Runtime.exec and ProcessBuilder.start throw for `su` and `which su`;
// - package lookups of RootBeer's root, dangerous and cloaking app lists
//   throw NameNotFoundException;
// - Build.TAGS reads release-keys, and SystemProperties.get answers as a
//   release build for ro.debuggable, ro.secure, ro.build.tags and
//   ro.build.type;
// - libc access, stat, lstat and fopen fail with ENOENT for the su paths.
//
// Reports once which hooks were placed and which weren't found (part
// `root`), and sends a `hit` naming the hook each time one hides root. No
// app value (a path, a command, a package name) is ever sent.
//
// Not covered: native checks that make system calls directly, read
// /proc/self/mounts, or use their own copies of these functions; obfuscated
// copies of RootBeer; Play Integrity and SafetyNet attestation.

import Java from 'frida-java-bridge';
import { hookWhenLoaded, sendEvent, sendReport } from '../trace/common.js';
import { fileExistsSpec, hideFiles } from './files.js';
import { answerProps, propsSpec } from './props.js';

const ROOTBEER = 'com.scottyab.rootbeer.RootBeer';

// RootBeer's boolean checks: each answers false.
const ROOTBEER_CHECKS = [
  'isRooted',
  'isRootedWithBusyBoxCheck',
  'isRootedWithoutBusyBoxCheck',
  'detectRootManagementApps',
  'detectPotentiallyDangerousApps',
  'detectRootCloakingApps',
  'detectTestKeys',
  'checkForBusyBoxBinary',
  'checkForSuBinary',
  'checkForMagiskBinary',
  'checkForBinary',
  'checkSuExists',
  'checkForRWPaths',
  'checkForDangerousProps',
  'checkForRootNative',
  'isAnyPackageFromListInstalled'
];

// File names that give root away, wherever they are.
const ROOT_NAMES = [
  'su',
  'busybox',
  'magisk',
  'magiskhide',
  'magiskinit',
  'magiskpolicy',
  'magiskboot'
];

// Folders that give root away, with everything inside them.
const ROOT_DIRS = ['/sbin/.magisk'];

// RootBeer's lists of root managers, dangerous apps and root cloakers.
const ROOT_PACKAGES = [
  'com.noshufou.android.su',
  'com.noshufou.android.su.elite',
  'eu.chainfire.supersu',
  'com.koushikdutta.superuser',
  'com.thirdparty.superuser',
  'com.yellowes.su',
  'com.topjohnwu.magisk',
  'com.kingroot.kinguser',
  'com.kingo.root',
  'com.smedialink.oneclickroot',
  'com.zhiqupk.root.global',
  'com.alephzain.framaroot',
  'com.koushikdutta.rommanager',
  'com.koushikdutta.rommanager.license',
  'com.dimonvideo.luckypatcher',
  'com.chelpus.lackypatch',
  'com.ramdroid.appquarantine',
  'com.ramdroid.appquarantinepro',
  'com.android.vending.billing.InAppBillingService.COIN',
  'com.android.vending.billing.InAppBillingService.LUCK',
  'com.chelpus.luckypatcher',
  'com.blackmartalpha',
  'org.blackmart.market',
  'com.allinone.free',
  'com.repodroid.app',
  'org.creeplays.hack',
  'com.baseappfull.fwd',
  'com.zmapp',
  'com.dv.marketmod.installer',
  'org.mobilism.android',
  'com.android.wp.net.log',
  'com.android.camera.update',
  'cc.madkite.freedom',
  'com.solohsu.android.edxp.manager',
  'org.meowcat.edxposed.manager',
  'com.xmodgame',
  'com.cih.game_cih',
  'com.charles.lpoqasert',
  'catch_.me_.if_.you_.can_',
  'com.devadvance.rootcloak',
  'com.devadvance.rootcloakplus',
  'de.robv.android.xposed.installer',
  'com.saurik.substrate',
  'com.zachspong.temprootremovejb',
  'com.amphoras.hidemyroot',
  'com.amphoras.hidemyrootadfree',
  'com.formyhm.hiderootPremium',
  'com.formyhm.hideroot'
];

// What a release build answers.
const PROPS = {
  'ro.debuggable': '0',
  'ro.secure': '1',
  'ro.build.tags': 'release-keys',
  'ro.build.type': 'user'
};

// SystemProperties.get (shared with the Emulator part, `props.js`).
answerProps((key) => Object.prototype.hasOwnProperty.call(PROPS, key) ? PROPS[key] : undefined);
// File.exists (shared with the Emulator part, `files.js`).
hideFiles(isRootPath);

const ENOENT = 2;
// Most words of a command looked at.
const MAX_WORDS = 8;

function hit (what) {
  sendEvent({ kind: 'hit', what: what });
}

// The last part of a path.
function base (p) {
  return p.substring(p.lastIndexOf('/') + 1);
}

function isRootPath (p) {
  if (typeof p !== 'string' || p.length === 0) {
    return false;
  }
  for (const dir of ROOT_DIRS) {
    if (p === dir || p.startsWith(dir + '/')) {
      return true;
    }
  }
  return ROOT_NAMES.indexOf(base(p)) >= 0;
}

function isRootPackage (name) {
  return typeof name === 'string' && ROOT_PACKAGES.indexOf(name) >= 0;
}

// The first words of a command: a string, a JS array or a Java array or
// list of strings.
function commandWords (cmd) {
  if (typeof cmd === 'string') {
    return cmd.trim().split(/\s+/).slice(0, MAX_WORDS);
  }
  if (cmd === null || cmd === undefined) {
    return [];
  }
  const out = [];
  if (typeof cmd.size === 'function') {
    const n = Math.min(cmd.size(), MAX_WORDS);
    for (let i = 0; i < n; i++) {
      out.push(String(cmd.get(i)));
    }
  } else if (typeof cmd.length === 'number') {
    for (let i = 0; i < cmd.length && i < MAX_WORDS; i++) {
      out.push(String(cmd[i]));
    }
  }
  return out;
}

// `su` (by any path) or `which su`.
function isSuCommand (cmd) {
  const words = commandWords(cmd);
  if (words.length === 0) {
    return false;
  }
  words[0] = base(words[0]);
  return words[0] === 'su' || (words[0] === 'which' && words[1] === 'su');
}

function ioError () {
  return Java.use('java.io.IOException').$new('Cannot run program "su": error=2, No such file or directory');
}

// A hook spec for cls.method (every overload) that answers `value`.
function answer (className, method, value) {
  const what = className + '.' + method;
  return {
    id: what,
    cls: className,
    method: method,
    make: () => function () {
      hit(what);
      return value;
    }
  };
}

// A hook spec for cls.method (every overload) that runs the method unless
// `matches(self, a)`; then it reports a hit and returns `refuse(a)` (or
// throws what refuse throws).
function guarded (className, method, matches, refuse) {
  const what = className + '.' + method;
  return {
    id: what,
    cls: className,
    method: method,
    make: (ov) => function (...a) {
      let hide = false;
      try {
        hide = matches(this, a) === true;
      } catch (e) {
        hide = false;
      }
      if (hide) {
        hit(what);
        return refuse(a);
      }
      return ov.apply(this, a);
    }
  };
}

function refuseCommand () {
  throw ioError();
}

function refusePackage (a) {
  throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new(a[0]);
}

// Placed outside the retried Java hooks: libc is loaded already.
const placed = [];
const notPlaced = [];

// libc's file checks fail with ENOENT for the su paths: `failure` is what
// the function returns then (-1, or NULL for fopen).
function hookLibc () {
  let libc = null;
  try {
    libc = Process.getModuleByName('libc.so');
  } catch (e) {
    libc = null;
  }
  for (const [name, failure] of [['access', -1], ['stat', -1], ['lstat', -1], ['fopen', 0]]) {
    const id = 'libc.' + name;
    try {
      const address = (libc === null) ? null : libc.findExportByName(name);
      if (address === null) {
        notPlaced.push(id);
        continue;
      }
      Interceptor.attach(address, {
        onEnter (args) {
          this.hide = false;
          try {
            this.hide = !args[0].isNull() && isRootPath(args[0].readCString());
          } catch (e) {
            this.hide = false;
          }
        },
        onLeave (retval) {
          if (this.hide) {
            retval.replace(ptr(failure));
            this.errno = ENOENT;
            hit(id);
          }
        }
      });
      placed.push(id);
    } catch (e) {
      notPlaced.push(id);
    }
  }
}

try {
  hookLibc();
} catch (e) {
  // Each hook reports itself; nothing more to do.
}

Java.perform(() => {
  try {
    Java.use('android.os.Build').TAGS.value = 'release-keys';
    placed.push('android.os.Build.TAGS');
  } catch (e) {
    notPlaced.push('android.os.Build.TAGS');
  }
  hookWhenLoaded(ROOTBEER_CHECKS.map((m) => answer(ROOTBEER, m, false)).concat([
    answer('com.scottyab.rootbeer.RootBeerNative', 'checkForRoot', 0),
    fileExistsSpec(),
    guarded('java.lang.Runtime', 'exec', (self, a) => isSuCommand(a[0]), refuseCommand),
    guarded('java.lang.ProcessBuilder', 'start', (self) => isSuCommand(self.command()), refuseCommand),
    guarded('android.app.ApplicationPackageManager', 'getPackageInfo',
      (self, a) => isRootPackage(a[0]), refusePackage),
    guarded('android.app.ApplicationPackageManager', 'getApplicationInfo',
      (self, a) => isRootPackage(a[0]), refusePackage),
    propsSpec()
  ]), (hooked, missing) => {
    sendReport({ kind: 'hooks', part: 'root', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });
  });
});
