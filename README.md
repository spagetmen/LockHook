# LockHook

Makes Win+L an ordinary shortcut that reaches applications, while keeping a 
reliable way to lock the workstation: a configurable key chord and closing the 
laptop lid.

## Why this is hard

* Windows handles a **physical** Win+L itself, before any `WH_KEYBOARD_LL` hook
  runs (like Ctrl+Alt+Del). A hook can swallow the L, but Windows has already
  seen the combination.
* The `DisableLockWorkstation` policy stops Win+L from locking, but it also
  blocks `LockWorkStation()` , the Ctrl+Alt+Del "Lock" button and possibly
  other lock paths. And the key is still eaten: apps never see Win+L.
* Apps with a keyboard grab (SDL's, used by Moonlight) eat Win in their own
  LL hook. Windows then sees the physical Win+L but never the Win release, 
  and keeps Win logically held: every later key acts as Win+key (Win+S, Win+D, 
  ...) until Win is pressed in another window.

## How LockHook solves it

1. The **Scancode Map** registry value (applied by the keyboard class driver,
   below Windows' input handling) makes the keyboard report LWin/RWin as
 **F24/F23** . Windows never sees a physical Win key, so its built-in Win+L
   handling never runs.
2. LockHook's LL hook turns F24/F23 back into LWin/RWin with `SendInput`.
   Injected Win+L is not special to Windows: it reaches the focused app like
   any other Win shortcut, and all other Win shortcuts keep working.
3. LockHook locks via `LockWorkStation()` on a configurable chord (default
   Win+RAlt+Backspace) and when the lid closes. No policy is needed.

LockHook tracks key state from its own hook events, not only
`GetAsyncKeyState` , because a later hook that eats a key (SDL eats
Win/Alt/Ctrl/Tab/Esc) keeps it out of the async state. Windows calls the
 **newest** LL hook first, so LockHook reinstalls its hook every 5 s and 300 ms
after each foreground change (SDL grabs again whenever its window gains focus), 
to stay ahead of grabbers for the lock chord.

While LockHook isn't running, the Win keys do nothing (they are F24/F23); 
Ctrl+Esc still opens Start.

## Install

Run from any prompt; commands that change the system ask for elevation (UAC)
themselves and show their output in a new window.

```
LockHook --install                # task for the current user
LockHook --install-all-profiles   # task for every user (BUILTIN\Users)
LockHook --status
LockHook --uninstall
```

`--install` :
* copies the exe to `%ProgramFiles%\LockHook\`
* writes a default `%ProgramData%\LockHook\LockHook.ini` if there is none
* adds LockHook's two Scancode Map entries, keeping any others
* registers a scheduled task "LockHook": at logon, highest privileges, normal
  priority, no time limit, restarts every minute on failure. An existing
  task of that name is saved to the backups folder first.
* starts it

Reboot once for the Scancode Map to take effect. `--install` for the current
user registers the account that approved the UAC prompt; on a standard
account elevated with an admin's password, use `--install-all-profiles` .

`--uninstall` stops LockHook, removes the task, the Scancode Map entries and
the copied exe, and keeps config, backups and logs. Reboot to get plain Win
keys back.

LockHook should run elevated: without it, its injected Win keys can't reach
elevated windows (UIPI), and it logs a warning.

## Scancode Map

```
LockHook --scancode-map show
LockHook --scancode-map install
LockHook --scancode-map remove
```

The value lives at `HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layout` .
Layout: DWORD version 0, DWORD flags 0, DWORD entry count including the
terminator, then per entry WORD new scan code and WORD original scan code, 
then a zero DWORD. E0-prefixed codes have E0 as the high byte, so LWin is
`0xE05B` and RWin `0xE05C` ; LockHook maps them to `0x0076` (F24) and `0x006E` 
(F23).

install/remove print the current and new entries, only touch LockHook's two
entries, refuse to change a malformed value or one where another key already
maps to F23/F24, and save the previous value as a `.reg` file in
`%ProgramData%\LockHook\backups\` (restore: `reg import <file>` elevated, then
reboot).

## Config

INI, read with the Windows profile API (save as ASCII/ANSI or UTF-16). The
first file found is used whole: `--config PATH` , 
`%APPDATA%\LockHook\LockHook.ini` , `%ProgramData%\LockHook\LockHook.ini` , 
else built-in defaults. Edits apply while LockHook runs; a file with errors is
not applied and the previous config stays (errors go to the log).
`LockHook --check-config [PATH]` parses a file and prints the result.

```ini
[lock]
bind = win + ralt + back          ; default
bind = win + alt + back|p         ; Win + either Alt + (Backspace or P)
lid_close = lock                  ; or ignore

[remap]
win_keys = true                   ; F24/F23 -> LWin/RWin

[log]
level = info                      ; off, error, warn, info, debug
file = %LOCALAPPDATA%\LockHook\LockHook.log
max_kb = 1024                     ; then rotated to <file>.old
```

A chord is groups joined by `+` , each a set of alternatives joined by `|` 
(parentheses allowed). It fires when every group has a key held and a key of
the last group is pressed; that key (down and up) is swallowed. More than one
`bind` line is allowed; a file's binds replace the default. Key names: `win
alt ctrl shift ` (either side), ` lwin rwin lalt ralt lctrl rctrl lshift rshift`, 
`a` - `z` , `0` - `9` , `f1` - `f24` , `back tab enter esc space pause ins del home end
pgup pgdn left up right down prtsc apps capslock numlock scrolllock`, or
`vkXX` (hex virtual-key code). Case, `_` and `-` are ignored.

## Logging

Default `%LOCALAPPDATA%\LockHook\LockHook.log` : start/stop, the config in use, 
reloads and config errors, locks and lock failures, and startup warnings
(Scancode Map missing, `DisableLockWorkstation` still set, not elevated).

## Lock triggers to know about

With no policy involved, Windows' own lock paths work as usual: Ctrl+Alt+Del
→ Lock, Start → Lock, sign-in after sleep/hibernate, idle timeout and screen
saver lock, Dynamic Lock, presence sensing, Remote Desktop disconnect and
smart-card removal policies. LockHook adds the chord and lid close. Win+L no
longer locks anything; that is the point.

If `DisableLockWorkstation=1` is still set (pre-1.0 LockHook builds set it under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System` ), locking
fails; LockHook warns about it. Delete it:

```
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System /v DisableLockWorkstation /f
```

## Limitations

* No Win key on the secure desktop (lock screen, UAC prompts, sign-in): only
  a SYSTEM process on that desktop could hook there.
* Real F23/F24 keys (rare) are treated as Win while `win_keys = true`.
* Programs that ignore injected input (some anti-cheat) don't see Win.
* AutoHotkey counts LockHook's Win as artificial: hotkeys fire on it, but
`GetKeyState(..., "P")` reports it up. Track Win with `~ *LWin` / `~* LWin up` 
  hotkeys instead.

## Building

```
sh gcc-compile.sh     # MSYS2 UCRT64 gcc
cl-compile.bat        # MSVC developer prompt
```

Outputs `LockHook.exe` , `LockHook-test.exe` (test build) and `KeyProbe.exe` .

## Testing

`KeyProbe` is a small window that logs every keyboard message, raw input
( `--noraw` to disable) and, with `--grab` , the keys seen by a copy of SDL
2.32's keyboard-grab hook, with the input source ( `src=hw|inj|post` ) and who
injected a key ( `tag=Probe|LockHook` ).

The test build ( `-DLOCKHOOK_TEST=1` ) acts only on keys KeyProbe injects, never
on the real keyboard, locks nothing, ignores the real config (honours
`--config` ), and exits after 15 s. Examples:

```
KeyProbe --log out.log --grab --selftest f24lh --spawn-before LockHook-test.exe
KeyProbe --log out.log --selftest chord --spawn-before LockHook-test.exe
LockHook-test --config my.ini      # logging and live reload
```

Sequences: `l` , `winl` , `win` , `f24l` (Win+L under the Scancode Map), `f24lh` 
(then a plain H), `f24` , `chord` (F24+RAlt+Backspace).

Things learned while testing, which the code relies on:
* A physical L after a physical Win is taken by Windows even if every LL hook
  swallows it; a key-up for it still arrives outside the hook chain.
* With the Scancode Map, an injected Win plus a physical L is delivered to the
  app and doesn't lock, with `DisableLockWorkstation` 0 (tested on a real
  keyboard, also under Moonlight's grab).
* SDL 2.32's grab hook eats only Win/Alt/Ctrl/Tab/Esc (and AltGr's fake LCtrl)
  and passes everything else.
* A window registered for raw keyboard input stops its own thread's LL hook
  being called while it is foreground (unless another process's hook passes
  the key on). KeyProbe turns raw input off under `--grab` for that reason.
* Raw input never sees keys an LL hook ate.
