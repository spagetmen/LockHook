// LockHook: turns the Scancode-Map-remapped Win keys back into Win, locks the
// workstation on a configurable chord or lid close. See README.md and --help.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define COUNT(a) (sizeof (a) / sizeof (a)[0])

// Bounded copy/append: always terminated; false if truncated.
static bool wcopy(wchar_t *dst, size_t cap, const wchar_t *src)
{
    if (cap == 0u) {
        return false;
    }
    const size_t n = wcslen(src);
    const size_t k = (n < cap) ? n : (cap - 1u);
    (void)memcpy(dst, src, k * sizeof(wchar_t));
    dst[k] = L'\0';
    return k == n;
}

static bool wappend(wchar_t *dst, size_t cap, const wchar_t *src)
{
    const size_t len = wcsnlen(dst, cap);
    return (len < cap) && wcopy(dst + len, cap - len, src);
}

#define LOCKHOOK_VERSION L"1.0.0"

// Test build (-DLOCKHOOK_TEST=1), driven by KeyProbe: keys injected by
// KeyProbe count as physical, the config file is ignored, nothing is logged
// or locked, and it exits after TEST_RUN_MS.
#ifndef LOCKHOOK_TEST
#define LOCKHOOK_TEST 0
#endif

// Scan codes. Win keys are E0-prefixed 0x5B/0x5C; the Scancode Map makes them
// 0x76 (F24) and 0x6E (F23), keys few keyboards have. In a Scancode Map entry
// the E0 prefix is the high byte. Values from the USB HID to PS/2 scan code
// translation table (Microsoft, "Keyboard Scan Code Specification").
#define SC_LWIN        0xE05Bu
#define SC_RWIN        0xE05Cu
#define SC_REMAP_LWIN  0x0076u   // F24
#define SC_REMAP_RWIN  0x006Eu   // F23
#define VK_REMAP_LWIN  VK_F24
#define VK_REMAP_RWIN  VK_F23

#define REINJECT_TAG   ((ULONG_PTR)0x4C4B484Bu)  // dwExtraInfo 'LKHK' on our SendInput
#define KEYPROBE_TAG   ((ULONG_PTR)0x4B505242u)  // dwExtraInfo 'KPRB' from KeyProbe

#define HOOK_REFRESH_MS   5000u   // reinstall: stay first in the LL hook chain
#define HOOK_REASSERT_MS  300u    // reinstall this long after a foreground change
#define LOCK_DEBOUNCE_MS  3000u
#define TEST_RUN_MS       15000u

#define MSG_LOCK    (WM_APP + 1)  // wParam: LOCK_SRC_*
#define MSG_RELOAD  (WM_APP + 2)
enum { LOCK_SRC_CHORD, LOCK_SRC_LID };

#define TASK_NAME   L"LockHook"
#define SID_USERS   L"S-1-5-32-545"   // BUILTIN\Users, for --install-all-profiles

#if LOCKHOOK_TEST
#define MUTEX_NAME  L"Local\\LockHookTestSingleton"
#define QUIT_NAME   L"Local\\LockHookTestQuit"
#else
#define MUTEX_NAME  L"Local\\LockHookSingleton"
#define QUIT_NAME   L"Local\\LockHookQuit"
#endif

static const wchar_t KBD_LAYOUT_KEY[] = L"SYSTEM\\CurrentControlSet\\Control\\Keyboard Layout";
static const wchar_t SCANCODE_VALUE[] = L"Scancode Map";
static const wchar_t POLICY_KEY[]     = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";

// GUID_LIDSWITCH_STATE_CHANGE {BA3E0F4D-B817-4094-A2D1-D56379E6A0F3}, from
// the power setting GUIDs in winnt.h/Power docs. Data: DWORD, 0 = closed.
static const GUID k_lid_guid = { 0xBA3E0F4Du, 0xB817u, 0x4094u,
    { 0xA2u, 0xD1u, 0xD5u, 0x63u, 0x79u, 0xE6u, 0xA0u, 0xF3u } };

/* ---------------------------------------------------------------- output */

// Console output for commands. A GUI-subsystem exe has no console: use the
// inherited stdout (pipe/file), else the parent's console, else collect the
// text for a message box (e.g. --help from Explorer).
static HANDLE  g_out = NULL;
static bool    g_out_console = false;
static wchar_t g_out_fallback[24576];
static size_t  g_out_fallback_len = 0;

static void out_init(bool alloc)
{
    HANDLE h = NULL;
    if (alloc) {
        (void)AllocConsole();
        h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    } else {
        h = GetStdHandle(STD_OUTPUT_HANDLE);
        if ((h == NULL) || (h == INVALID_HANDLE_VALUE) ||
            (GetFileType(h) == FILE_TYPE_UNKNOWN)) {
            h = NULL;
            if (AttachConsole(ATTACH_PARENT_PROCESS)) {
                h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            }
        }
    }
    g_out = (h == INVALID_HANDLE_VALUE) ? NULL : h;
    DWORD mode = 0;
    g_out_console = (g_out != NULL) && GetConsoleMode(g_out, &mode);
}

static void outs(const wchar_t *s)
{
    const size_t len = wcslen(s);
    if (g_out == NULL) {
        const size_t room = (sizeof g_out_fallback / sizeof g_out_fallback[0]) - 1u - g_out_fallback_len;
        const size_t n = (len < room) ? len : room;
        (void)memcpy(g_out_fallback + g_out_fallback_len, s, n * sizeof(wchar_t));
        g_out_fallback_len += n;
        g_out_fallback[g_out_fallback_len] = L'\0';
        return;
    }
    if (g_out_console) {
        DWORD done = 0;
        (void)WriteConsoleW(g_out, s, (DWORD)len, &done, NULL);
        return;
    }
    // Pipe or file: UTF-8, in chunks that don't split surrogate pairs.
    size_t pos = 0;
    while (pos < len) {
        size_t n = len - pos;
        if (n > 1024u) {
            n = 1024u;
            if ((s[pos + n - 1u] >= 0xD800u) && (s[pos + n - 1u] <= 0xDBFFu)) {
                --n;
            }
        }
        char buf[1024u * 3u];
        const int b = WideCharToMultiByte(CP_UTF8, 0, s + pos, (int)n, buf, (int)sizeof buf, NULL, NULL);
        if (b > 0) {
            DWORD done = 0;
            (void)WriteFile(g_out, buf, (DWORD)b, &done, NULL);
        }
        pos += n;
    }
}

static void outf(const wchar_t *fmt, ...)
{
    wchar_t buf[4096];
    va_list ap;
    va_start(ap, fmt);
    const int n = vswprintf(buf, sizeof buf / sizeof buf[0], fmt, ap);
    va_end(ap);
    outs((n < 0) ? L"(output line too long)\n" : buf);
}

static void out_finish(bool pause)
{
    if (pause && (g_out != NULL)) {
        outs(L"\nPress Enter to close.");
        HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (in != INVALID_HANDLE_VALUE) {
            wchar_t c[8];
            DWORD got = 0;
            (void)ReadConsoleW(in, c, 8u, &got, NULL);
            (void)CloseHandle(in);
        }
    }
    if ((g_out == NULL) && (g_out_fallback_len > 0u)) {
        (void)MessageBoxW(NULL, g_out_fallback, L"LockHook", MB_OK | MB_ICONINFORMATION);
    }
}

/* --------------------------------------------------------------- logging */

enum { LOG_OFF, LOG_ERROR, LOG_WARN, LOG_INFO, LOG_DEBUG };

static CRITICAL_SECTION g_log_cs;
static HANDLE  g_log = INVALID_HANDLE_VALUE;
static int     g_log_level = LOG_INFO;
static DWORD   g_log_max_bytes = 1024u * 1024u;
static wchar_t g_log_path[MAX_PATH];
static bool    g_report_console = false;   // config messages: console, not log

static bool expand_path(const wchar_t *src, wchar_t out[MAX_PATH])
{
    const DWORD n = ExpandEnvironmentStringsW(src, out, MAX_PATH);
    return (n > 0u) && (n <= MAX_PATH);
}

static bool make_parent_dir(const wchar_t *path)
{
    wchar_t dir[MAX_PATH];
    (void)wcopy(dir, MAX_PATH, path);
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash == NULL) {
        return true;
    }
    *slash = L'\0';
    const int rc = SHCreateDirectoryExW(NULL, dir, NULL);
    return (rc == ERROR_SUCCESS) || (rc == ERROR_ALREADY_EXISTS) || (rc == ERROR_FILE_EXISTS);
}

static void log_open_locked(void)
{
    if (g_log != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
    }
    if ((g_log_level == LOG_OFF) || (g_log_path[0] == L'\0')) {
        return;
    }
    (void)make_parent_dir(g_log_path);
    g_log = CreateFileW(g_log_path, FILE_APPEND_DATA,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void log_configure(int level, const wchar_t *file, DWORD max_kb)
{
    wchar_t path[MAX_PATH];
    if (!expand_path(file, path)) {
        path[0] = L'\0';
    }
    EnterCriticalSection(&g_log_cs);
    const bool reopen = (wcscmp(path, g_log_path) != 0) || (level != g_log_level) ||
                        (g_log == INVALID_HANDLE_VALUE);
    (void)wcopy(g_log_path, MAX_PATH, path);
    g_log_level = level;
    g_log_max_bytes = ((max_kb < 16u) ? 16u : ((max_kb > 1048576u) ? 1048576u : max_kb)) * 1024u;
    if (reopen) {
        log_open_locked();
    }
    LeaveCriticalSection(&g_log_cs);
}

static void log_rotate_locked(void)
{
    LARGE_INTEGER size;
    if ((g_log == INVALID_HANDLE_VALUE) || !GetFileSizeEx(g_log, &size) ||
        (size.QuadPart < (LONGLONG)g_log_max_bytes)) {
        return;
    }
    wchar_t old[MAX_PATH + 8];
    if (swprintf(old, sizeof old / sizeof old[0], L"%ls.old", g_log_path) < 0) {
        return;
    }
    (void)CloseHandle(g_log);
    g_log = INVALID_HANDLE_VALUE;
    (void)MoveFileExW(g_log_path, old, MOVEFILE_REPLACE_EXISTING);
    log_open_locked();
}

static void vlog(int level, const wchar_t *fmt, va_list ap)
{
    static const wchar_t *const names[] = { L"", L"ERROR", L"WARN ", L"INFO ", L"DEBUG" };
    if ((level <= LOG_OFF) || (level > LOG_DEBUG)) {
        return;
    }
    EnterCriticalSection(&g_log_cs);
    if ((level <= g_log_level) && (g_log != INVALID_HANDLE_VALUE)) {
        SYSTEMTIME t;
        GetLocalTime(&t);
        wchar_t line[2048];
        const int p = swprintf(line, 64u, L"%04u-%02u-%02u %02u:%02u:%02u.%03u %ls ",
                               t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
                               t.wSecond, t.wMilliseconds, names[level]);
        if (p > 0) {
            const size_t room = (sizeof line / sizeof line[0]) - (size_t)p - 2u;
            if (vswprintf(line + p, room, fmt, ap) < 0) {
                (void)wcopy(line + p, room, L"(log message too long)");
            }
            (void)wappend(line, COUNT(line), L"\r\n");
            char utf8[sizeof line / sizeof line[0] * 3u];
            const int b = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, (int)sizeof utf8, NULL, NULL);
            if (b > 1) {
                DWORD done = 0;
                (void)WriteFile(g_log, utf8, (DWORD)(b - 1), &done, NULL);
            }
            log_rotate_locked();
        }
    }
    LeaveCriticalSection(&g_log_cs);
}

static void log_msg(int level, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog(level, fmt, ap);
    va_end(ap);
}

// Config diagnostics: to the console for --check-config, else to the log.
static void report(int level, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (g_report_console) {
        static const wchar_t *const tags[] = { L"", L"error: ", L"warning: ", L"", L"" };
        wchar_t buf[1024];
        if (vswprintf(buf, sizeof buf / sizeof buf[0], fmt, ap) < 0) {
            (void)wcopy(buf, COUNT(buf), L"(message too long)");
        }
        outf(L"%ls%ls\n", tags[(level >= LOG_ERROR && level <= LOG_DEBUG) ? level : 0], buf);
    } else {
        vlog(level, fmt, ap);
    }
    va_end(ap);
}

/* ---------------------------------------------------------------- config */

#define MAX_BINDS   16
#define MAX_GROUPS  8
#define MAX_ALTS    8
#define CHORD_TEXT  128

typedef struct { uint8_t vk[MAX_ALTS]; size_t n; } key_group;
typedef struct { key_group g[MAX_GROUPS]; size_t n; wchar_t text[CHORD_TEXT]; } chord;

typedef struct {
    chord   bind[MAX_BINDS];
    size_t  nbind;
    bool    remap_win;
    bool    lid_lock;
    int     log_level;
    wchar_t log_file[MAX_PATH];
    DWORD   log_max_kb;
    wchar_t path[MAX_PATH];     // file it came from; empty: built-in defaults
    FILETIME stamp;             // its last-write time, to skip no-op reloads
} config;

static config g_cfg;

static const wchar_t DEFAULT_BIND[]     = L"win + ralt + back";
static const wchar_t DEFAULT_LOG_FILE[] = L"%LOCALAPPDATA%\\LockHook\\LockHook.log";

static const wchar_t DEFAULT_INI[] =
    L"; LockHook configuration. Changes apply while LockHook runs.\r\n"
    L"; Lookup order: --config PATH, %APPDATA%\\LockHook\\LockHook.ini,\r\n"
    L"; %ProgramData%\\LockHook\\LockHook.ini; the first one found is used whole.\r\n"
    L"; Save as ASCII/ANSI or UTF-16 (Windows INI API); not UTF-8 with BOM.\r\n"
    L"\r\n"
    L"[lock]\r\n"
    L"; Chord that locks the workstation: groups joined by \"+\", alternatives\r\n"
    L"; by \"|\". All groups held; the last group is the key that fires it and\r\n"
    L"; is swallowed. Repeat \"bind\" for more chords.\r\n"
    L"; Names: win alt ctrl shift (either side), lwin rwin lalt ralt lctrl rctrl\r\n"
    L"; lshift rshift, a-z, 0-9, f1-f24, back tab enter esc space pause ins del\r\n"
    L"; home end pgup pgdn left up right down prtsc apps capslock numlock\r\n"
    L"; scrolllock, or vkXX (hex virtual-key code). Case and _ are ignored.\r\n"
    L"bind = win + ralt + back\r\n"
    L";bind = win + alt + back|p\r\n"
    L"\r\n"
    L"; Laptop lid closed: lock or ignore.\r\n"
    L"lid_close = lock\r\n"
    L"\r\n"
    L"[remap]\r\n"
    L"; Turn F24/F23 from the Scancode Map back into LWin/RWin.\r\n"
    L"win_keys = true\r\n"
    L"\r\n"
    L"[log]\r\n"
    L"; off, error, warn, info or debug\r\n"
    L"level = info\r\n"
    L"file = %LOCALAPPDATA%\\LockHook\\LockHook.log\r\n"
    L"; rotated to <file>.old beyond this size\r\n"
    L"max_kb = 1024\r\n";

typedef struct { const wchar_t *name; uint8_t vk[2]; } named_key;

// Names are compared after lowercasing and dropping '_', '-' and spaces.
static const named_key k_named[] = {
    { L"win",   { VK_LWIN, VK_RWIN } },         { L"lwin",  { VK_LWIN, 0 } },
    { L"rwin",  { VK_RWIN, 0 } },
    { L"alt",   { VK_LMENU, VK_RMENU } },       { L"lalt",  { VK_LMENU, 0 } },
    { L"ralt",  { VK_RMENU, 0 } },
    { L"ctrl",  { VK_LCONTROL, VK_RCONTROL } }, { L"lctrl", { VK_LCONTROL, 0 } },
    { L"rctrl", { VK_RCONTROL, 0 } },
    { L"shift", { VK_LSHIFT, VK_RSHIFT } },     { L"lshift", { VK_LSHIFT, 0 } },
    { L"rshift", { VK_RSHIFT, 0 } },
    { L"back",  { VK_BACK, 0 } },     { L"backspace", { VK_BACK, 0 } },
    { L"tab",   { VK_TAB, 0 } },      { L"enter", { VK_RETURN, 0 } },
    { L"return", { VK_RETURN, 0 } },  { L"esc",   { VK_ESCAPE, 0 } },
    { L"escape", { VK_ESCAPE, 0 } },  { L"space", { VK_SPACE, 0 } },
    { L"pause", { VK_PAUSE, 0 } },    { L"ins",   { VK_INSERT, 0 } },
    { L"insert", { VK_INSERT, 0 } },  { L"del",   { VK_DELETE, 0 } },
    { L"delete", { VK_DELETE, 0 } },  { L"home",  { VK_HOME, 0 } },
    { L"end",   { VK_END, 0 } },      { L"pgup",  { VK_PRIOR, 0 } },
    { L"pageup", { VK_PRIOR, 0 } },   { L"pgdn",  { VK_NEXT, 0 } },
    { L"pagedown", { VK_NEXT, 0 } },  { L"left",  { VK_LEFT, 0 } },
    { L"up",    { VK_UP, 0 } },       { L"right", { VK_RIGHT, 0 } },
    { L"down",  { VK_DOWN, 0 } },     { L"prtsc", { VK_SNAPSHOT, 0 } },
    { L"printscreen", { VK_SNAPSHOT, 0 } }, { L"apps", { VK_APPS, 0 } },
    { L"menu",  { VK_APPS, 0 } },     { L"capslock", { VK_CAPITAL, 0 } },
    { L"numlock", { VK_NUMLOCK, 0 } }, { L"scrolllock", { VK_SCROLL, 0 } },
};

static wchar_t lower_w(wchar_t c)
{
    return ((c >= L'A') && (c <= L'Z')) ? (wchar_t)(c - L'A' + L'a') : c;
}

static bool is_space_w(wchar_t c)
{
    return (c == L' ') || (c == L'\t') || (c == L'\r') || (c == L'\n');
}

static int hex_digit(wchar_t c)
{
    if ((c >= L'0') && (c <= L'9')) { return (int)(c - L'0'); }
    if ((c >= L'a') && (c <= L'f')) { return (int)(c - L'a') + 10; }
    return -1;
}

static bool group_add(key_group *g, uint8_t vk)
{
    for (size_t i = 0; i < g->n; ++i) {
        if (g->vk[i] == vk) {
            return true;
        }
    }
    if (g->n >= MAX_ALTS) {
        return false;
    }
    g->vk[g->n++] = vk;
    return true;
}

// Adds the key(s) named by tok[0..len) to g. False: unknown name or full.
static bool group_add_name(key_group *g, const wchar_t *tok, size_t len)
{
    wchar_t n[24];
    size_t k = 0;
    for (size_t i = 0; i < len; ++i) {
        const wchar_t c = lower_w(tok[i]);
        if ((c == L'_') || (c == L'-') || is_space_w(c)) {
            continue;
        }
        if (k + 1u >= sizeof n / sizeof n[0]) {
            return false;
        }
        n[k++] = c;
    }
    n[k] = L'\0';
    if (k == 1u) {
        if ((n[0] >= L'a') && (n[0] <= L'z')) { return group_add(g, (uint8_t)('A' + (n[0] - L'a'))); }
        if ((n[0] >= L'0') && (n[0] <= L'9')) { return group_add(g, (uint8_t)('0' + (n[0] - L'0'))); }
    }
    if ((n[0] == L'f') && (k >= 2u) && (k <= 3u)) {
        int num = 0;
        bool digits = true;
        for (size_t i = 1; i < k; ++i) {
            if ((n[i] < L'0') || (n[i] > L'9')) { digits = false; break; }
            num = num * 10 + (int)(n[i] - L'0');
        }
        if (digits && (num >= 1) && (num <= 24)) {
            return group_add(g, (uint8_t)(VK_F1 + num - 1));
        }
    }
    if ((k == 4u) && (n[0] == L'v') && (n[1] == L'k')) {
        const int hi = hex_digit(n[2]);
        const int lo = hex_digit(n[3]);
        const int vk = (hi < 0 || lo < 0) ? 0 : (hi * 16 + lo);
        return (vk > 0) && (vk < 0xFF) && group_add(g, (uint8_t)vk);
    }
    for (size_t i = 0; i < sizeof k_named / sizeof k_named[0]; ++i) {
        if (wcscmp(n, k_named[i].name) == 0) {
            return group_add(g, k_named[i].vk[0]) &&
                   ((k_named[i].vk[1] == 0u) || group_add(g, k_named[i].vk[1]));
        }
    }
    return false;
}

// "win + alt + back|p": '+' separates groups, '|' alternatives; ( ) ignored.
static bool parse_chord(const wchar_t *text, chord *c, wchar_t *err, size_t errlen)
{
    (void)memset(c, 0, sizeof *c);
    if (wcslen(text) >= CHORD_TEXT) {
        (void)swprintf(err, errlen, L"chord longer than %d characters", CHORD_TEXT - 1);
        return false;
    }
    (void)wcopy(c->text, CHORD_TEXT, text);
    const wchar_t *p = text;
    for (;;) {
        if (c->n >= MAX_GROUPS) {
            (void)swprintf(err, errlen, L"more than %d keys in a chord", MAX_GROUPS);
            return false;
        }
        key_group *g = &c->g[c->n];
        for (;;) {
            while (is_space_w(*p) || (*p == L'(') || (*p == L')')) { ++p; }
            const wchar_t *start = p;
            while ((*p != L'\0') && (*p != L'+') && (*p != L'|') && (*p != L'(') && (*p != L')')) { ++p; }
            size_t len = (size_t)(p - start);
            while ((len > 0u) && is_space_w(start[len - 1u])) { --len; }
            while ((*p == L'(') || (*p == L')') || is_space_w(*p)) { ++p; }
            if (len == 0u) {
                (void)swprintf(err, errlen, L"empty key name");
                return false;
            }
            if (!group_add_name(g, start, len)) {
                (void)swprintf(err, errlen, L"unknown key \"%.*ls\" (or more than %d alternatives)",
                               (int)len, start, MAX_ALTS);
                return false;
            }
            if (*p != L'|') {
                break;
            }
            ++p;
        }
        ++c->n;
        if (*p == L'\0') {
            return true;
        }
        ++p;   // '+'
    }
}

static bool parse_bool(const wchar_t *v, bool *out)
{
    if (!_wcsicmp(v, L"true") || !_wcsicmp(v, L"yes") || !_wcsicmp(v, L"on") || !wcscmp(v, L"1")) {
        *out = true;
        return true;
    }
    if (!_wcsicmp(v, L"false") || !_wcsicmp(v, L"no") || !_wcsicmp(v, L"off") || !wcscmp(v, L"0")) {
        *out = false;
        return true;
    }
    return false;
}

static void config_defaults(config *c)
{
    (void)memset(c, 0, sizeof *c);
    wchar_t err[128];
    (void)parse_chord(DEFAULT_BIND, &c->bind[0], err, sizeof err / sizeof err[0]);
    c->nbind      = 1u;
    c->remap_win  = true;
    c->lid_lock   = true;
    c->log_level  = LOG_INFO;
    c->log_max_kb = 1024u;
    (void)wcopy(c->log_file, MAX_PATH, DEFAULT_LOG_FILE);
}

static bool file_exists(const wchar_t *path)
{
    const DWORD a = GetFileAttributesW(path);
    return (a != INVALID_FILE_ATTRIBUTES) && ((a & FILE_ATTRIBUTE_DIRECTORY) == 0u);
}

static bool file_stamp(const wchar_t *path, FILETIME *out)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &d)) {
        return false;
    }
    *out = d.ftLastWriteTime;
    return true;
}

// Candidate config files, in lookup order.
static size_t config_candidates(wchar_t out[2][MAX_PATH])
{
    size_t n = 0;
    if (expand_path(L"%APPDATA%\\LockHook\\LockHook.ini", out[n])) { ++n; }
    if (expand_path(L"%ProgramData%\\LockHook\\LockHook.ini", out[n])) { ++n; }
    return n;
}

static void resolve_config(const wchar_t *override, wchar_t out[MAX_PATH])
{
    out[0] = L'\0';
    if (override != NULL) {
        if (GetFullPathNameW(override, MAX_PATH, out, NULL) >= MAX_PATH) {
            out[0] = L'\0';
        }
        return;
    }
    wchar_t cand[2][MAX_PATH];
    const size_t n = config_candidates(cand);
    for (size_t i = 0; i < n; ++i) {
        if (file_exists(cand[i])) {
            (void)wcopy(out, MAX_PATH, cand[i]);
            return;
        }
    }
}

static wchar_t g_ini_buf[32768];

// Splits "key = value ; comment" in place. False for blank/comment lines.
static bool split_line(wchar_t *line, wchar_t **key, wchar_t **val)
{
    while (is_space_w(*line)) { ++line; }
    if ((*line == L'\0') || (*line == L';') || (*line == L'#')) {
        return false;
    }
    wchar_t *eq = wcschr(line, L'=');
    if (eq == NULL) {
        *key = line;
        *val = NULL;
        return true;
    }
    *eq = L'\0';
    wchar_t *v = eq + 1;
    for (wchar_t *q = v; *q != L'\0'; ++q) {   // inline comment: ';' or '#' after whitespace
        if (((*q == L';') || (*q == L'#')) && ((q == v) || is_space_w(q[-1]))) {
            *q = L'\0';
            break;
        }
    }
    for (wchar_t *k = line + wcslen(line); (k > line) && is_space_w(k[-1]); --k) { k[-1] = L'\0'; }
    while (is_space_w(*v)) { ++v; }
    for (wchar_t *k = v + wcslen(v); (k > v) && is_space_w(k[-1]); --k) { k[-1] = L'\0'; }
    *key = line;
    *val = v;
    return true;
}

// Returns the number of errors; c holds the result only when it is 0.
static int parse_section(const wchar_t *path, const wchar_t *section, config *c, bool *saw_bind)
{
    const DWORD got = GetPrivateProfileSectionW(section, g_ini_buf,
                                                (DWORD)(sizeof g_ini_buf / sizeof g_ini_buf[0]), path);
    if (got >= (DWORD)(sizeof g_ini_buf / sizeof g_ini_buf[0]) - 2u) {
        report(LOG_ERROR, L"[%ls]: section too large", section);
        return 1;
    }
    int errors = 0;
    for (wchar_t *line = g_ini_buf; *line != L'\0'; line += wcslen(line) + 1u) {
        wchar_t *key = NULL;
        wchar_t *val = NULL;
        wchar_t copy[512];
        (void)wcopy(copy, COUNT(copy), line);
        if (!split_line(copy, &key, &val)) {
            continue;
        }
        if (val == NULL) {
            report(LOG_ERROR, L"[%ls] %ls: expected key = value", section, key);
            ++errors;
            continue;
        }
        bool ok = true;
        bool known = true;
        if (!_wcsicmp(section, L"lock") && !_wcsicmp(key, L"bind")) {
            if (!*saw_bind) {   // a file's binds replace the default
                c->nbind = 0u;
                *saw_bind = true;
            }
            wchar_t err[160];
            if (c->nbind >= MAX_BINDS) {
                report(LOG_ERROR, L"[lock] more than %d binds", MAX_BINDS);
                ++errors;
            } else if (!parse_chord(val, &c->bind[c->nbind], err, sizeof err / sizeof err[0])) {
                report(LOG_ERROR, L"[lock] bind = %ls: %ls", val, err);
                ++errors;
            } else {
                ++c->nbind;
            }
            continue;
        } else if (!_wcsicmp(section, L"lock") && !_wcsicmp(key, L"lid_close")) {
            if (!_wcsicmp(val, L"lock")) { c->lid_lock = true; }
            else if (!_wcsicmp(val, L"ignore")) { c->lid_lock = false; }
            else { ok = false; }
        } else if (!_wcsicmp(section, L"remap") && !_wcsicmp(key, L"win_keys")) {
            ok = parse_bool(val, &c->remap_win);
        } else if (!_wcsicmp(section, L"log") && !_wcsicmp(key, L"level")) {
            static const wchar_t *const lv[] = { L"off", L"error", L"warn", L"info", L"debug" };
            ok = false;
            for (int i = 0; i < 5; ++i) {
                if (!_wcsicmp(val, lv[i])) { c->log_level = i; ok = true; }
            }
        } else if (!_wcsicmp(section, L"log") && !_wcsicmp(key, L"file")) {
            ok = (val[0] != L'\0') && (wcslen(val) < MAX_PATH);
            if (ok) { (void)wcopy(c->log_file, MAX_PATH, val); }
        } else if (!_wcsicmp(section, L"log") && !_wcsicmp(key, L"max_kb")) {
            wchar_t *end = NULL;
            const unsigned long v = wcstoul(val, &end, 10);
            ok = (end != val) && (*end == L'\0') && (v >= 16ul) && (v <= 1048576ul);
            if (ok) { c->log_max_kb = (DWORD)v; }
        } else {
            known = false;
        }
        if (!known) {
            report(LOG_WARN, L"[%ls] %ls: unknown setting, ignored", section, key);
        } else if (!ok) {
            report(LOG_ERROR, L"[%ls] %ls = %ls: invalid value", section, key, val);
            ++errors;
        }
    }
    return errors;
}

// Loads the config into *out. On errors *out is untouched and false returned.
static bool load_config(const wchar_t *override, config *out)
{
    static config c;
    config_defaults(&c);
    resolve_config(override, c.path);
    if (c.path[0] == L'\0') {
        if (override != NULL) {
            report(LOG_ERROR, L"bad config path: %ls", override);
            return false;
        }
        *out = c;
        return true;
    }
    if (!file_exists(c.path)) {
        report(LOG_ERROR, L"config file not found: %ls", c.path);
        return false;
    }
    (void)file_stamp(c.path, &c.stamp);

    int errors = 0;
    DWORD got = GetPrivateProfileSectionNamesW(g_ini_buf, (DWORD)(sizeof g_ini_buf / sizeof g_ini_buf[0]), c.path);
    for (const wchar_t *s = g_ini_buf; (got > 0u) && (*s != L'\0'); s += wcslen(s) + 1u) {
        if (_wcsicmp(s, L"lock") && _wcsicmp(s, L"remap") && _wcsicmp(s, L"log")) {
            report(LOG_WARN, L"[%ls]: unknown section, ignored", s);
        }
    }
    bool saw_bind = false;
    errors += parse_section(c.path, L"lock", &c, &saw_bind);
    errors += parse_section(c.path, L"remap", &c, &saw_bind);
    errors += parse_section(c.path, L"log", &c, &saw_bind);
    if (saw_bind && (c.nbind == 0u) && (errors == 0)) {
        report(LOG_WARN, L"no valid binds: the lock chord is disabled");
    }
    if (errors > 0) {
        report(LOG_ERROR, L"%ls: %d error(s), config not applied", c.path, errors);
        return false;
    }
    *out = c;
    return true;
}

/* ------------------------------------------------------- system queries */

static bool is_elevated(void)
{
    HANDLE tok = NULL;
    TOKEN_ELEVATION el = { 0 };
    DWORD sz = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return false;
    }
    const BOOL ok = GetTokenInformation(tok, TokenElevation, &el, (DWORD)sizeof el, &sz);
    (void)CloseHandle(tok);
    return ok && (el.TokenIsElevated != 0u);
}

// DisableLockWorkstation=1 (left behind by pre-1.0 LockHook builds) makes LockWorkStation fail.
static bool lock_policy_set(void)
{
    const HKEY roots[] = { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE };
    for (size_t i = 0; i < 2u; ++i) {
        DWORD v = 0;
        DWORD sz = (DWORD)sizeof v;
        if ((RegGetValueW(roots[i], POLICY_KEY, L"DisableLockWorkstation", RRF_RT_REG_DWORD,
                          NULL, &v, &sz) == ERROR_SUCCESS) && (v != 0u)) {
            return true;
        }
    }
    return false;
}

/* ---------------------------------------------------------- scancode map */

// Value layout (MS "Keyboard and mouse class drivers", Scancode Map): DWORD
// version 0, DWORD flags 0, DWORD entry count including the terminator, then
// per entry a WORD new scan code and a WORD original scan code, then a zero
// DWORD terminator. Little-endian.
#define SC_MAX_ENTRIES 128

typedef struct { uint16_t to; uint16_t from; } sc_entry;
typedef struct { sc_entry e[SC_MAX_ENTRIES]; size_t n; bool present; } sc_map;
enum { SCMAP_OK, SCMAP_MALFORMED, SCMAP_ERROR };
enum { SCSTATE_NONE, SCSTATE_PARTIAL, SCSTATE_INSTALLED };

static uint32_t rd32(const BYTE *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int sc_read(sc_map *m, BYTE *raw, DWORD *rawlen)
{
    (void)memset(m, 0, sizeof *m);
    DWORD len = *rawlen;
    const LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE, KBD_LAYOUT_KEY, SCANCODE_VALUE,
                                 RRF_RT_REG_BINARY, NULL, raw, &len);
    if (rc == ERROR_FILE_NOT_FOUND) {
        *rawlen = 0u;
        return SCMAP_OK;
    }
    if (rc != ERROR_SUCCESS) {
        *rawlen = 0u;
        return SCMAP_ERROR;
    }
    *rawlen = len;
    m->present = true;
    if (len < 16u) {
        return SCMAP_MALFORMED;
    }
    const uint32_t count = rd32(raw + 8);
    if ((rd32(raw) != 0u) || (rd32(raw + 4) != 0u) || (count < 1u) ||
        (count - 1u > SC_MAX_ENTRIES) || (len != 12u + 4u * count) ||
        (rd32(raw + 12u + 4u * (count - 1u)) != 0u)) {
        return SCMAP_MALFORMED;
    }
    for (uint32_t i = 0; i + 1u < count; ++i) {
        const BYTE *p = raw + 12u + 4u * i;
        m->e[m->n].to   = (uint16_t)(p[0] | (p[1] << 8));
        m->e[m->n].from = (uint16_t)(p[2] | (p[3] << 8));
        ++m->n;
    }
    return SCMAP_OK;
}

static int sc_state(const sc_map *m)
{
    bool l = false;
    bool r = false;
    for (size_t i = 0; i < m->n; ++i) {
        l = l || ((m->e[i].from == SC_LWIN) && (m->e[i].to == SC_REMAP_LWIN));
        r = r || ((m->e[i].from == SC_RWIN) && (m->e[i].to == SC_REMAP_RWIN));
    }
    return (l && r) ? SCSTATE_INSTALLED : ((l || r) ? SCSTATE_PARTIAL : SCSTATE_NONE);
}

static void sc_name(uint16_t sc, wchar_t *buf, int cch)
{
    if (sc == 0u) {
        (void)wcopy(buf, (size_t)cch, L"(disabled)");
        return;
    }
    const LONG lp = (LONG)(((uint32_t)(sc & 0xFFu) << 16) | (((sc & 0xFF00u) == 0xE000u) ? (1u << 24) : 0u));
    if (GetKeyNameTextW(lp, buf, cch) <= 0) {
        const UINT vk = MapVirtualKeyW(sc, MAPVK_VSC_TO_VK_EX);   // no names for F13-F24
        if ((vk >= VK_F1) && (vk <= VK_F24)) {
            (void)swprintf(buf, (size_t)cch, L"F%u", vk - VK_F1 + 1u);
        } else {
            (void)wcopy(buf, (size_t)cch, L"?");
        }
    }
}

static void sc_print(const sc_map *m, const wchar_t *indent)
{
    if (m->n == 0u) {
        outf(L"%ls(no entries)\n", indent);
        return;
    }
    for (size_t i = 0; i < m->n; ++i) {
        wchar_t a[64];
        wchar_t b[64];
        sc_name(m->e[i].from, a, 64);
        sc_name(m->e[i].to, b, 64);
        outf(L"%ls0x%04X %-16ls -> 0x%04X %ls\n", indent, (unsigned)m->e[i].from, a, (unsigned)m->e[i].to, b);
    }
}

// %ProgramData%\LockHook\backups\<name>-<timestamp>.<ext>, directory created.
static bool backup_path(const wchar_t *name, const wchar_t *ext, wchar_t out[MAX_PATH])
{
    SYSTEMTIME t;
    GetLocalTime(&t);
    wchar_t tmpl[MAX_PATH];
    return (swprintf(tmpl, MAX_PATH, L"%%ProgramData%%\\LockHook\\backups\\%ls-%04u%02u%02u-%02u%02u%02u.%ls",
                     name, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, ext) > 0) &&
           expand_path(tmpl, out) && make_parent_dir(out);
}

// Writes UTF-16LE text with a BOM to a new file.
static bool write_utf16_file(const wchar_t *path, const wchar_t *text, size_t len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        return false;
    }
    const wchar_t bom = 0xFEFFu;
    DWORD done = 0;
    const bool ok = WriteFile(f, &bom, (DWORD)sizeof bom, &done, NULL) &&
                    WriteFile(f, text, (DWORD)(len * sizeof(wchar_t)), &done, NULL) &&
                    (done == (DWORD)(len * sizeof(wchar_t)));
    (void)CloseHandle(f);
    return ok;
}

// Saves the current value as a .reg file that restores it (reg import FILE).
static bool sc_backup(const BYTE *raw, DWORD rawlen, bool present, wchar_t out[MAX_PATH])
{
    if (!backup_path(L"scancode-map", L"reg", out)) {
        return false;
    }
    static wchar_t text[16384];   // 4096 raw bytes at 3 chars each, plus header
    int n = swprintf(text, sizeof text / sizeof text[0],
                     L"Windows Registry Editor Version 5.00\r\n\r\n"
                     L"; Scancode Map before LockHook changed it. Restore: reg import \"this file\"\r\n"
                     L"; (elevated), then reboot.\r\n[HKEY_LOCAL_MACHINE\\%ls]\r\n\"%ls\"=",
                     KBD_LAYOUT_KEY, SCANCODE_VALUE);
    if (n < 0) {
        return false;
    }
    size_t len = (size_t)n;
    if (!present) {
        n = swprintf(text + len, sizeof text / sizeof text[0] - len, L"-\r\n");
        if (n < 0) { return false; }
        len += (size_t)n;
    } else {
        n = swprintf(text + len, sizeof text / sizeof text[0] - len, L"hex:");
        if (n < 0) { return false; }
        len += (size_t)n;
        for (DWORD i = 0; i < rawlen; ++i) {
            n = swprintf(text + len, sizeof text / sizeof text[0] - len,
                         (i + 1u < rawlen) ? L"%02x," : L"%02x\r\n", (unsigned)raw[i]);
            if (n < 0) { return false; }
            len += (size_t)n;
        }
    }
    return write_utf16_file(out, text, len);   // .reg files are UTF-16LE
}

static bool sc_write(const sc_map *m)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KBD_LAYOUT_KEY, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc;
    if (m->n == 0u) {
        rc = RegDeleteValueW(k, SCANCODE_VALUE);
        if (rc == ERROR_FILE_NOT_FOUND) { rc = ERROR_SUCCESS; }
    } else {
        BYTE raw[12u + 4u * (SC_MAX_ENTRIES + 1u)];
        (void)memset(raw, 0, sizeof raw);
        const uint32_t count = (uint32_t)m->n + 1u;
        raw[8]  = (BYTE)(count & 0xFFu);
        raw[9]  = (BYTE)((count >> 8) & 0xFFu);
        for (size_t i = 0; i < m->n; ++i) {
            BYTE *p = raw + 12u + 4u * i;
            p[0] = (BYTE)(m->e[i].to & 0xFFu);
            p[1] = (BYTE)(m->e[i].to >> 8);
            p[2] = (BYTE)(m->e[i].from & 0xFFu);
            p[3] = (BYTE)(m->e[i].from >> 8);
        }
        rc = RegSetValueExW(k, SCANCODE_VALUE, 0, REG_BINARY, raw, 12u + 4u * count);
    }
    (void)RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

// Install or remove LockHook's two entries, keeping every other entry.
// 0: changed or nothing to do; nonzero: refused or failed (nothing written).
static int scancode_apply(bool install)
{
    static BYTE raw[4096];
    DWORD rawlen = (DWORD)sizeof raw;
    static sc_map cur;
    static sc_map next;
    const int rc = sc_read(&cur, raw, &rawlen);
    outf(L"Scancode Map (HKLM\\%ls):\n", KBD_LAYOUT_KEY);
    if (rc == SCMAP_ERROR) {
        outs(L"  cannot read it; nothing changed.\n");
        return 2;
    }
    if (rc == SCMAP_MALFORMED) {
        outs(L"  present but malformed; not touching it. Raw bytes:\n  ");
        for (DWORD i = 0; i < rawlen; ++i) { outf(L"%02x ", (unsigned)raw[i]); }
        outs(L"\n");
        return 2;
    }
    outs(cur.present ? L"  current:\n" : L"  current: (not set)\n");
    if (cur.present) { sc_print(&cur, L"    "); }

    next = cur;
    next.n = 0u;
    for (size_t i = 0; i < cur.n; ++i) {
        const sc_entry e = cur.e[i];
        const bool ours = ((e.from == SC_LWIN) && (e.to == SC_REMAP_LWIN)) ||
                          ((e.from == SC_RWIN) && (e.to == SC_REMAP_RWIN));
        if (install && ((e.from == SC_LWIN) || (e.from == SC_RWIN))) {
            continue;   // replaced by ours below
        }
        if (install && ((e.to == SC_REMAP_LWIN) || (e.to == SC_REMAP_RWIN))) {
            outf(L"  refusing: another key (0x%04X) already maps to F24/F23, which LockHook\n"
                 L"  would turn into Win. Remove that entry first. Nothing changed.\n", e.from);
            return 3;
        }
        if (!install && ours) {
            continue;
        }
        next.e[next.n++] = e;
    }
    if (install) {
        if (next.n + 2u > SC_MAX_ENTRIES) {
            outs(L"  too many entries; nothing changed.\n");
            return 3;
        }
        next.e[next.n++] = (sc_entry){ SC_REMAP_LWIN, SC_LWIN };
        next.e[next.n++] = (sc_entry){ SC_REMAP_RWIN, SC_RWIN };
    }

    bool same = (next.n == cur.n) && cur.present == (next.n > 0u);
    for (size_t i = 0; same && (i < next.n); ++i) {
        bool found = false;
        for (size_t j = 0; j < cur.n; ++j) {
            found = found || ((cur.e[j].to == next.e[i].to) && (cur.e[j].from == next.e[i].from));
        }
        same = found;
    }
    if (same) {
        outs(install ? L"  LockHook's entries are already installed; nothing to do.\n"
                     : L"  no LockHook entries; nothing to do.\n");
        return 0;
    }
    outs(L"  new:\n");
    sc_print(&next, L"    ");

    wchar_t backup[MAX_PATH];
    if (!sc_backup(raw, rawlen, cur.present, backup)) {
        outs(L"  cannot write a backup; nothing changed.\n");
        return 2;
    }
    outf(L"  backup: %ls\n", backup);
    if (!sc_write(&next)) {
        outf(L"  writing failed (error %lu); nothing changed.\n", GetLastError());
        return 2;
    }
    outs(L"  written. Reboot for it to take effect.\n");
    return 0;
}

static int cmd_scancode_show(void)
{
    static BYTE raw[4096];
    DWORD rawlen = (DWORD)sizeof raw;
    static sc_map m;
    const int rc = sc_read(&m, raw, &rawlen);
    outf(L"Scancode Map (HKLM\\%ls):\n", KBD_LAYOUT_KEY);
    if (rc != SCMAP_OK) {
        outs((rc == SCMAP_MALFORMED) ? L"  present but malformed\n" : L"  cannot read it\n");
        return 2;
    }
    if (!m.present) {
        outs(L"  (not set)\n");
    } else {
        sc_print(&m, L"  ");
    }
    static const wchar_t *const st[] = { L"not installed", L"partly installed", L"installed" };
    outf(L"LockHook Win remap: %ls (changes apply after a reboot)\n", st[sc_state(&m)]);
    return 0;
}

/* ------------------------------------------------------------ processes */

static char   g_tool_out[65536];   // output of the last run_tool, NUL-terminated
static size_t g_tool_len = 0;

// Runs a console tool hidden and captures its output. Returns its exit code,
// or -1 if it could not be run.
static int run_tool(const wchar_t *exe, const wchar_t *args, bool show)
{
    wchar_t cmd[2048];
    if (swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" %ls", exe, args) < 0) {
        return -1;
    }
    SECURITY_ATTRIBUTES sa = { (DWORD)sizeof sa, NULL, TRUE };
    HANDLE rd = NULL;
    HANDLE wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0u)) {
        return -1;
    }
    (void)SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0u);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    (void)memset(&si, 0, sizeof si);
    (void)memset(&pi, 0, sizeof pi);
    si.cb         = (DWORD)sizeof si;
    si.dwFlags    = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError  = wr;
    si.hStdInput  = NULL;
    const BOOL started = CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                                        NULL, NULL, &si, &pi);
    (void)CloseHandle(wr);
    if (!started) {
        (void)CloseHandle(rd);
        return -1;
    }
    char *const text = g_tool_out;
    size_t len = 0;
    for (;;) {
        char buf[1024];
        DWORD got = 0;
        if (!ReadFile(rd, buf, (DWORD)sizeof buf, &got, NULL) || (got == 0u)) {
            break;
        }
        const size_t room = sizeof g_tool_out - 1u - len;
        const size_t n = ((size_t)got < room) ? (size_t)got : room;
        (void)memcpy(text + len, buf, n);
        len += n;
    }
    text[len] = '\0';
    g_tool_len = len;
    (void)CloseHandle(rd);
    (void)WaitForSingleObject(pi.hProcess, 30000u);
    DWORD code = 1u;
    (void)GetExitCodeProcess(pi.hProcess, &code);
    (void)CloseHandle(pi.hProcess);
    (void)CloseHandle(pi.hThread);
    if (show && (len > 0u)) {
        static wchar_t wtext[65536];
        const int w = MultiByteToWideChar(CP_OEMCP, 0, text, (int)len, wtext,
                                          (int)(sizeof wtext / sizeof wtext[0]) - 1);
        if (w > 0) {
            wtext[w] = L'\0';
            outs(L"    ");
            outs(wtext);
        }
    }
    return (int)code;
}

static bool system_tool(const wchar_t *name, wchar_t out[MAX_PATH])
{
    const UINT n = GetSystemDirectoryW(out, MAX_PATH);
    return (n > 0u) && (n < MAX_PATH) && wappend(out, MAX_PATH, L"\\") && wappend(out, MAX_PATH, name);
}

static int schtasks(const wchar_t *args, bool show)
{
    wchar_t exe[MAX_PATH];
    return system_tool(L"schtasks.exe", exe) ? run_tool(exe, args, show) : -1;
}

// Relaunches this exe elevated with the same arguments plus --pause (its own
// console window, kept open). Returns its exit code.
static int relaunch_elevated(int argc, wchar_t **argv)
{
    wchar_t self[MAX_PATH];
    const DWORD sl = GetModuleFileNameW(NULL, self, MAX_PATH);
    if ((sl == 0u) || (sl >= MAX_PATH)) {
        return 2;
    }
    wchar_t params[2048] = L"";
    size_t len = 0;
    for (int i = 1; i < argc; ++i) {
        const bool quote = (argv[i][0] == L'\0') || (wcspbrk(argv[i], L" \t") != NULL);
        const int n = swprintf(params + len, sizeof params / sizeof params[0] - len,
                               quote ? L"\"%ls\" " : L"%ls ", argv[i]);
        if (n < 0) {
            return 2;
        }
        len += (size_t)n;
    }
    if (swprintf(params + len, sizeof params / sizeof params[0] - len, L"--pause") < 0) {
        return 2;
    }
    SHELLEXECUTEINFOW sei;
    (void)memset(&sei, 0, sizeof sei);
    sei.cbSize       = (DWORD)sizeof sei;
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb       = L"runas";
    sei.lpFile       = self;
    sei.lpParameters = params;
    sei.nShow        = SW_SHOWNORMAL;
    outs(L"Administrator rights needed; asking for elevation...\n");
    if (!ShellExecuteExW(&sei) || (sei.hProcess == NULL)) {
        outs((GetLastError() == ERROR_CANCELLED) ? L"Elevation cancelled.\n" : L"Elevation failed.\n");
        return 2;
    }
    (void)WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 2u;
    (void)GetExitCodeProcess(sei.hProcess, &code);
    (void)CloseHandle(sei.hProcess);
    outf(L"Elevated run finished with exit code %lu.\n", code);
    return (int)code;
}

/* ------------------------------------------------------------ installer */

typedef struct { wchar_t *buf; size_t cap; size_t len; bool overflow; } sbuf;

static void sb_add(sbuf *s, const wchar_t *t)
{
    const size_t n = wcslen(t);
    if (s->overflow || (n >= s->cap - s->len)) {
        s->overflow = true;
        return;
    }
    (void)memcpy(s->buf + s->len, t, (n + 1u) * sizeof(wchar_t));
    s->len += n;
}

static void sb_add_xml(sbuf *s, const wchar_t *t)
{
    for (; *t != L'\0'; ++t) {
        switch (*t) {
        case L'&':  sb_add(s, L"&amp;");  break;
        case L'<':  sb_add(s, L"&lt;");   break;
        case L'>':  sb_add(s, L"&gt;");   break;
        case L'"':  sb_add(s, L"&quot;"); break;
        default: {
            const wchar_t c[2] = { *t, L'\0' };
            sb_add(s, c);
            break;
        }
        }
    }
}

static bool current_user_sid(wchar_t *out, size_t cap)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return false;
    }
    BYTE buf[256];
    DWORD sz = 0;
    bool ok = false;
    if (GetTokenInformation(tok, TokenUser, buf, (DWORD)sizeof buf, &sz)) {
        const TOKEN_USER *tu = (const TOKEN_USER *)(const void *)buf;
        wchar_t *s = NULL;
        if (ConvertSidToStringSidW(tu->User.Sid, &s)) {
            ok = wcslen(s) < cap;
            if (ok) { (void)wcopy(out, cap, s); }
            (void)LocalFree(s);
        }
    }
    (void)CloseHandle(tok);
    return ok;
}

// Task Scheduler 1.2 XML: logon trigger, highest available privileges,
// normal priority (default 7 is below normal), no time limit, restart every
// minute on failure. all_users: BUILTIN\Users group principal.
static bool build_task_xml(bool all_users, const wchar_t *sid, const wchar_t *exe, sbuf *s)
{
    sb_add(s, L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
              L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
              L"  <RegistrationInfo><Description>LockHook: Win key remap, lock chord, lid-close lock</Description></RegistrationInfo>\r\n"
              L"  <Triggers><LogonTrigger><Enabled>true</Enabled>");
    if (!all_users) {
        sb_add(s, L"<UserId>"); sb_add_xml(s, sid); sb_add(s, L"</UserId>");
    }
    sb_add(s, L"</LogonTrigger></Triggers>\r\n  <Principals><Principal id=\"Author\">");
    if (all_users) {
        sb_add(s, L"<GroupId>" SID_USERS L"</GroupId>");
    } else {
        sb_add(s, L"<UserId>"); sb_add_xml(s, sid); sb_add(s, L"</UserId><LogonType>InteractiveToken</LogonType>");
    }
    sb_add(s, L"<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
              L"  <Settings>\r\n"
              L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
              L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
              L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
              L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
              L"    <StartWhenAvailable>false</StartWhenAvailable>\r\n"
              L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
              L"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n"
              L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
              L"    <Enabled>true</Enabled>\r\n"
              L"    <Hidden>false</Hidden>\r\n"
              L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
              L"    <WakeToRun>false</WakeToRun>\r\n"
              L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
              L"    <Priority>4</Priority>\r\n"
              L"    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>\r\n"
              L"  </Settings>\r\n"
              L"  <Actions Context=\"Author\"><Exec><Command>");
    sb_add_xml(s, exe);
    sb_add(s, L"</Command></Exec></Actions>\r\n</Task>\r\n");
    return !s->overflow;
}

static bool install_paths(wchar_t dir[MAX_PATH], wchar_t exe[MAX_PATH], wchar_t ini[MAX_PATH])
{
    return expand_path(L"%ProgramFiles%\\LockHook", dir) &&
           expand_path(L"%ProgramFiles%\\LockHook\\LockHook.exe", exe) &&
           expand_path(L"%ProgramData%\\LockHook\\LockHook.ini", ini);
}

static void stop_running(void)
{
    (void)schtasks(L"/End /TN " TASK_NAME, false);
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, QUIT_NAME);
    if (ev != NULL) {
        (void)SetEvent(ev);
        (void)CloseHandle(ev);
    }
}

static int cmd_install(bool all_users, wchar_t *task_xml_only)
{
    wchar_t dir[MAX_PATH];
    wchar_t exe[MAX_PATH];
    wchar_t ini[MAX_PATH];
    wchar_t self[MAX_PATH];
    wchar_t sid[256] = L"";
    static wchar_t xml[8192];
    sbuf s = { xml, sizeof xml / sizeof xml[0], 0u, false };
    const DWORD sl = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!install_paths(dir, exe, ini) || (sl == 0u) || (sl >= MAX_PATH) ||
        (!all_users && !current_user_sid(sid, sizeof sid / sizeof sid[0])) ||
        !build_task_xml(all_users, sid, exe, &s)) {
        outs(L"Cannot work out install paths or user; nothing changed.\n");
        return 2;
    }
    if (task_xml_only != NULL) {   // --task-xml: print only
        outs(xml);
        return 0;
    }

    outf(L"Installing LockHook for %ls.\n", all_users ? L"all users (BUILTIN\\Users)" : L"the current user");
    outs(L"- Stopping any running LockHook\n");
    stop_running();

    outf(L"- Copying to %ls\n", exe);
    if (_wcsicmp(self, exe) != 0) {
        (void)SHCreateDirectoryExW(NULL, dir, NULL);
        bool copied = false;
        for (int i = 0; (i < 25) && !copied; ++i) {   // the old instance may still be exiting
            copied = CopyFileW(self, exe, FALSE) != 0;
            if (!copied) { Sleep(200u); }
        }
        if (!copied) {
            outf(L"  copy failed (error %lu); nothing else changed.\n", GetLastError());
            return 2;
        }
    } else {
        outs(L"  (already running from there)\n");
    }

    if (!file_exists(ini)) {
        outf(L"- Writing default config %ls\n", ini);
        HANDLE f = (make_parent_dir(ini))
                 ? CreateFileW(ini, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL)
                 : INVALID_HANDLE_VALUE;
        char text[sizeof DEFAULT_INI / sizeof DEFAULT_INI[0] * 2u];
        const int n = WideCharToMultiByte(CP_ACP, 0, DEFAULT_INI, -1, text, (int)sizeof text, NULL, NULL);
        DWORD done = 0;
        if ((f == INVALID_HANDLE_VALUE) || (n <= 1) ||
            !WriteFile(f, text, (DWORD)(n - 1), &done, NULL)) {
            outs(L"  could not write it; LockHook will use built-in defaults.\n");
        }
        if (f != INVALID_HANDLE_VALUE) { (void)CloseHandle(f); }
    } else {
        outf(L"- Keeping existing config %ls\n", ini);
    }

    outs(L"- Scancode Map\n");
    const int sc = scancode_apply(true);

    outf(L"- Registering scheduled task \"%ls\"\n", TASK_NAME);
    if ((schtasks(L"/Query /TN " TASK_NAME L" /XML", false) == 0) && (g_tool_len > 0u)) {
        static wchar_t old_xml[65536];
        wchar_t saved[MAX_PATH];
        const int w = MultiByteToWideChar(CP_OEMCP, 0, g_tool_out, (int)g_tool_len, old_xml,
                                          (int)COUNT(old_xml) - 1);
        if ((w > 0) && backup_path(L"task", L"xml", saved) && write_utf16_file(saved, old_xml, (size_t)w)) {
            outf(L"  replacing the existing task; saved it to %ls\n"
                 L"  (restore: schtasks /Create /TN %ls /XML \"<that file>\" /F)\n", saved, TASK_NAME);
        } else {
            outs(L"  an existing task could not be saved; not replacing it.\n");
            return 2;
        }
    }
    wchar_t tmp[MAX_PATH];
    const DWORD tl = GetTempPathW(MAX_PATH, tmp);
    if ((tl == 0u) || (tl > MAX_PATH - 24u)) {
        outs(L"  no temp directory; task not registered.\n");
        return 2;
    }
    (void)wappend(tmp, MAX_PATH, L"LockHook-task.xml");
    HANDLE f = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    const wchar_t bom = 0xFEFFu;   // schtasks /XML wants UTF-16
    DWORD done = 0;
    const bool wrote = (f != INVALID_HANDLE_VALUE) &&
                       WriteFile(f, &bom, (DWORD)sizeof bom, &done, NULL) &&
                       WriteFile(f, xml, (DWORD)(s.len * sizeof(wchar_t)), &done, NULL);
    if (f != INVALID_HANDLE_VALUE) { (void)CloseHandle(f); }
    wchar_t args[MAX_PATH + 64];
    int rc = 2;
    if (wrote && (swprintf(args, sizeof args / sizeof args[0], L"/Create /TN %ls /XML \"%ls\" /F", TASK_NAME, tmp) > 0)) {
        rc = schtasks(args, true);
    }
    (void)DeleteFileW(tmp);
    if (rc != 0) {
        outs(L"  registering the task failed.\n");
        return 2;
    }

    outs(L"- Starting it\n");
    if (schtasks(L"/Run /TN " TASK_NAME, true) != 0) {
        outs(L"  could not start it now; it starts at next logon.\n");
    }
    if (lock_policy_set()) {
        outs(L"\nWarning: DisableLockWorkstation=1 is set (HKCU/HKLM ...\\Policies\\System),\n"
             L"probably by a pre-1.0 LockHook build. Locking fails until you delete it:\n"
             L"  reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v DisableLockWorkstation /f\n");
    }
    outs((sc == 0) ? L"\nDone. Reboot if the Scancode Map changed.\n"
                   : L"\nDone, but the Scancode Map was not changed (see above).\n");
    return (sc == 0) ? 0 : 3;
}

static int cmd_uninstall(void)
{
    wchar_t dir[MAX_PATH];
    wchar_t exe[MAX_PATH];
    wchar_t ini[MAX_PATH];
    wchar_t self[MAX_PATH];
    const DWORD sl = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!install_paths(dir, exe, ini) || (sl == 0u) || (sl >= MAX_PATH)) {
        return 2;
    }
    outs(L"Uninstalling LockHook.\n- Stopping it\n");
    stop_running();
    outs(L"- Removing the scheduled task\n");
    if (schtasks(L"/Delete /TN " TASK_NAME L" /F", true) != 0) {
        outs(L"  (no task, or removal failed)\n");
    }
    outs(L"- Scancode Map (without LockHook the Win keys would stay F24/F23)\n");
    (void)scancode_apply(false);
    outf(L"- Removing %ls\n", exe);
    if (_wcsicmp(self, exe) == 0) {
        (void)MoveFileExW(exe, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
        outs(L"  (running from it: deleted at next reboot)\n");
    } else {
        bool gone = !file_exists(exe);
        for (int i = 0; (i < 25) && !gone; ++i) {
            gone = DeleteFileW(exe) != 0;
            if (!gone) { Sleep(200u); }
        }
        if (!gone) { outs(L"  could not delete it\n"); }
        (void)RemoveDirectoryW(dir);
    }
    outf(L"Kept config and backups in %%ProgramData%%\\LockHook and logs in %%LOCALAPPDATA%%\\LockHook.\n"
         L"Reboot to get the plain Win keys back.\n");
    return 0;
}

static int cmd_quit(void)
{
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, QUIT_NAME);
    if (ev == NULL) {
        outs((GetLastError() == ERROR_ACCESS_DENIED)
             ? L"LockHook is running elevated; run --quit elevated.\n"
             : L"LockHook is not running in this session.\n");
        return 1;
    }
    (void)SetEvent(ev);
    (void)CloseHandle(ev);
    outs(L"Asked LockHook to quit. A scheduled task won't restart it until next logon.\n");
    return 0;
}

/* --------------------------------------------------------------- runtime */

static HHOOK    g_hook = NULL;
static DWORD    g_main_thread = 0;
static UINT_PTR g_reassert_timer = 0;
static bool     g_phys_down[256];   // physical key state seen by our hook (hook thread only)
static bool     g_eat_up[256];      // swallow the key-up of a chord trigger we swallowed

// Physical input, or (test builds) input injected by KeyProbe.
static bool is_physical(const KBDLLHOOKSTRUCT *kb)
{
#if LOCKHOOK_TEST
    return ((kb->flags & LLKHF_INJECTED) != 0u) && (kb->dwExtraInfo == KEYPROBE_TAG);
#else
    return (kb->flags & LLKHF_INJECTED) == 0u;
#endif
}

// Our own tracking first: a later hook that eats a key (SDL's keyboard grab
// eats Win/Alt/Ctrl) keeps it out of the async state.
static bool key_is_down(uint8_t vk)
{
    return g_phys_down[vk] || ((GetAsyncKeyState((int)vk) & 0x8000) != 0);
}

static void inject_win(WORD vk, bool up)
{
    INPUT in;
    (void)memset(&in, 0, sizeof in);
    in.type           = INPUT_KEYBOARD;
    in.ki.wVk         = vk;
    in.ki.wScan       = (WORD)MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    in.ki.dwFlags     = KEYEVENTF_EXTENDEDKEY | (up ? KEYEVENTF_KEYUP : 0u);
    in.ki.dwExtraInfo = REINJECT_TAG;
    (void)SendInput(1u, &in, (int)sizeof in);
}

static bool chord_fires(uint8_t trigger)
{
    for (size_t b = 0; b < g_cfg.nbind; ++b) {
        const chord *c = &g_cfg.bind[b];
        const key_group *last = &c->g[c->n - 1u];
        bool hit = false;
        for (size_t i = 0; i < last->n; ++i) {
            hit = hit || (last->vk[i] == trigger);
        }
        for (size_t g = 0; hit && (g + 1u < c->n); ++g) {
            bool any = false;
            for (size_t i = 0; i < c->g[g].n; ++i) {
                any = any || key_is_down(c->g[g].vk[i]);
            }
            hit = any;
        }
        if (hit) {
            return true;
        }
    }
    return false;
}

// Runs on the main thread (LL hooks are called on the installing thread),
// so it reads g_cfg without locking; config reloads happen there too.
static LRESULT CALLBACK keyboard_proc(int code, WPARAM wparam, LPARAM lparam)
{
    const KBDLLHOOKSTRUCT *kb = (const KBDLLHOOKSTRUCT *)lparam;
    if ((code != HC_ACTION) || (kb == NULL) || !is_physical(kb) || (kb->vkCode > 0xFFu)) {
        return CallNextHookEx(NULL, code, wparam, lparam);
    }
    const uint8_t vk  = (uint8_t)kb->vkCode;
    const bool down   = (wparam == WM_KEYDOWN) || (wparam == WM_SYSKEYDOWN);
    const bool up     = (wparam == WM_KEYUP) || (wparam == WM_SYSKEYUP);

    if (g_cfg.remap_win && ((vk == VK_REMAP_LWIN) || (vk == VK_REMAP_RWIN))) {
        const uint8_t win = (vk == VK_REMAP_LWIN) ? VK_LWIN : VK_RWIN;
        if (down || up) {
            g_phys_down[win] = down;
            inject_win(win, up);
        }
        return 1;
    }
    if (down || up) {
        g_phys_down[vk] = down;
    }
    if (up && g_eat_up[vk]) {
        g_eat_up[vk] = false;
        return 1;
    }
    if (down && chord_fires(vk)) {
        g_eat_up[vk] = true;
        (void)PostThreadMessageW(g_main_thread, MSG_LOCK, LOCK_SRC_CHORD, 0);
        return 1;
    }
    return CallNextHookEx(NULL, code, wparam, lparam);
}

// Windows calls the newest LL hook first. Reinstalling keeps ours ahead of
// hooks that eat keys (SDL grabs again whenever its window gains focus). The
// new hook goes in before the old comes out; no input is processed between.
static bool install_hook(void)
{
    HHOOK fresh = SetWindowsHookExW(WH_KEYBOARD_LL, keyboard_proc, GetModuleHandleW(NULL), 0);
    if (fresh == NULL) {
        log_msg(LOG_ERROR, L"SetWindowsHookEx failed: %lu", GetLastError());
        return g_hook != NULL;
    }
    HHOOK old = g_hook;
    g_hook = fresh;
    if (old != NULL) {
        (void)UnhookWindowsHookEx(old);
    }
    return true;
}

static void CALLBACK foreground_changed(HWINEVENTHOOK hook, DWORD event, HWND hwnd,
                                        LONG id_object, LONG id_child,
                                        DWORD event_thread, DWORD event_time)
{
    (void)hook; (void)event; (void)hwnd; (void)id_object; (void)id_child;
    (void)event_thread; (void)event_time;
    g_reassert_timer = SetTimer(NULL, g_reassert_timer, HOOK_REASSERT_MS, NULL);  // re-arms if pending
}

static void request_lock(WPARAM source)
{
    static ULONGLONG last = 0;
    const ULONGLONG now = GetTickCount64();
    const wchar_t *what = (source == LOCK_SRC_LID) ? L"lid closed" : L"lock chord";
    if ((last != 0u) && (now - last < LOCK_DEBOUNCE_MS)) {
        log_msg(LOG_DEBUG, L"%ls: ignored (debounce)", what);
        return;
    }
    last = now;
#if LOCKHOOK_TEST
    log_msg(LOG_INFO, L"%ls: would lock (test build)", what);
#else
    if (LockWorkStation()) {
        log_msg(LOG_INFO, L"%ls: locked", what);
    } else {
        log_msg(LOG_ERROR, L"%ls: LockWorkStation failed (%lu)%ls", what, GetLastError(),
             lock_policy_set() ? L"; DisableLockWorkstation=1 is set" : L"");
    }
#endif
}

static LRESULT CALLBACK power_wndproc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)
{
    if ((msg == WM_POWERBROADCAST) && (wparam == PBT_POWERSETTINGCHANGE)) {
        const POWERBROADCAST_SETTING *s = (const POWERBROADCAST_SETTING *)lparam;
        if ((s != NULL) && (memcmp(&s->PowerSetting, &k_lid_guid, sizeof k_lid_guid) == 0) &&
            (s->DataLength == sizeof(DWORD))) {
            DWORD state = 1u;
            (void)memcpy(&state, s->Data, sizeof state);
            log_msg(LOG_DEBUG, L"lid state %lu", state);
            if ((state == 0u) && g_cfg.lid_lock) {
                request_lock(LOCK_SRC_LID);
            }
        }
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static HWND create_power_sink(HINSTANCE inst, HPOWERNOTIFY *notify_out)
{
    WNDCLASSW wc;
    (void)memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc   = power_wndproc;
    wc.hInstance     = inst;
    wc.lpszClassName = L"LockHookPowerSink";
    if (RegisterClassW(&wc) == 0) {
        return NULL;
    }
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", WS_OVERLAPPED, 0, 0, 0, 0,
                                NULL, NULL, inst, NULL);
    if (hwnd == NULL) {
        return NULL;
    }
    *notify_out = RegisterPowerSettingNotification(hwnd, &k_lid_guid, DEVICE_NOTIFY_WINDOW_HANDLE);
    if (*notify_out == NULL) {
        (void)DestroyWindow(hwnd);
        return NULL;
    }
    return hwnd;
}

// Watches for --quit and config edits; posts to the main thread.
typedef struct { HANDLE h[4]; DWORD n; DWORD nfixed; } watch_set;
static watch_set g_watch;

static DWORD WINAPI watcher_thread(LPVOID unused)
{
    (void)unused;
    for (;;) {
        const DWORD r = WaitForMultipleObjects(g_watch.n, g_watch.h, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0) {            // quit event
            (void)PostThreadMessageW(g_main_thread, WM_QUIT, 0, 0);
            return 0;
        }
        if ((r > WAIT_OBJECT_0 + 1u) && (r < WAIT_OBJECT_0 + g_watch.n)) {
            (void)FindNextChangeNotification(g_watch.h[r - WAIT_OBJECT_0]);
            Sleep(250u);                     // editors save in several steps
            (void)PostThreadMessageW(g_main_thread, MSG_RELOAD, 0, 0);
            continue;
        }
        return 0;                            // stop event, or failure
    }
}

static void add_dir_watch(const wchar_t *file)
{
    wchar_t dir[MAX_PATH];
    (void)wcopy(dir, MAX_PATH, file);
    wchar_t *slash = wcsrchr(dir, L'\\');
    if ((slash == NULL) || (g_watch.n >= 4u)) {
        return;
    }
    *slash = L'\0';
    HANDLE h = FindFirstChangeNotificationW(dir, FALSE,
                                            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME);
    if (h != INVALID_HANDLE_VALUE) {
        g_watch.h[g_watch.n++] = h;
    }
}

static void log_config(const config *c)
{
    log_msg(LOG_INFO, L"config: %ls", (c->path[0] != L'\0') ? c->path : L"(built-in defaults)");
    for (size_t i = 0; i < c->nbind; ++i) {
        log_msg(LOG_INFO, L"  bind = %ls", c->bind[i].text);
    }
    log_msg(LOG_INFO, L"  lid_close = %ls, remap win_keys = %ls",
         c->lid_lock ? L"lock" : L"ignore", c->remap_win ? L"true" : L"false");
}

static void startup_checks(void)
{
    static BYTE raw[4096];
    static sc_map m;
    DWORD rawlen = (DWORD)sizeof raw;
    const int st = (sc_read(&m, raw, &rawlen) == SCMAP_OK) ? sc_state(&m) : SCSTATE_NONE;
    if (g_cfg.remap_win && (st != SCSTATE_INSTALLED)) {
        log_msg(LOG_WARN, L"Scancode Map not (fully) installed: physical Win+L can still lock"
                       L" and stick Win under keyboard grabs (run LockHook --scancode-map install)");
    }
    if (!g_cfg.remap_win && (st != SCSTATE_NONE)) {
        log_msg(LOG_WARN, L"Scancode Map installed but [remap] win_keys = false: Win keys act as F24/F23");
    }
    if (lock_policy_set()) {
        log_msg(LOG_WARN, L"DisableLockWorkstation=1 is set: locking will fail; delete it");
    }
    if (!is_elevated()) {
        log_msg(LOG_WARN, L"not elevated: Win keys won't reach elevated windows (UIPI)");
    }
}

static int run(HINSTANCE inst, const wchar_t *cfg_override)
{
    // Test builds use files only when given --config, never the real config.
#if LOCKHOOK_TEST
    const bool use_files = (cfg_override != NULL);
#else
    const bool use_files = true;
#endif
    if (!use_files) {
        config_defaults(&g_cfg);
        g_cfg.log_level = LOG_OFF;
    } else {
        log_configure(LOG_INFO, DEFAULT_LOG_FILE, 1024u);   // until the config says otherwise
        if (!load_config(cfg_override, &g_cfg)) {
            config_defaults(&g_cfg);   // errors were logged to the default log
            log_msg(LOG_WARN, L"using built-in defaults");
        }
    }
    log_configure(g_cfg.log_level, g_cfg.log_file, g_cfg.log_max_kb);

    HANDLE mutex = CreateMutexW(NULL, TRUE, MUTEX_NAME);
    if (mutex == NULL) {
        log_msg(LOG_ERROR, L"CreateMutex failed: %lu", GetLastError());
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        log_msg(LOG_INFO, L"already running in this session; exiting");
        (void)CloseHandle(mutex);
        return 0;
    }
    log_msg(LOG_INFO, L"LockHook %ls starting, pid %lu, %ls", LOCKHOOK_VERSION, GetCurrentProcessId(),
         is_elevated() ? L"elevated" : L"not elevated");
    log_config(&g_cfg);
    startup_checks();

    g_main_thread = GetCurrentThreadId();
    MSG msg;
    (void)PeekMessageW(&msg, NULL, WM_USER, WM_USER, PM_NOREMOVE);   // create the queue

    HANDLE quit = CreateEventW(NULL, FALSE, FALSE, QUIT_NAME);
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if ((quit == NULL) || (stop == NULL) || !install_hook()) {
        log_msg(LOG_ERROR, L"startup failed");
        (void)CloseHandle(mutex);
        return 3;
    }
    g_watch.h[0] = quit;
    g_watch.h[1] = stop;
    g_watch.n = 2u;
    if (cfg_override != NULL) {
        add_dir_watch(g_cfg.path);
    } else if (use_files) {
        wchar_t cand[2][MAX_PATH];
        const size_t n = config_candidates(cand);
        for (size_t i = 0; i < n; ++i) {
            if (i == 0u) { (void)make_parent_dir(cand[i]); }   // so a per-user file can appear later
            add_dir_watch(cand[i]);
        }
    }
    HANDLE watcher = CreateThread(NULL, 0, watcher_thread, NULL, 0, NULL);

    HPOWERNOTIFY lid_notify = NULL;
    HWND power_sink = create_power_sink(inst, &lid_notify);
    if (power_sink == NULL) {
        log_msg(LOG_DEBUG, L"no lid notifications");
    }
    const UINT_PTR refresh = SetTimer(NULL, 0, HOOK_REFRESH_MS, NULL);
    const HWINEVENTHOOK fg_hook = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, NULL,
                                                  foreground_changed, 0, 0,
                                                  WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
#if LOCKHOOK_TEST
    const UINT_PTR test_timer = SetTimer(NULL, 0, TEST_RUN_MS, NULL);
#endif

    BOOL r;
    while ((r = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        if (msg.message == MSG_LOCK) {
            request_lock(msg.wParam);
        } else if (msg.message == MSG_RELOAD) {
            if (!use_files) {
                continue;
            }
            wchar_t path[MAX_PATH];
            FILETIME stamp = { 0, 0 };
            resolve_config(cfg_override, path);
            const bool have = (path[0] != L'\0') && file_stamp(path, &stamp);
            if ((wcscmp(path, g_cfg.path) != 0) || (have && (CompareFileTime(&stamp, &g_cfg.stamp) != 0))) {
                if (load_config(cfg_override, &g_cfg)) {
                    log_configure(g_cfg.log_level, g_cfg.log_file, g_cfg.log_max_kb);
                    log_msg(LOG_INFO, L"config reloaded");
                    log_config(&g_cfg);
                } else {
                    g_cfg.stamp = stamp;   // don't retry until it changes again
                    log_msg(LOG_WARN, L"keeping the previous config");
                }
            }
        } else if ((msg.message == WM_TIMER) && (msg.hwnd == NULL)) {
#if LOCKHOOK_TEST
            if (msg.wParam == test_timer) {
                break;
            }
#endif
            if ((g_reassert_timer != 0u) && (msg.wParam == g_reassert_timer)) {
                (void)KillTimer(NULL, g_reassert_timer);
                g_reassert_timer = 0;
            }
            (void)install_hook();
        } else {
            (void)TranslateMessage(&msg);
            (void)DispatchMessageW(&msg);
        }
    }

    log_msg(LOG_INFO, L"exiting");
    (void)SetEvent(stop);
    if (watcher != NULL) {
        (void)WaitForSingleObject(watcher, 2000u);
        (void)CloseHandle(watcher);
    }
    for (DWORD i = 2u; i < g_watch.n; ++i) {
        (void)FindCloseChangeNotification(g_watch.h[i]);
    }
    if (fg_hook != NULL) { (void)UnhookWinEvent(fg_hook); }
    if (refresh != 0u) { (void)KillTimer(NULL, refresh); }
    if (g_hook != NULL) { (void)UnhookWindowsHookEx(g_hook); }
    if (lid_notify != NULL) { (void)UnregisterPowerSettingNotification(lid_notify); }
    if (power_sink != NULL) { (void)DestroyWindow(power_sink); }
    (void)CloseHandle(quit);
    (void)CloseHandle(stop);
    (void)CloseHandle(mutex);
    return (r < 0) ? 1 : 0;
}

/* ----------------------------------------------------- status and checks */

static int cmd_check_config(const wchar_t *override)
{
    g_report_console = true;
    static config c;
    if (!load_config(override, &c)) {
        return 1;
    }
    outf(L"config: %ls\n", (c.path[0] != L'\0') ? c.path : L"(none found; built-in defaults)");
    for (size_t i = 0; i < c.nbind; ++i) {
        outf(L"  bind = %ls\n", c.bind[i].text);
        for (size_t g = 0; g < c.bind[i].n; ++g) {
            outf(L"    %ls", (g + 1u == c.bind[i].n) ? L"trigger:" : L"held:   ");
            for (size_t k = 0; k < c.bind[i].g[g].n; ++k) {
                outf(L" vk%02X", (unsigned)c.bind[i].g[g].vk[k]);
            }
            outs(L"\n");
        }
    }
    static const wchar_t *const lv[] = { L"off", L"error", L"warn", L"info", L"debug" };
    outf(L"  lid_close = %ls\n  win_keys = %ls\n  log: %ls, %ls, %lu KiB\n",
         c.lid_lock ? L"lock" : L"ignore", c.remap_win ? L"true" : L"false",
         lv[c.log_level], c.log_file, c.log_max_kb);
    outs(L"OK\n");
    return 0;
}

static int cmd_status(void)
{
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, MUTEX_NAME);
    const bool running = (m != NULL) || (GetLastError() == ERROR_ACCESS_DENIED);
    if (m != NULL) { (void)CloseHandle(m); }
    outf(L"running in this session: %ls\n", running ? L"yes" : L"no");
    outf(L"scheduled task \"%ls\": %ls\n", TASK_NAME,
         (schtasks(L"/Query /TN " TASK_NAME, false) == 0) ? L"installed" : L"not installed");
    wchar_t path[MAX_PATH];
    resolve_config(NULL, path);
    outf(L"config: %ls\n", (path[0] != L'\0') ? path : L"(none; built-in defaults)");
    (void)cmd_scancode_show();
    if (lock_policy_set()) {
        outs(L"warning: DisableLockWorkstation=1 is set; locking will fail\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ help */

static const wchar_t HELP[] =
    L"LockHook " LOCKHOOK_VERSION L" - Win key remap, lock chord and lid-close lock\n"
    L"\n"
    L"Usage: LockHook [command] [--config PATH]\n"
    L"\n"
    L"  (no command)            run (normally started by the scheduled task)\n"
    L"  --install               install for the current user: copy to\n"
    L"                          %ProgramFiles%\\LockHook, write a default config,\n"
    L"                          install the Scancode Map, register and start a\n"
    L"                          scheduled task (at logon, highest privileges,\n"
    L"                          restarts on failure)\n"
    L"  --install-all-profiles  same, but the task runs for every user (BUILTIN\\Users)\n"
    L"  --uninstall             stop, remove the task, the Scancode Map entries and\n"
    L"                          the copied exe; keeps config, backups and logs\n"
    L"  --scancode-map show|install|remove\n"
    L"                          LWin/RWin -> F24/F23 in the keyboard driver, merged\n"
    L"                          with any existing entries, backed up first\n"
    L"  --status                running?, task, config path, Scancode Map\n"
    L"  --check-config [PATH]   parse a config and print the result\n"
    L"  --task-xml [all]        print the scheduled task definition\n"
    L"  --quit                  stop the instance in this session\n"
    L"  --help                  this text\n"
    L"\n"
    L"Commands that change the system ask for elevation (UAC) by themselves.\n"
    L"\n"
    L"How it works\n"
    L"  Windows acts on a physical Win+L before any keyboard hook can stop it, and\n"
    L"  under keyboard grabs (Moonlight, other SDL apps) leaves Win stuck. The\n"
    L"  Scancode Map makes the keyboard report the Win keys as F24/F23; LockHook\n"
    L"  turns those back into Win as injected input, which Windows treats as a\n"
    L"  normal key, so Win+L reaches applications like any other Win shortcut.\n"
    L"  While LockHook isn't running, the Win keys do nothing (Ctrl+Esc opens Start).\n"
    L"\n"
    L"Config (INI)\n"
    L"  First found: --config PATH, %APPDATA%\\LockHook\\LockHook.ini,\n"
    L"  %ProgramData%\\LockHook\\LockHook.ini; else built-in defaults. Edits apply\n"
    L"  while running; a file with errors is not applied (see the log).\n"
    L"\n"
    L"    [lock]\n"
    L"    bind = win + ralt + back      ; default\n"
    L"    bind = win + alt + back|p     ; '+' joins keys, '|' alternatives\n"
    L"    lid_close = lock              ; or ignore\n"
    L"    [remap]\n"
    L"    win_keys = true               ; F24/F23 -> LWin/RWin\n"
    L"    [log]\n"
    L"    level = info                  ; off, error, warn, info, debug\n"
    L"    file = %LOCALAPPDATA%\\LockHook\\LockHook.log\n"
    L"    max_kb = 1024                 ; then rotated to <file>.old\n"
    L"\n"
    L"  A chord fires when every group is held and the last one is pressed; that\n"
    L"  key is swallowed. Key names: win alt ctrl shift (either side), lwin rwin\n"
    L"  lalt ralt lctrl rctrl lshift rshift, a-z, 0-9, f1-f24, back tab enter esc\n"
    L"  space pause ins del home end pgup pgdn left up right down prtsc apps\n"
    L"  capslock numlock scrolllock, vkXX (hex). Case and _ are ignored.\n"
    L"\n"
    L"Logging\n"
    L"  Default %LOCALAPPDATA%\\LockHook\\LockHook.log: start/stop, config,\n"
    L"  locks, errors and warnings (missing Scancode Map, not elevated, ...).\n"
    L"\n"
    L"Exit codes: 0 ok, 1 usage/config error, 2 failed, 3 partly done or refused.\n";

/* ------------------------------------------------------------------ main */

int WINAPI wWinMain(_In_ HINSTANCE inst, _In_opt_ HINSTANCE prev, _In_ PWSTR cmdline, _In_ int show)
{
    (void)prev; (void)cmdline; (void)show;
    InitializeCriticalSection(&g_log_cs);

    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == NULL) {
        return 2;
    }
    const wchar_t *command = NULL;
    const wchar_t *arg = NULL;
    const wchar_t *cfg = NULL;
    bool pause = false;
    bool bad = false;
    for (int i = 1; i < argc; ++i) {
        const wchar_t *a = argv[i];
        if (!wcscmp(a, L"--pause")) {
            pause = true;
        } else if (!wcscmp(a, L"--config") && (i + 1 < argc)) {
            cfg = argv[++i];
        } else if ((command == NULL) &&
                   (!wcscmp(a, L"--help") || !wcscmp(a, L"-h") || !wcscmp(a, L"/?") ||
                    !wcscmp(a, L"--install") || !wcscmp(a, L"--install-all-profiles") ||
                    !wcscmp(a, L"--uninstall") || !wcscmp(a, L"--status") ||
                    !wcscmp(a, L"--quit") || !wcscmp(a, L"--task-xml") ||
                    !wcscmp(a, L"--scancode-map") || !wcscmp(a, L"--check-config"))) {
            command = a;
            if ((!wcscmp(a, L"--scancode-map") || !wcscmp(a, L"--check-config") || !wcscmp(a, L"--task-xml")) &&
                (i + 1 < argc) && (argv[i + 1][0] != L'-')) {
                arg = argv[++i];
            }
        } else {
            bad = true;
        }
    }

    int rc = 0;
    if ((command == NULL) && !bad) {
        rc = run(inst, cfg);
        (void)LocalFree(argv);
        return rc;
    }

    out_init(pause);
    const bool needs_admin = (command != NULL) &&
        (!wcscmp(command, L"--install") || !wcscmp(command, L"--install-all-profiles") ||
         !wcscmp(command, L"--uninstall") ||
         (!wcscmp(command, L"--scancode-map") && (arg != NULL) && wcscmp(arg, L"show")));
    if (bad) {
        outs(L"Unknown or misplaced argument. See LockHook --help.\n");
        rc = 1;
    } else if (needs_admin && !is_elevated()) {
        rc = relaunch_elevated(argc, argv);
    } else if (!wcscmp(command, L"--help") || !wcscmp(command, L"-h") || !wcscmp(command, L"/?")) {
        outs(HELP);
    } else if (!wcscmp(command, L"--install")) {
        rc = cmd_install(false, NULL);
    } else if (!wcscmp(command, L"--install-all-profiles")) {
        rc = cmd_install(true, NULL);
    } else if (!wcscmp(command, L"--task-xml")) {
        wchar_t dummy[1] = L"";
        rc = cmd_install((arg != NULL) && !wcscmp(arg, L"all"), dummy);
    } else if (!wcscmp(command, L"--uninstall")) {
        rc = cmd_uninstall();
    } else if (!wcscmp(command, L"--status")) {
        rc = cmd_status();
    } else if (!wcscmp(command, L"--quit")) {
        rc = cmd_quit();
    } else if (!wcscmp(command, L"--check-config")) {
        rc = cmd_check_config((arg != NULL) ? arg : cfg);
    } else if (!wcscmp(command, L"--scancode-map")) {
        if ((arg == NULL) || !wcscmp(arg, L"show")) {
            rc = cmd_scancode_show();
        } else if (!wcscmp(arg, L"install") || !wcscmp(arg, L"remove")) {
            rc = scancode_apply(!wcscmp(arg, L"install"));
        } else {
            outs(L"--scancode-map takes show, install or remove.\n");
            rc = 1;
        }
    }
    out_finish(pause);
    (void)LocalFree(argv);
    return rc;
}
