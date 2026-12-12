// KeyProbe: a small, non-elevated window that logs every keyboard-related
// message it receives, so Win+L pass-through can be verified.
//
//   KeyProbe.exe                     interactive: press keys, watch the log
//   KeyProbe.exe --log FILE          also append log lines to FILE
//   KeyProbe.exe --selftest NAME     inject a sequence, log, then exit
//
// Self-test sequences (injected with dwExtraInfo = KEYPROBE_TAG):
//   l       plain L
//   winl    LWin down, L down, L up, LWin up
//   win     LWin tap (would open Start)
//   f24l    F24 down, L down, L up, F24 up (Win+L under the Scancode Map)
//   f24lh   f24l, then a plain H
//   f24     F24 tap (Win tap under the Scancode Map; opens Start)
//   chord   F24 + RAlt + Backspace (LockHook's default lock chord)
//
//   --grab                 while active, install a WH_KEYBOARD_LL hook that
//                          copies SDL 2.32's keyboard grab (what moonlight-qt
//                          uses): eats Win/Alt/Ctrl/Tab/Esc, passes the rest.
//                          Every key the hook sees is logged as "hook".
//   --spawn-before EXE     start EXE (e.g. LockHook-test.exe) before the grab
//                          hook is installed: the grab hook is newer, so it
//                          is called first.
//   --spawn-after EXE      start EXE after the grab hook (self-test only):
//                          EXE's hook is newer, so it is called first.
//   A spawned process is terminated when the self-test ends.
//   --inject NAME          helper mode used by --selftest: send the sequence
//                          from a separate process and exit.
//
//   --noraw                don't register for raw keyboard input ("raw" lines).
//                          Implied by --grab: observed on Windows 11, while
//                          this window was foreground and registered for raw
//                          keyboard input, its own thread's LL hook was not
//                          called (physical or injected keys), unless another
//                          process's hook ran first and passed the key on.
//                          SDL 2 does not register raw keyboard input.
//
// Columns: msg, vk, scan, flags, keystate of LWin as seen by this thread,
// and whether the window is still foreground/focused. tag says who injected
// the key: Probe, LockHook (re-injected), or - (physical/other).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define KEYPROBE_TAG     ((ULONG_PTR)0x4B505242u)  // 'KPRB'
#define LOCKHOOK_TAG     ((ULONG_PTR)0x4C4B484Bu)  // 'LKHK', LockHook re-inject
#define SPAWN_SETTLE_MS  300u
#define LINE_MAX_CHARS   160
#define LINE_COUNT       64
#define TIMER_SELFTEST   1u
#define MSG_SELFTEST_DONE (WM_APP + 1)
#define INJECT_GAP_MS    30u
#define SELFTEST_DELAY   400u
#define FINISH_DELAY     700u

static wchar_t g_lines[LINE_COUNT][LINE_MAX_CHARS];
static size_t  g_line_next  = 0;
static size_t  g_line_total = 0;
static HANDLE  g_log        = INVALID_HANDLE_VALUE;
static HWND    g_hwnd       = NULL;
static const wchar_t *g_selftest = NULL;
static volatile LONG g_exit_code = 0;     // set by the self-test thread
static CRITICAL_SECTION g_log_cs;          // guards g_lines, g_line_*, g_log
static bool    g_grab       = false;
static bool    g_raw        = true;
static HHOOK   g_grab_hook  = NULL;
static BYTE    g_pre_hook_state[256];
static const wchar_t *g_spawn_before = NULL;
static const wchar_t *g_spawn_after  = NULL;
static HANDLE  g_child      = NULL;        // main thread only

static const wchar_t *tag_name(ULONG_PTR x)
{
    if (x == KEYPROBE_TAG) {
        return L"Probe";
    }
    if (x == LOCKHOOK_TAG) {
        return L"LockHook";
    }
    return L"-";
}

static void log_line(const wchar_t *fmt, ...)
{
    static const wchar_t k_fail[] = L"(log line too long)";
    EnterCriticalSection(&g_log_cs);
    wchar_t *const line = g_lines[g_line_next];
    va_list ap;
    va_start(ap, fmt);
    const int n = vswprintf(line, LINE_MAX_CHARS, fmt, ap);
    va_end(ap);
    if (n < 0) {
        // Contents are unspecified after a failed vswprintf: replace them.
        (void)memcpy(line, k_fail, sizeof k_fail);
    }
    const wchar_t *const buf = line;
    g_line_next = (g_line_next + 1u) % LINE_COUNT;
    ++g_line_total;

    if (g_log != INVALID_HANDLE_VALUE) {
        char utf8[LINE_MAX_CHARS * 3u + 2u];
        const int len = WideCharToMultiByte(CP_UTF8, 0, buf, -1, utf8,
                                            (int)(sizeof utf8 - 2u), NULL, NULL);
        if (len > 0) {
            size_t ulen = (size_t)len - 1u;   // drop terminator
            utf8[ulen++] = '\r';
            utf8[ulen++] = '\n';
            DWORD written = 0;
            (void)WriteFile(g_log, utf8, (DWORD)ulen, &written, NULL);
        }
    }
    LeaveCriticalSection(&g_log_cs);
    if (g_hwnd != NULL) {
        (void)InvalidateRect(g_hwnd, NULL, TRUE);
    }
}

static const wchar_t *msg_name(UINT msg)
{
    switch (msg) {
    case WM_KEYDOWN:     return L"KEYDOWN";
    case WM_KEYUP:       return L"KEYUP";
    case WM_SYSKEYDOWN:  return L"SYSKEYDOWN";
    case WM_SYSKEYUP:    return L"SYSKEYUP";
    case WM_CHAR:        return L"CHAR";
    case WM_SYSCHAR:     return L"SYSCHAR";
    case WM_DEADCHAR:    return L"DEADCHAR";
    case WM_HOTKEY:      return L"HOTKEY";
    case WM_APPCOMMAND:  return L"APPCOMMAND";
    default:             return L"?";
    }
}

static const wchar_t *vk_name(WPARAM vk)
{
    static wchar_t buf[8];
    switch (vk) {
    case VK_LWIN:    return L"LWIN";
    case VK_RWIN:    return L"RWIN";
    case VK_SHIFT:   return L"SHIFT";
    case VK_CONTROL: return L"CTRL";
    case VK_MENU:    return L"ALT";
    case 0xE8u:      return L"E8(mask)";
    case 0xFFu:      return L"FF";
    default:
        break;
    }
    if (((vk >= (WPARAM)'0') && (vk <= (WPARAM)'9')) ||
        ((vk >= (WPARAM)'A') && (vk <= (WPARAM)'Z'))) {
        buf[0] = (wchar_t)vk;
        buf[1] = L'\0';
    } else {
        (void)swprintf(buf, sizeof buf / sizeof buf[0], L"%02X", (unsigned)(vk & 0xFFu));
    }
    return buf;
}

static void log_key_msg(UINT msg, WPARAM wp, LPARAM lp)
{
    const bool lwin   = (GetKeyState(VK_LWIN) & 0x8000) != 0;
    const bool fg     = GetForegroundWindow() == g_hwnd;
    const bool focus  = GetFocus() == g_hwnd;
    const ULONG_PTR x = (ULONG_PTR)GetMessageExtraInfo();
    INPUT_MESSAGE_SOURCE src;
    (void)memset(&src, 0, sizeof src);
    const wchar_t *src_name = L"?";
    if (GetCurrentInputMessageSource(&src)) {
        src_name = (src.originId == IMO_HARDWARE) ? L"hw"
                 : (src.originId == IMO_INJECTED) ? L"inj"
                 : (src.originId == IMO_SYSTEM)   ? L"sys"
                 : L"post";   // IMO_UNAVAILABLE: not from input, e.g. posted
    }
    const uint32_t l  = (uint32_t)(uintptr_t)lp;

    if ((msg == WM_CHAR) || (msg == WM_SYSCHAR) || (msg == WM_DEADCHAR)) {
        const wchar_t ch = ((wp >= 0x20u) && (wp < 0xFFFFu)) ? (wchar_t)wp : L'.';
        log_line(L"%-10ls '%lc' U+%04X  lwin=%d fg=%d focus=%d",
                 msg_name(msg), ch, (unsigned)(wp & 0xFFFFu),
                 (int)lwin, (int)fg, (int)focus);
        return;
    }
    if (msg == WM_HOTKEY) {
        log_line(L"%-10ls id=%u lp=%08X", msg_name(msg),
                 (unsigned)(wp & 0xFFFFFFFFu), l);
        return;
    }
    log_line(L"%-10ls vk=%-8ls scan=%02X ext=%u rpt=%u  lwin=%d fg=%d focus=%d tag=%ls src=%ls",
             msg_name(msg), vk_name(wp), (l >> 16) & 0xFFu, (l >> 24) & 1u,
             l & 0xFFFFu, (int)lwin, (int)fg, (int)focus, tag_name(x), src_name);
}

// Mirror of SDL 2.32 WIN_KeyboardHookProc (src/video/windows/
// SDL_windowsevents.c), with logging in place of SDL_SendKeyboardKey.
static LRESULT CALLBACK grab_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    const KBDLLHOOKSTRUCT *kb = (const KBDLLHOOKSTRUCT *)lp;
    if ((code != HC_ACTION) || (kb == NULL)) {
        return CallNextHookEx(NULL, code, wp, lp);
    }
    const bool down       = (wp == WM_KEYDOWN) || (wp == WM_SYSKEYDOWN);
    const bool async_lwin = (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0;
    const bool injected   = (kb->flags & LLKHF_INJECTED) != 0u;

    bool eat;
    switch (kb->vkCode) {
    case VK_LWIN: case VK_RWIN: case VK_LMENU: case VK_RMENU:
    case VK_LCONTROL: case VK_RCONTROL: case VK_TAB: case VK_ESCAPE:
        eat = true;
        break;
    default:
        eat = (kb->scanCode == 0x21Du);   // SDL: fake LCtrl from AltGr
        break;
    }
    if (eat && !down && (kb->vkCode <= 0xFFu) &&
        ((g_pre_hook_state[kb->vkCode] & 0x80u) != 0u)) {
        // SDL lets the first up of a key held before the grab through.
        g_pre_hook_state[kb->vkCode] = 0u;
        eat = false;
    }
    log_line(L"  hook     vk=%-8ls %-4ls inj=%d tag=%-8ls async_lwin=%d -> %ls",
             vk_name(kb->vkCode), down ? L"down" : L"up", (int)injected,
             tag_name(kb->dwExtraInfo), (int)async_lwin,
             eat ? L"EATEN (to SDL)" : L"pass");
    return eat ? 1 : CallNextHookEx(NULL, code, wp, lp);
}

static void set_grab(bool on)
{
    if (on && (g_grab_hook == NULL)) {
        if (!GetKeyboardState(g_pre_hook_state)) {
            (void)memset(g_pre_hook_state, 0, sizeof g_pre_hook_state);
        }
        g_grab_hook = SetWindowsHookExW(WH_KEYBOARD_LL, grab_hook_proc,
                                        GetModuleHandleW(NULL), 0);
        log_line(L"grab hook %ls", (g_grab_hook != NULL) ? L"installed" : L"FAILED");
    } else if (!on && (g_grab_hook != NULL)) {
        (void)UnhookWindowsHookEx(g_grab_hook);
        g_grab_hook = NULL;
        log_line(L"grab hook removed");
    }
}

// Returns the process handle (caller closes it), or NULL.
static HANDLE spawn(const wchar_t *exe)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    (void)memset(&si, 0, sizeof si);
    (void)memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessW(exe, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        log_line(L"spawn '%ls' failed: %lu", exe, GetLastError());
        return NULL;
    }
    (void)CloseHandle(pi.hThread);
    (void)WaitForInputIdle(pi.hProcess, 2000u);
    Sleep(SPAWN_SETTLE_MS);   // let it finish installing its hook
    log_line(L"spawned '%ls' pid=%lu", exe, pi.dwProcessId);
    return pi.hProcess;
}

static void log_raw_input(HRAWINPUT h)
{
    RAWINPUT ri;
    UINT size = (UINT)sizeof ri;
    if (GetRawInputData(h, RID_INPUT, &ri, &size, (UINT)sizeof(RAWINPUTHEADER)) == (UINT)-1) {
        return;
    }
    if (ri.header.dwType != RIM_TYPEKEYBOARD) {
        return;
    }
    const RAWKEYBOARD *k = &ri.data.keyboard;
    log_line(L"  raw      vk=%-8ls make=%02X %ls%ls  dev=%ls",
             vk_name(k->VKey), (unsigned)k->MakeCode,
             ((k->Flags & RI_KEY_BREAK) != 0u) ? L"up" : L"down",
             ((k->Flags & RI_KEY_E0) != 0u) ? L" e0" : L"",
             (ri.header.hDevice == NULL) ? L"injected" : L"hw");
}

static void inject(WORD vk, bool up)
{
    INPUT in;
    (void)memset(&in, 0, sizeof in);
    in.type           = INPUT_KEYBOARD;
    in.ki.wVk         = vk;
    in.ki.wScan       = (WORD)MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    in.ki.dwFlags     = up ? KEYEVENTF_KEYUP : 0u;
    in.ki.dwExtraInfo = KEYPROBE_TAG;
    if ((vk == VK_LWIN) || (vk == VK_RWIN) || (vk == VK_RMENU)) {
        in.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
    }
    if (SendInput(1u, &in, (int)sizeof in) != 1u) {
        log_line(L"SendInput failed: %lu", GetLastError());
    }
}

// Foreground lock: the process that produced the last input event may take
// the foreground, so inject an unassigned key (0xE8) first.
static bool claim_foreground(void)
{
    for (int i = 0; i < 20; ++i) {
        if (GetForegroundWindow() == g_hwnd) {
            return true;
        }
        inject(0xE8u, false);
        inject(0xE8u, true);
        (void)SetForegroundWindow(g_hwnd);
        Sleep(50u);
    }
    return GetForegroundWindow() == g_hwnd;
}

// Human-ish gap between injected events.
static void inject_step(WORD vk, bool up)
{
    inject(vk, up);
    Sleep(INJECT_GAP_MS);
}

// --inject NAME: send the sequence and exit (no window). 0 = ok, 2 = unknown.
static int inject_sequence(const wchar_t *name)
{
    if (wcscmp(name, L"l") == 0) {
        inject_step((WORD)'L', false);
        inject_step((WORD)'L', true);
    } else if (wcscmp(name, L"winl") == 0) {
        inject_step(VK_LWIN, false);
        inject_step((WORD)'L', false);
        inject_step((WORD)'L', true);
        inject_step(VK_LWIN, true);
    } else if (wcscmp(name, L"win") == 0) {
        inject_step(VK_LWIN, false);
        inject_step(VK_LWIN, true);
    } else if (wcscmp(name, L"f24l") == 0) {      // Win+L with Scancode Map
        inject_step(VK_F24, false);
        inject_step((WORD)'L', false);
        inject_step((WORD)'L', true);
        inject_step(VK_F24, true);
    } else if (wcscmp(name, L"f24lh") == 0) {     // ...then a plain H
        inject_step(VK_F24, false);
        inject_step((WORD)'L', false);
        inject_step((WORD)'L', true);
        inject_step(VK_F24, true);
        inject_step((WORD)'H', false);
        inject_step((WORD)'H', true);
    } else if (wcscmp(name, L"f24") == 0) {       // Win tap with Scancode Map
        inject_step(VK_F24, false);
        inject_step(VK_F24, true);
    } else if (wcscmp(name, L"chord") == 0) {     // F24 (Win) + RAlt + Backspace
        inject_step(VK_F24, false);
        inject_step(VK_RMENU, false);
        inject_step(VK_BACK, false);
        inject_step(VK_BACK, true);
        inject_step(VK_RMENU, true);
        inject_step(VK_F24, true);
    } else {
        return 2;
    }
    return 0;
}

// Runs "<this exe> --inject NAME" and waits for it. Returns its exit code,
// or -1 if it could not be run.
static int run_injector(const wchar_t *name)
{
    wchar_t exe[MAX_PATH];
    const DWORD len = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if ((len == 0u) || (len >= MAX_PATH)) {
        return -1;
    }
    wchar_t cmdline[MAX_PATH + 64];
    if (swprintf(cmdline, sizeof cmdline / sizeof cmdline[0],
                 L"\"%ls\" --inject %ls", exe, name) < 0) {
        return -1;
    }
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    (void)memset(&si, 0, sizeof si);
    (void)memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessW(exe, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return -1;
    }
    (void)CloseHandle(pi.hThread);
    DWORD code = 1u;
    if ((WaitForSingleObject(pi.hProcess, 10000u) != WAIT_OBJECT_0) ||
        !GetExitCodeProcess(pi.hProcess, &code)) {
        (void)TerminateProcess(pi.hProcess, 1u);
        code = 1u;
    }
    (void)CloseHandle(pi.hProcess);
    return (int)(code & 0xFFu);
}

// Runs on its own thread so the window thread keeps pumping: a WH_KEYBOARD_LL
// hook is called on the thread that installed it, and injecting from that
// thread would stall the --grab hook until it timed out.
static DWORD WINAPI selftest_thread(LPVOID unused)
{
    (void)unused;
    if (!claim_foreground()) {
        log_line(L"could not become foreground");
        (void)InterlockedExchange(&g_exit_code, 3);
    }
    HANDLE child = NULL;
    if (g_spawn_after != NULL) {
        child = spawn(g_spawn_after);
    }
    log_line(L"selftest '%ls' start, fg=%d", g_selftest,
             (int)(GetForegroundWindow() == g_hwnd));
    // Inject from a separate process, like a keyboard would: input then
    // doesn't depend on this process's threads.
    const int rc = run_injector(g_selftest);
    if (rc != 0) {
        log_line(L"injector failed: %d", rc);
        (void)InterlockedExchange(&g_exit_code, 2);
    }
    Sleep(FINISH_DELAY);
    // The window thread takes ownership of child (may be NULL).
    if (!PostMessageW(g_hwnd, MSG_SELFTEST_DONE, 0, (LPARAM)child) && (child != NULL)) {
        (void)TerminateProcess(child, 0u);
        (void)CloseHandle(child);
    }
    return 0;
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP:
    case WM_CHAR: case WM_SYSCHAR: case WM_DEADCHAR: case WM_HOTKEY:
        log_key_msg(msg, wp, lp);
        // Swallow Alt/F10 menu behaviour so focus never moves to a menu loop.
        if ((msg == WM_SYSKEYDOWN) || (msg == WM_SYSKEYUP) || (msg == WM_SYSCHAR)) {
            return 0;
        }
        break;
    case WM_INPUT:
        log_raw_input((HRAWINPUT)lp);
        break;
    case WM_ACTIVATE:
        log_line(L"ACTIVATE   state=%u", (unsigned)(LOWORD(wp)));
        if (g_grab) {
            set_grab(LOWORD(wp) != WA_INACTIVE);   // SDL grabs only while focused
        }
        break;
    case WM_SETFOCUS:
        log_line(L"SETFOCUS");
        break;
    case WM_KILLFOCUS:
        log_line(L"KILLFOCUS  to=%p", (void *)wp);
        break;
    case WM_TIMER:
        if (wp == TIMER_SELFTEST) {
            (void)KillTimer(hwnd, TIMER_SELFTEST);
            HANDLE t = CreateThread(NULL, 0, selftest_thread, NULL, 0, NULL);
            if (t == NULL) {
                log_line(L"CreateThread failed: %lu", GetLastError());
                (void)InterlockedExchange(&g_exit_code, 4);
                (void)DestroyWindow(hwnd);
            } else {
                (void)CloseHandle(t);
            }
        }
        return 0;
    case MSG_SELFTEST_DONE: {
        log_line(L"selftest end, fg=%d", (int)(GetForegroundWindow() == hwnd));
        set_grab(false);
        HANDLE children[2] = { g_child, (HANDLE)lp };
        for (size_t i = 0; i < 2u; ++i) {
            if (children[i] != NULL) {
                (void)TerminateProcess(children[i], 0u);
                (void)WaitForSingleObject(children[i], 2000u);
                (void)CloseHandle(children[i]);
            }
        }
        g_child = NULL;
        (void)DestroyWindow(hwnd);
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        if (dc != NULL) {
            EnterCriticalSection(&g_log_cs);
            RECT rc;
            (void)GetClientRect(hwnd, &rc);
            const HGDIOBJ old = SelectObject(dc, GetStockObject(ANSI_FIXED_FONT));
            TEXTMETRICW tm;
            (void)GetTextMetricsW(dc, &tm);
            const int lh = (tm.tmHeight > 0) ? tm.tmHeight : 14;
            const size_t fit   = (size_t)((rc.bottom > lh) ? (rc.bottom / lh) : 1);
            const size_t have  = (g_line_total < LINE_COUNT) ? g_line_total : LINE_COUNT;
            const size_t shown = (have < fit) ? have : fit;
            for (size_t i = 0; i < shown; ++i) {
                const size_t idx = (g_line_next + LINE_COUNT - shown + i) % LINE_COUNT;
                (void)TextOutW(dc, 4, (int)i * lh, g_lines[idx], (int)wcslen(g_lines[idx]));
            }
            (void)SelectObject(dc, old);
            LeaveCriticalSection(&g_log_cs);
        }
        (void)EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(_In_ HINSTANCE inst, _In_opt_ HINSTANCE prev, _In_ PWSTR cmd, _In_ int show)
{
    (void)prev; (void)cmd;
    InitializeCriticalSection(&g_log_cs);

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; (argv != NULL) && (i < argc); ++i) {
        const bool has_val = (i + 1 < argc);
        if (wcscmp(argv[i], L"--grab") == 0) {
            g_grab = true;
            g_raw  = false;   // see --noraw
        } else if (wcscmp(argv[i], L"--noraw") == 0) {
            g_raw = false;
        } else if (has_val && (wcscmp(argv[i], L"--log") == 0)) {
            g_log = CreateFileW(argv[++i], FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        } else if (has_val && (wcscmp(argv[i], L"--selftest") == 0)) {
            g_selftest = argv[++i];
        } else if (has_val && (wcscmp(argv[i], L"--spawn-before") == 0)) {
            g_spawn_before = argv[++i];
        } else if (has_val && (wcscmp(argv[i], L"--spawn-after") == 0)) {
            g_spawn_after = argv[++i];
        } else if (has_val && (wcscmp(argv[i], L"--inject") == 0)) {
            const int rc = inject_sequence(argv[++i]);   // helper mode
            (void)LocalFree(argv);
            DeleteCriticalSection(&g_log_cs);
            return rc;
        }
    }
    if (g_spawn_before != NULL) {
        g_child = spawn(g_spawn_before);
    }

    WNDCLASSW wc;
    (void)memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc   = wndproc;
    wc.hInstance     = inst;
    wc.hCursor       = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"KeyProbe";
    if (RegisterClassW(&wc) == 0) {
        return 1;
    }
    g_hwnd = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"KeyProbe",
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                             900, 600, NULL, NULL, inst, NULL);
    if (g_hwnd == NULL) {
        return 1;
    }

    RAWINPUTDEVICE rid;
    rid.usUsagePage = 0x01u;
    rid.usUsage     = 0x06u;           // keyboard
    rid.dwFlags     = RIDEV_INPUTSINK; // see raw keys even when not foreground
    rid.hwndTarget  = g_hwnd;
    if (g_raw && !RegisterRawInputDevices(&rid, 1u, (UINT)sizeof rid)) {
        log_line(L"RegisterRawInputDevices failed: %lu", GetLastError());
    }

    (void)ShowWindow(g_hwnd, show);
    (void)SetForegroundWindow(g_hwnd);
    (void)SetFocus(g_hwnd);

    HANDLE tok = NULL;
    TOKEN_ELEVATION el = { 0 };
    DWORD sz = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        (void)GetTokenInformation(tok, TokenElevation, &el, (DWORD)sizeof el, &sz);
        (void)CloseHandle(tok);
    }
    log_line(L"KeyProbe pid=%lu elevated=%lu", GetCurrentProcessId(), el.TokenIsElevated);

    if (g_selftest != NULL) {
        (void)SetTimer(g_hwnd, TIMER_SELFTEST, SELFTEST_DELAY, NULL);
    }

    MSG m;
    BOOL r;
    while ((r = GetMessageW(&m, NULL, 0, 0)) > 0) {
        (void)TranslateMessage(&m);
        (void)DispatchMessageW(&m);
    }

    if (g_log != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(g_log);
    }
    if (argv != NULL) {
        (void)LocalFree(argv);
    }
    DeleteCriticalSection(&g_log_cs);
    return (r < 0) ? 1 : (int)InterlockedCompareExchange(&g_exit_code, 0, 0);
}
