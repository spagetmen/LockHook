cl /W4 /O2 LockHook.c user32.lib advapi32.lib shell32.lib /link /SUBSYSTEM:WINDOWS
cl /W4 /O2 /DLOCKHOOK_TEST=1 LockHook.c /Fe:LockHook-test.exe user32.lib advapi32.lib shell32.lib /link /SUBSYSTEM:WINDOWS
cl /W4 /O2 KeyProbe.c user32.lib gdi32.lib shell32.lib advapi32.lib /link /SUBSYSTEM:WINDOWS
