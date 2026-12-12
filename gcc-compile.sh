gcc -std=c99 -Wall -Wextra -Wpedantic -O2 -municode -mwindows LockHook.c -o LockHook.exe -lshell32 -ladvapi32
gcc -std=c99 -Wall -Wextra -Wpedantic -O2 -municode -mwindows -DLOCKHOOK_TEST=1 LockHook.c -o LockHook-test.exe -lshell32 -ladvapi32
gcc -std=c99 -Wall -Wextra -Wpedantic -O2 -municode -mwindows KeyProbe.c -o KeyProbe.exe -lshell32
