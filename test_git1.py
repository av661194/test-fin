import os, sys, glob, re, time, ctypes
from ctypes import wintypes
import hashlib
import ecdsa
import struct


LOG_FILE = "patch_log.txt"

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")



def find_game_pid(target_name="XR_3DA.exe"):
    TH32CS_SNAPPROCESS = 0x00000002
    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_char * 260),
        ]

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return None

    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    pid = None
    if kernel32.Process32First(snap, ctypes.byref(pe)):
        while True:
            exe = pe.szExeFile.decode("utf-8", errors="ignore")
            if exe.lower() == target_name.lower():
                pid = pe.th32ProcessID
                break
            if not kernel32.Process32Next(snap, ctypes.byref(pe)):
                break
    kernel32.CloseHandle(snap)
    return pid



def dump_test_player_proto(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h_proc = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h_proc:
        return

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0x00010000
    needle = b" test_player context = %d/%s "
    tstrings = []

    # Шаг 1: находим точный TString в куче Lua 5.1 (tt == 0x04 за 12 байт до текста, len == 29 за 4 байта до текста)
    while addr < 0x7FFFFFFF:
        if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and (mbi.Protect in (0x02, 0x04, 0x20, 0x40)):
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            rd = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(rd)):
                raw = buf.raw[:rd.value]
                pos = raw.find(needle)
                if pos != -1 and pos >= 16:
                    # Проверяем сигнатуру заголовка TString Lua 5.1: байт -12 == 0x04 (LUA_TSTRING), dword -4 == 29
                    if raw[pos - 12] == 0x04 and struct.unpack("<I", raw[pos - 4 : pos])[0] == len(needle):
                        tstr_addr = addr + pos - 16
                        tstrings.append(tstr_addr)
                        log(f"[+] Exact Lua 5.1 TString @ {hex(tstr_addr)}")
        addr += mbi.RegionSize

    # Шаг 2: ищем 16-байтный TValue (MSVC Lua 5.1 x86): [ptr (4 байта)] [pad (4 байта)] [tt=4 (4 байта)] [pad (4 байта)]
    for ts in tstrings:
        ptr_needle = struct.pack("<I", ts)
        a2 = 0x00010000
        while a2 < 0x7FFFFFFF:
            if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(a2), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == 0x1000 and (mbi.Protect in (0x02, 0x04, 0x20, 0x40)):
                b2 = ctypes.create_string_buffer(mbi.RegionSize)
                rd2 = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(a2), b2, mbi.RegionSize, ctypes.byref(rd2)):
                    r2 = b2.raw[:rd2.value]
                    idx = 0
                    while True:
                        p2 = r2.find(ptr_needle, idx)
                        if p2 == -1:
                            break
                        # Проверяем, что через 8 байт стоит тег типа LUA_TSTRING (04 00 00 00)
                        if p2 + 12 <= len(r2) and r2[p2 + 8 : p2 + 12] == b"\x04\x00\x00\x00":
                            k_addr = a2 + p2
                            log(f"[FOUND_K_16B] TValue in Proto->k @ {hex(k_addr)}!")
                            # Ищем начало байткода test_player (83 00 00 00 = OP_LOADBOOL R(2), false) в радиусе +-8192 байт
                            win_start = max(0, p2 - 8192)
                            win_end = min(len(r2), p2 + 8192)
                            window = r2[win_start:win_end]
                            c_idx = 0
                            while True:
                                c_off = window.find(b"\x83\x00\x00\x00", c_idx)
                                if c_off == -1:
                                    break
                                if c_off + 8 < len(window) and window[c_off + 4] == 0xC5:
                                    code_addr = a2 + win_start + c_off
                                    log(f"[FOUND_CODE] test_player bytecode @ {hex(code_addr)}!")
                                    log("  First 32 bytes: " + " ".join(f"{b:02X}" for b in window[c_off : c_off + 32]))
                                c_idx = c_off + 4
                        idx = p2 + 4
            a2 += mbi.RegionSize



    k32.CloseHandle(h_proc)



   
  


if __name__ == "__main__":
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("=== Дамп test_player (ожидание) ===\n")

    log("[*] Запусти этот EXE, затем в игре нажми 'Загрузить' на limansk.sav...")
    try:
        while True:
            pid = find_game_pid("XR_3DA.exe")
            if pid:
                dump_test_player_proto(pid)
                # Проверяем, записалось ли что-то в лог
                with open(LOG_FILE, "r", encoding="utf-8") as f:
                    if "[D2]" in f.read():
                        log("[+] Дамп успешно снят! Можно закрывать.")
                        break
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

