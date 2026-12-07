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
    needle = b"test_player context ="
    str_obj = None

    while addr < 0x7FFFFFFF:
        if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and (mbi.Protect & 0x04 or mbi.Protect & 0x02 or mbi.Protect & 0x40):
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            rd = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(rd)):
                raw = buf.raw[:rd.value]
                pos = raw.find(needle)
                if pos != -1:
                    # 1. Точное начало GCstr в LuaJIT 2.0 x86 (заголовок 16 байт)
                    str_obj = addr + pos - 16
                    log(f"[+] GCstr @ {hex(str_obj)}")
                    break
        addr += mbi.RegionSize

    if str_obj:
        ptr_needle = struct.pack("<I", str_obj)
        a2 = 0x00010000
        while a2 < 0x7FFFFFFF:
            if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(a2), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == 0x1000 and (mbi.Protect & 0x04 or mbi.Protect & 0x02 or mbi.Protect & 0x40):
                b2 = ctypes.create_string_buffer(mbi.RegionSize)
                rd2 = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(a2), b2, mbi.RegionSize, ctypes.byref(rd2)):
                    r2 = b2.raw[:rd2.value]
                    p2 = r2.find(ptr_needle)
                    # ... при поиске ptr_needle:
                    # Убираем ограничение > 0x30000000, так как куча LuaJIT находится в младших адресах!
                    if p2 != -1:
                        # Дампим от p2 до p2 + 300 байт (там будут константы, заголовок GCproto и первые инструкции)
                        s = p2
                        e = min(len(r2), p2 + 300)
                        log(f"[PROTO_CANDIDATE] @ {hex(a2 + s)}: " + " ".join(f"{b:02X}" for b in r2[s:e]))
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

