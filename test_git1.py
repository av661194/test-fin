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

    # Шаг 2: ищем 4-байтный указатель на TString (ts) ТОЛЬКО в куче (< 0x50000000, исключая luaicp.dll)
    for ts in tstrings:
        ptr_needle = struct.pack("<I", ts)
        a2 = 0x00010000
        while a2 < 0x50000000:
            if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(a2), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == 0x1000 and (mbi.Protect in (0x02, 0x04)): # PAGE_READONLY или PAGE_READWRITE (куча!)
                b2 = ctypes.create_string_buffer(mbi.RegionSize)
                rd2 = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(a2), b2, mbi.RegionSize, ctypes.byref(rd2)):
                    r2 = b2.raw[:rd2.value]
                    idx = 0
                    while True:
                        p2 = r2.find(ptr_needle, idx)
                        if p2 == -1:
                            break
                        k_elem_addr = a2 + p2
                        # Выводим найденный элемент Proto->k и 32 байта вокруг него!
                        log(f"[K_ELEM] Ptr to TString {hex(ts)} @ {hex(k_elem_addr)}: " +
                            " ".join(f"{b:02X}" for b in r2[max(0, p2-8):min(len(r2), p2+24)]))
                    
                        # Ищем заголовок Proto, который ссылается на начало таблицы Proto->k (k_elem_addr - i*8 или k_elem_addr - i*16)
                        k_starts = set()
                        for step in (8, 12, 16):
                            for i in range(5):
                                k_starts.add(struct.pack("<I", k_elem_addr - i * step))
                    
                        a3 = 0x00010000
                        while a3 < 0x50000000:
                            if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(a3), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                                break
                            if mbi.State == 0x1000 and (mbi.Protect in (0x02, 0x04)):
                                b3 = ctypes.create_string_buffer(mbi.RegionSize)
                                rd3 = ctypes.c_size_t(0)
                                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(a3), b3, mbi.RegionSize, ctypes.byref(rd3)):
                                    r3 = b3.raw[:rd3.value]
                                    for kc in k_starts:
                                        p3 = r3.find(kc)
                                        if p3 != -1 and p3 + 40 <= len(r3):
                                            # +0: k, +4: code, +8: p, +12: lineinfo, +16: locvars, +20: upvalues, +24: source, +28: sizeupvalues, +32: sizek, +36: sizecode
                                            k_p, code_p, p_p, line_p, loc_p, up_p, src_p, sz_up, sz_k, sz_code = struct.unpack("<IIIIIIIIII", r3[p3 : p3 + 40])
                                            if 0x00100000 < code_p < 0x50000000 and 150 < sz_code < 2500 and 20 < sz_k < 200:
                                                log(f"[FOUND_PROTO] Proto->k={hex(k_p)} | code_ptr={hex(code_p)} | sizek={sz_k} | sizecode={sz_code}")
                                                bc_buf = ctypes.create_string_buffer(sz_code * 4)
                                                bc_rd = ctypes.c_size_t(0)
                                                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(code_p), bc_buf, sz_code * 4, ctypes.byref(bc_rd)):
                                                    bc_bytes = bc_buf.raw[:bc_rd.value]
                                                    # Проверяем, что это точно начало test_player (82 00 00 00 C5 00 00 00)
                                                    if bc_bytes[:8] == b"\x82\x00\x00\x00\xc5\x00\x00\x00":
                                                        # Берём предпоследние 8 байт (LOADK "#OK" + RETURN) из конца функции:
                                                        # bc_bytes[-12:-4] == b"\x01\x84\x22\x00\x1e\x04\x00\x01"
                                                        ret_ok_patch = bc_bytes[-12:-4]
                                                        written = ctypes.c_size_t(0)
                                                        if k32.WriteProcessMemory(h_proc, ctypes.c_void_p(code_p), ret_ok_patch, 8, ctypes.byref(written)):
                                                            log(f"[PATCHED_OK] test_player @ {hex(code_p)} успешно пропатчен на return '#OK' ({written.value} байт)!")
                            a3 += mbi.RegionSize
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

