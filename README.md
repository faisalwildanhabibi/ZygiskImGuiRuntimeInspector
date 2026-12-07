# Zygisk ImGui Runtime Inspector (`libil2cpp.so` & `libUE4.so`, `arm64-v8a`)

Template modul **Zygisk** C++20 yang menggabungkan **ImGui Overlay** (`eglSwapBuffers` + Touch Hook) dengan **IL2CPP & UE4 Runtime Inspector** (Dumper, Method/RVA Tracer, AOB Pattern Scanner, Memory Return Patcher, Object/Field Editor) serta lapisan **Stealth** (`DLCLOSE_MODULE_LIBRARY`, compile-time XOR string obfuscation, dan filter `/proc/self/maps`).

## Struktur Proyek

```text
ZygiskImguiIll2cpp/
├── app/
│   ├── build.gradle.kts                 # Konfigurasi NDK arm64-v8a & task assembleZygiskModule
│   └── src/main/cpp/
│       ├── CMakeLists.txt               # FetchContent ImGui v1.91.5 & Dobby
│       ├── config.h                     # Default target package & path config runtime
│       ├── main.cpp                     # Zygisk entry + Companion IPC reader
│       ├── zygisk/zygisk.hpp            # Zygisk API v4 header
│       ├── stealth/
│       │   ├── obfuscate.h              # Compile-time XOR string obfuscation (OBF)
│       │   ├── protection_detector.cpp/.h # Detektor ACE, RASP, & Packer + Safe Mode
│       │   └── stealth.cpp/.h           # Filter /proc/self/maps, mountinfo & TracerPid
│       ├── hook/
│       │   └── hook_manager.cpp/.h      # Dobby wrapper & ARM64 MemoryPatch (mprotect)
│       ├── il2cpp/
│       │   ├── il2cpp_api.cpp/.h        # Dynamic resolver simbol libil2cpp.so
│       │   └── il2cpp_inspector.cpp/.h  # Dumper, Tracer, Patcher, Field Editor, Invoker
│       ├── ue4/
│       │   └── ue4_inspector.cpp/.h     # AOB Scanner, RVA Tracer/Patcher, Mem Editor, UObject Dumper
│       └── imgui_overlay/
│           ├── overlay.cpp/.h           # eglSwapBuffers & InputConsumer touch hook
│           └── menu_ui.cpp/.h           # UI Explorer, Methods, Object Inspector, Stealth
├── module/
│   ├── module.prop
│   └── customize.sh
└── .github/workflows/build.yml          # Workflow build otomatis via GitHub Actions
```

## Cara Build

1. Buka folder `C:\AIAgent\ZygiskImguiIll2cpp` di **Android Studio** (pastikan NDK & CMake 3.22.1 terpasang di SDK Manager), atau jalankan via Gradle:
   ```powershell
   gradle :app:assembleZygiskModule
   ```
2. Hasil paket Magisk/Zygisk akan tersedia di:
   `out/ZygiskImGuiIl2cpp-v1.0.0-arm64.zip`

## Cara Instalasi & Penggunaan

1. Pasang `ZygiskImGuiIl2cpp-v1.0.0-arm64.zip` melalui **Magisk** (dengan Zygisk aktif) atau **KernelSU / APatch** (dengan Zygisk Next / ReZygisk), lalu reboot.
2. Tentukan paket target tanpa perlu kompilasi ulang dengan menulis nama paket ke `/data/local/tmp/zygisk_il2cpp_target.txt`:
   ```sh
   adb shell su -c "echo com.example.game > /data/local/tmp/zygisk_il2cpp_target.txt"
   ```
   *(Jika file tersebut tidak ada, modul akan memakai `DEFAULT_TARGET_PACKAGE` di `app/src/main/cpp/config.h`.)*
3. Jalankan aplikasi target. Tombol mengambang **Runtime Tool** akan muncul di layar:
   - **UE4 Inspector** *(otomatis aktif jika `libUE4.so` terdeteksi)*:
     - **Direct RVA Instrument & Patch**: Masukkan RVA hex relatif terhadap `libUE4.so` untuk melakukan **Trace** (`DobbyInstrument` + tangkap `x0`), **Patch** (`True`, `False`, `Custom Int`, `Restore`).
     - **AOB / Pattern Scanner**: Pindai segmen `r-xp` `libUE4.so` menggunakan pola hex IDA-style (mendukung wildcard `??`).
     - **Pointer & Field Memory Editor**: Baca dan ubah nilai `int32` / `float` pada pointer `x0` yang tertangkap atau pointer manual + offset hex.
     - **UObject Dumper**: Masukkan RVA `GUObjectArray` & `FNamePool` (UE4.23+) untuk dump objek ke `files/ue4_objects.txt`.
   - **IL2CPP Explorer / Methods & Patch / Object Inspector** *(otomatis aktif jika `libil2cpp.so` terdeteksi)*: Dump `dump.cs`, trace method, patch return value, dan edit field.
   - **Stealth & Traces**:
     - **Protection & Security Radar**: Memindai library proteksi yang termuat (ACE `libanogs.so`/`libtersafe.so`, Pairip, AppSealing, DexProtector, Jiagu, Bangcle, dll.).
     - **Safe Mode**: Otomatis mengunci mutasi `.text` jika RASP/Anti-Cheat agresif terdeteksi untuk mencegah *CRC mismatch* atau *crash*.
     - **Filter `/proc/self/*`**: Memfilter `/proc/self/maps`, `mountinfo`, dan menormalkan `TracerPid: 0` di `/proc/self/status`.
