# Fortnite Decryptor

A Windows x64 utility for decrypting and unpacking Fortnite executables. Select a file through the built-in file picker or use the command-line interface to inspect, decrypt, and export it.

**Scope:** For packed Fortnite executables newer than v30.00. Already-unpacked executables are not supported. Support for every build in this range is not guaranteed.

**Works with the latest Fortnite release tested: v43.11, build 60803671 (November 27, 2026).**

## Download

Download **EacUnpacker-Windows-x64.zip** from the [latest release](https://github.com/stelemanuele77/fortnite-decryptor/releases), then extract it to a folder of your choice.

**Requirements:** Windows x64 and the Microsoft Visual C++ v14 x64 runtime.

## Quick start

1. Open `EacUnpacker.exe`.
2. Select the packed Fortnite executable.
3. Choose a name and location for the unpacked file.
4. Confirm to begin. Progress appears in the console, followed by a completion dialog.

The original file is preserved, and existing output files are never overwritten.

> **Trusted files only:** unpacking executes decryption routines embedded in the selected file with your Windows permissions. Native execution is not sandboxed.

## Features

- File picker for interactive use.
- Command-line interface for inspection and unpacking.
- Verification of decrypted pages and the rebuilt PE checksum.
- Optional export of decoded metadata and embedded decryptor data.
- Clear progress reporting and error messages.

## Command-line usage

Inspect an executable without running its embedded routines:

```powershell
.\EacUnpacker.exe --inspect "packed.exe"
```

Decrypt and save to a new file:

```powershell
.\EacUnpacker.exe --allow-native "packed.exe" "unpacked.exe"
```

Export inspection data to a new directory:

```powershell
.\EacUnpacker.exe --inspect --extract-dir "inspection" "packed.exe"
```

If the output path is omitted, the unpacker adds `_dec` to the input filename. Run without arguments to open the file picker.

## Build from source

Requires CMake 3.25+, an x64 MSVC toolchain with C++20 support, and the Windows SDK.

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
```

The compiled executable is written to `build/Release/EacUnpacker.exe`.

To run the synthetic integration tests, install Python and the test dependencies:

```powershell
python -m pip install cryptography pefile
ctest --test-dir build -C Release --output-on-failure
```

## Source overview

The processing pipeline starts at `unpack_file()` in [`src/main.cpp`](src/main.cpp): container decoding, PE validation, metadata decryption, native page decryption, and executable rebuilding. File selection, reporting, and PE rebuilding use separate helpers. Formatting is defined in `.clang-format`.

Release downloads include SHA-256 checksums. The Windows executable is unsigned. No game files are included.
