# Fortnite Decryptor

Experimental Windows x64 C++ reconstruction of an existing EacStaticUnpacker binary. This is independently written source based on reverse engineering, not the original source or an official Epic Games product.

## Using the release

Extract the release ZIP and double-click EacUnpacker.exe. Select the packed executable, choose a new output filename, and confirm unpacking. The console shows progress and a dialog reports the result. Existing files are never overwritten.

Requires Windows x64 and the Microsoft Visual C++ v14 x64 runtime. The release executable is unsigned.

**Unpacking executes decryption routines embedded in the selected input with your Windows permissions. Only use trusted inputs. Native execution is not sandboxed and has no timeout.**

## Command line

```powershell
.\EacUnpacker.exe --inspect "packed.exe"
.\EacUnpacker.exe --allow-native "packed.exe" "unpacked.exe"
```

`--inspect` decodes metadata without executing input code. `--extract-dir DIRECTORY` optionally exports inspection data into a new directory. Without an output argument, unpacking writes a sibling file with `_dec` added to its name.

## Compatibility and testing

- Full unpacking verified on Fortnite 43.11 build 60803671: 98,816 native pages passed hash verification, with an independently checked output PE checksum.
- Full unpacking also verified on an older user-supplied sample: 75,582 native pages verified. Its exact release version was not established.
- Five archive files labeled 30.20, 31.41, 32.11, 33.30, and 36.20 were rejected during format inspection. Their processing history is unknown; these are not conclusive version-wide compatibility results.
- The current source passes the synthetic integration suite. After the readability refactor, inspection output matched the preceding build on both successful samples.
- Successful unpacking does not guarantee game startup or online compatibility. The 43.11 output reached engine initialization in a separate launch test but stopped at a missing project descriptor.
- Future versions and all existing builds are not guaranteed to work. Output is normalized and checksummed; original executable signatures are not restored.

## Build and test

Use CMake 3.25+, an x64 MSVC C++20 toolchain, and the Windows SDK:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
python -m pip install cryptography pefile
ctest --test-dir build -C Release --output-on-failure
```

Python is needed only for the tests. The application uses Windows APIs and the C++ runtime.

## Reading the code

Start with `unpack_file()` in `src/main.cpp`. It coordinates container decoding, PE validation, metadata decryption, native page decryption, and PE reconstruction. The file picker, reports, and reconstruction steps have separate functions. Format constants are named near the top of the file; `.clang-format` defines the formatting style.

## Distribution contents

Only the reconstruction source, synthetic tests, build configuration, and documentation are included. Game executables, extracted game code, downloaded dependencies, and account credentials are excluded.

No license has been selected for this source distribution yet.
