// Independent C++ reconstruction; see README.md for format and compatibility limits.
#include <windows.h>
#include <commdlg.h>
#include <bcrypt.h>
#include <imagehlp.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using ByteBuffer = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;
using MutableByteView = std::span<std::uint8_t>;
using Uint32 = std::uint32_t;
using Uint64 = std::uint64_t;
constexpr Uint64 PageSize = 4096;
constexpr Uint64 PreferredImageBase = 0x140000000;
constexpr Uint64 HashSeed = 0x16f11fe89b0d677c;
constexpr Uint64 HashMultiplier = 0x6eed0e9da4d94a4f;

constexpr std::array<unsigned, 4> AesMetadataDirectories{
    IMAGE_DIRECTORY_ENTRY_RESOURCE, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_DIRECTORY_ENTRY_IAT};
constexpr Uint64 ContainerSignature = 0x3c7a8a0ccb53e178;
constexpr Uint64 ContainerSignatureOffset = 0x200;
constexpr Uint64 ContainerModeOffset = 0x208;
constexpr Uint64 ContainerIvOffset = 0x24a;
constexpr Uint64 ContainerLengthOffset = 0x25a;
constexpr Uint64 ContainerPayloadOffset = 0x262;
constexpr size_t NativeFunctionCount = 50;
constexpr size_t NativeCodeOffset = sizeof(Uint32) * (NativeFunctionCount + 1);

[[noreturn]] void fail(const std::string& message) {
    throw std::runtime_error(message);
}
void require(bool condition, const std::string& message) {
    if (!condition) {
        fail(message);
    }
}
std::string hex(Uint64 value) {
    std::ostringstream formatted;
    formatted << "0x" << std::hex << value;
    return formatted.str();
}
void check_range(Uint64 total, Uint64 offset, Uint64 count) {
    require(offset <= total && count <= total - offset,
            "File/image range out of bounds: " + hex(offset) + "+" + hex(count));
}
ByteView slice(ByteView buffer, Uint64 offset, Uint64 length) {
    check_range(buffer.size(), offset, length);
    return buffer.subspan(static_cast<size_t>(offset), static_cast<size_t>(length));
}
template <class T> T read_value(ByteView buffer, Uint64 offset) {
    T value{};
    auto message = slice(buffer, offset, sizeof(T));
    std::memcpy(&value, message.data(), sizeof(T));
    return value;
}
template <class T> void write_value(MutableByteView buffer, Uint64 offset, const T& value) {
    check_range(buffer.size(), offset, sizeof(T));
    std::memcpy(buffer.data() + offset, &value, sizeof(T));
}
void copy_into(MutableByteView destination, Uint64 offset, ByteView source) {
    check_range(destination.size(), offset, source.size());
    std::memmove(destination.data() + offset, source.data(), source.size());
}
Uint32 checked_uint32(Uint64 length) {
    require(length <= UINT32_MAX, "32-bit size overflow");
    return static_cast<Uint32>(length);
}
Uint64 align_up(Uint64 length, Uint64 alignment) {
    require(alignment != 0 && length <= UINT64_MAX - (alignment - 1), "Alignment overflow");
    return (length + alignment - 1) / alignment * alignment;
}

struct UniqueFileHandle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit UniqueFileHandle(HANDLE value) : value(value) {}
    ~UniqueFileHandle() {
        if (value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
        }
    }
    UniqueFileHandle(const UniqueFileHandle&) = delete;
    UniqueFileHandle& operator=(const UniqueFileHandle&) = delete;
};
ByteBuffer read_file(const fs::path& path) {
    UniqueFileHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    require(file.value != INVALID_HANDLE_VALUE,
            "Cannot open input (Win32 " + std::to_string(GetLastError()) + ")");
    LARGE_INTEGER size{};
    require(GetFileSizeEx(file.value, &size) && size.QuadPart > 0 && size.QuadPart <= 0x80000000LL,
            "Input must be nonempty and at most 2 GiB");
    ByteBuffer bytes(static_cast<size_t>(size.QuadPart));
    for (size_t offset = 0; offset < bytes.size();) {
        DWORD bytes_requested =
                  static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 1 << 20)),
              bytes_read = 0;
        require(
            ReadFile(file.value, bytes.data() + offset, bytes_requested, &bytes_read, nullptr) &&
                bytes_read > 0,
            "Input read failed");
        offset += bytes_read;
    }
    return bytes;
}
void write_new_file(const fs::path& path, ByteView bytes) {
    UniqueFileHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL, nullptr));
    require(file.value != INVALID_HANDLE_VALUE,
            "Cannot create output; existing files are never overwritten (Win32 " +
                std::to_string(GetLastError()) + ")");
    try {
        for (size_t offset = 0; offset < bytes.size();) {
            DWORD bytes_requested =
                      static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 1 << 20)),
                  bytes_written = 0;
            require(WriteFile(file.value, bytes.data() + offset, bytes_requested, &bytes_written,
                              nullptr) &&
                        bytes_written > 0,
                    "Output write failed");
            offset += bytes_written;
        }
        require(FlushFileBuffers(file.value) != 0, "Output flush failed");
    } catch (...) {
        CloseHandle(file.value);
        file.value = INVALID_HANDLE_VALUE;
        DeleteFileW(path.c_str());
        throw;
    }
}
// Reverse the byte recurrence from the end: each byte depends on its decoded successor.
void decode_byte_chain(MutableByteView data) {
    require(!data.empty(), "Empty byte chain");
    const size_t last = data.size() - 1;
    data[last] = static_cast<std::uint8_t>(data[last] - 3 * last);
    for (size_t i = last; i-- > 0;) {
        data[i] = static_cast<std::uint8_t>(data[i] - 3 * i - data[i + 1]);
    }
}
// These constants and unsigned wraparound are part of the recovered file format.
Uint64 mix_hash(Uint64 hash, Uint64 value) {
    Uint64 mixed = (hash ^ value ^ 0x432e) * HashMultiplier;
    return (mixed ^ ((mixed >> 32) >> (mixed >> 60))) * HashMultiplier;
}
Uint64 compute_page_hash(ByteView data) {
    require(data.size() == PageSize, "Hash requires one page");
    Uint64 hash = HashSeed;
    for (Uint64 i = 0; i < PageSize; i += 8) {
        hash = mix_hash(hash, read_value<Uint64>(data, i));
    }
    return hash;
}
// The DOS stub is excluded. The low 32 bits of this hash seed page parameters.
Uint64 compute_header_hash(ByteView header) {
    require(header.size() == PageSize, "Header hash requires one page");
    Uint64 hash = HashSeed;
    for (size_t i = 0x3c; i < header.size(); ++i) {
        hash = mix_hash(hash, header[i]);
    }
    return hash;
}

class AesCbcDecryptor {
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    void cleanup() noexcept {
        if (key_) {
            BCryptDestroyKey(key_);
        }
        if (algorithm_) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
        }
        key_ = nullptr;
        algorithm_ = nullptr;
    }
    static void check(NTSTATUS status) {
        require(status >= 0, "Windows CNG error " + hex(static_cast<Uint32>(status)));
    }

  public:
    AesCbcDecryptor() {
        std::array<UCHAR, 32> key{0x0d, 0xbd, 0x6f, 0x43, 0xc9, 0x76, 0x9d, 0x4e, 0x59, 0xf6, 0x0b,
                                  0x84, 0x32, 0x36, 0x2e, 0x3e, 0x9e, 0xce, 0xd7, 0x4a, 0x4d, 0x0c,
                                  0x01, 0xd7, 0xb6, 0x0c, 0x68, 0x32, 0x35, 0x83, 0xe4, 0x4d};
        try {
            check(BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_AES_ALGORITHM, nullptr, 0));
            check(BCryptSetProperty(
                algorithm_, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
                sizeof(BCRYPT_CHAIN_MODE_CBC), 0));
            check(BCryptGenerateSymmetricKey(algorithm_, &key_, nullptr, 0, key.data(),
                                             static_cast<ULONG>(key.size()), 0));
        } catch (...) {
            cleanup();
            throw;
        }
    }
    ~AesCbcDecryptor() {
        cleanup();
    }
    AesCbcDecryptor(const AesCbcDecryptor&) = delete;
    AesCbcDecryptor& operator=(const AesCbcDecryptor&) = delete;
    ByteBuffer decrypt(ByteView ciphertext, std::array<UCHAR, 16> iv) const {
        require(!ciphertext.empty() && ciphertext.size() % 16 == 0,
                "Invalid AES ciphertext length");
        ULONG length = checked_uint32(ciphertext.size()), bytes_decrypted = 0;
        ByteBuffer plaintext(length);
        check(BCryptDecrypt(key_, const_cast<PUCHAR>(ciphertext.data()), length, nullptr, iv.data(),
                            16, plaintext.data(), length, &bytes_decrypted, 0));
        require(bytes_decrypted == length, "Unexpected AES output size");
        return plaintext;
    }
};

struct DecodedImage {
    ByteBuffer bytes;
    bool uses_page_encryption = false;
    unsigned outer_mode = 0;
    std::array<UCHAR, 16> iv{};
};
// Mode 1: AES-decrypt the entire embedded image (retain validated padding).
// Mode 2: copy the embedded paged image and AES-decrypt its first page.
// Mode 3: restore a saved encrypted header into the original paged image.
// Without the signature, treat the input as a bare image with a chained header.
DecodedImage decode_container(ByteBuffer file_bytes, AesCbcDecryptor& aes) {
    DecodedImage image;
    if (file_bytes.size() < ContainerPayloadOffset ||
        read_value<Uint64>(file_bytes, ContainerSignatureOffset) != ContainerSignature) {
        image.bytes = std::move(file_bytes);
        return image;
    }
    image.outer_mode = read_value<std::uint16_t>(file_bytes, ContainerModeOffset);
    require(image.outer_mode >= 1 && image.outer_mode <= 3, "Unsupported outer-container mode");
    Uint64 length_or_header_offset = read_value<Uint64>(file_bytes, ContainerLengthOffset);
    require(length_or_header_offset && length_or_header_offset <= UINT32_MAX &&
                length_or_header_offset % 16 == 0,
            "Invalid outer length/offset");
    std::memcpy(image.iv.data(), slice(file_bytes, ContainerIvOffset, 16).data(), 16);
    if (image.outer_mode == 1) {
        image.bytes = aes.decrypt(
            slice(file_bytes, ContainerPayloadOffset, length_or_header_offset), image.iv);
        const unsigned padding_length = image.bytes.back();
        require(padding_length && padding_length <= 16, "Invalid PKCS#7 padding");
        require(std::all_of(image.bytes.end() - padding_length, image.bytes.end(),
                            [padding_length](auto byte) { return byte == padding_length; }),
                "Invalid PKCS#7 padding");
    } else {
        require(length_or_header_offset >= PageSize && length_or_header_offset % PageSize == 0,
                "Invalid paged-image length or saved-header offset");
        image.uses_page_encryption = true;
        if (image.outer_mode == 2) {
            auto source = slice(file_bytes, ContainerPayloadOffset, length_or_header_offset);
            image.bytes.assign(source.begin(), source.end());
            auto header = aes.decrypt(slice(image.bytes, 0, PageSize), image.iv);
            copy_into(image.bytes, 0, header);
        } else {
            auto header =
                aes.decrypt(slice(file_bytes, length_or_header_offset, PageSize), image.iv);
            image.bytes = std::move(file_bytes);
            copy_into(image.bytes, 0, header);
        }
    }
    return image;
}

struct PeImage {
    ByteBuffer header;
    Uint32 nt_offset = 0;
    IMAGE_NT_HEADERS64 nt{};
    std::vector<IMAGE_SECTION_HEADER> sections;
    Uint32 image_size() const {
        return nt.OptionalHeader.SizeOfImage;
    }
    IMAGE_DATA_DIRECTORY directory(unsigned i) const {
        return nt.OptionalHeader.DataDirectory[i];
    }
};
PeImage parse_pe_header(const DecodedImage& image) {
    static_assert(sizeof(IMAGE_NT_HEADERS64) == 0x108);
    static_assert(sizeof(IMAGE_SECTION_HEADER) == 40);
    PeImage pe;
    auto header_page = slice(image.bytes, 0, PageSize);
    pe.header.assign(header_page.begin(), header_page.end());
    if (!image.uses_page_encryption) {
        decode_byte_chain(pe.header);
    }
    pe.nt_offset = read_value<Uint32>(pe.header, 0x3c);
    pe.nt = read_value<IMAGE_NT_HEADERS64>(pe.header, pe.nt_offset);
    const auto& optional_header = pe.nt.OptionalHeader;
    require(pe.nt.Signature == IMAGE_NT_SIGNATURE &&
                pe.nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
                optional_header.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                optional_header.ImageBase == 0 && optional_header.SectionAlignment == PageSize &&
                optional_header.FileAlignment == 512 &&
                pe.nt.FileHeader.SizeOfOptionalHeader == 0xf0 &&
                optional_header.NumberOfRvaAndSizes == 16,
            "Unsupported decoded PE layout");
    require(pe.nt.FileHeader.NumberOfSections >= 1 && pe.nt.FileHeader.NumberOfSections <= 96 &&
                optional_header.SizeOfHeaders <= PageSize &&
                optional_header.SizeOfImage >= PageSize &&
                optional_header.SizeOfImage % PageSize == 0,
            "Invalid PE geometry");
    check_range(image.bytes.size(), 0, optional_header.SizeOfImage);
    check_range(optional_header.SizeOfHeaders, pe.nt_offset,
                sizeof(IMAGE_NT_HEADERS64) + Uint64(pe.nt.FileHeader.NumberOfSections) * 40);
    for (unsigned section_index = 0; section_index < pe.nt.FileHeader.NumberOfSections;
         ++section_index) {
        auto section = read_value<IMAGE_SECTION_HEADER>(pe.header, Uint64(pe.nt_offset) + 0x108 +
                                                                       Uint64(section_index) * 40);
        require(section.VirtualAddress % PageSize == 0, "Unaligned virtual section");
        check_range(optional_header.SizeOfImage, section.VirtualAddress, section.Misc.VirtualSize);
        pe.sections.push_back(section);
    }
    return pe;
}
// The per-page hash table immediately follows the virtual image, with one uint64 per page.
void verify_page_hash(const DecodedImage& image, Uint32 image_size, Uint32 page_index,
                      ByteView page_bytes) {
    Uint64 expected_hash =
        read_value<Uint64>(image.bytes, Uint64(image_size) + Uint64(page_index) * 8);
    require(compute_page_hash(page_bytes) == expected_hash,
            "Page hash mismatch at RVA " + hex(Uint64(page_index) * PageSize));
}
template <class Visitor>
void visit_pages_in_range(Uint32 image_size, Uint64 start, Uint64 size, Visitor visit_page) {
    if (!size) {
        return;
    }
    check_range(image_size, start, size);
    for (Uint64 page_index = start / PageSize; page_index <= (start + size - 1) / PageSize;
         ++page_index) {
        visit_page(checked_uint32(page_index));
    }
}
template <class Visitor>
void visit_tls_ranges(const DecodedImage& image, const PeImage& pe, Visitor visit_bytes) {
    auto tls_directory = pe.directory(IMAGE_DIRECTORY_ENTRY_TLS);
    if (!tls_directory.Size) {
        return;
    }
    auto tls = read_value<IMAGE_TLS_DIRECTORY64>(image.bytes, tls_directory.VirtualAddress);
    require(tls.EndAddressOfRawData >= tls.StartAddressOfRawData, "Invalid TLS template");
    visit_bytes(tls.StartAddressOfRawData, tls.EndAddressOfRawData - tls.StartAddressOfRawData);
    if (!tls.AddressOfCallBacks) {
        return;
    }
    Uint64 cursor = tls.AddressOfCallBacks;
    for (Uint64 callback_index = 0;; ++callback_index, cursor += 8) {
        check_range(pe.image_size(), cursor, 8);
        visit_bytes(cursor, 8);
        if (read_value<Uint64>(image.bytes, cursor) == 0) {
            break;
        }
        require(callback_index < 4096, "Unterminated TLS callback array");
    }
}
// Metadata must be readable before selecting native pages. Shared pages are decrypted once.
size_t decrypt_metadata_pages(DecodedImage& image, const PeImage& pe, AesCbcDecryptor& aes) {
    if (!image.uses_page_encryption) {
        return 0;
    }
    verify_page_hash(image, pe.image_size(), 0, slice(image.bytes, 0, PageSize));
    std::set<Uint32> decrypted_pages{0};
    auto decrypt_range = [&](Uint64 rva, Uint64 size) {
        visit_pages_in_range(pe.image_size(), rva, size, [&](Uint32 page_index) {
            if (decrypted_pages.contains(page_index)) {
                return;
            }
            auto iv = image.iv;
            write_value<Uint64>(iv, 0, read_value<Uint64>(iv, 0) ^ page_index);
            auto plaintext =
                aes.decrypt(slice(image.bytes, Uint64(page_index) * PageSize, PageSize), iv);
            verify_page_hash(image, pe.image_size(), page_index, plaintext);
            copy_into(image.bytes, Uint64(page_index) * PageSize, plaintext);
            decrypted_pages.insert(page_index);
        });
    };
    for (auto directory_index : AesMetadataDirectories) {
        auto directory = pe.directory(directory_index);
        decrypt_range(directory.VirtualAddress, directory.Size);
    }
    visit_tls_ranges(image, pe, decrypt_range);
    return decrypted_pages.size() - 1;
}
// Preserve section/page order: changing it changes consumption of the MT19937 stream.
std::vector<Uint32> select_native_pages(const DecodedImage& image, const PeImage& pe) {
    std::set<Uint32> excluded_pages;
    auto exclude_range = [&](Uint64 rva, Uint64 size) {
        visit_pages_in_range(pe.image_size(), rva, size,
                             [&](Uint32 page_index) { excluded_pages.insert(page_index); });
    };
    for (auto directory_index : AesMetadataDirectories) {
        auto directory = pe.directory(directory_index);
        exclude_range(directory.VirtualAddress, directory.Size);
    }
    visit_tls_ranges(image, pe, exclude_range);
    std::vector<Uint32> pages;
    for (const auto& section : pe.sections) {
        if (!section.Misc.VirtualSize || (section.Characteristics & IMAGE_SCN_MEM_WRITE)) {
            continue;
        }
        for (Uint64 page_index = section.VirtualAddress / PageSize;
             page_index <
             (Uint64(section.VirtualAddress) + section.Misc.VirtualSize + PageSize - 1) / PageSize;
             ++page_index) {
            if (!excluded_pages.contains(checked_uint32(page_index))) {
                pages.push_back(checked_uint32(page_index));
            }
        }
    }
    return pages;
}

struct NativeDecryptorTable {
    Uint64 file_offset = 0;
    Uint32 container_length = 0;
    std::array<Uint32, NativeFunctionCount> offsets{};
    ByteBuffer code;
};
// After the hash table: encoded length, 50 relative function offsets, then native code.
NativeDecryptorTable read_native_decryptors(const DecodedImage& image, const PeImage& pe) {
    NativeDecryptorTable decryptors;
    decryptors.file_offset = Uint64(pe.image_size()) + Uint64(pe.image_size() / PageSize) * 8;
    decryptors.container_length = read_value<Uint32>(image.bytes, decryptors.file_offset);
    require(decryptors.container_length > NativeCodeOffset &&
                decryptors.container_length <= 0x400000,
            "Invalid native-function container length");
    auto encoded_blob = slice(image.bytes, decryptors.file_offset, decryptors.container_length);
    ByteBuffer blob(encoded_blob.begin(), encoded_blob.end());
    decode_byte_chain(MutableByteView(blob).subspan(4));
    for (unsigned function_index = 0; function_index < NativeFunctionCount; ++function_index) {
        decryptors.offsets[function_index] =
            read_value<Uint32>(blob, 4 + Uint64(function_index) * 4);
        require(decryptors.offsets[function_index] < blob.size() - NativeCodeOffset &&
                    (function_index == 0 ||
                     decryptors.offsets[function_index] > decryptors.offsets[function_index - 1]),
                "Invalid native-function offsets");
    }
    require(decryptors.offsets[0] == 0, "First native function must start at zero");
    decryptors.code.assign(blob.begin() + NativeCodeOffset, blob.end());
    return decryptors;
}

// Deliberately separated from C++ objects: MSVC SEH cannot unwind their destructors.
using NativeFunction = void (*)(const void*, const void*, void*);
__declspec(noinline) DWORD invoke_native_decryptor(NativeFunction function, const void* key,
                                                   const void* nonce, void* page) {
    __try {
        function(key, nonce, page);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}
class ExecutableCode {
    void* address_ = nullptr;

  public:
    explicit ExecutableCode(ByteView code) {
        address_ = VirtualAlloc(nullptr, code.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        require(address_ != nullptr, "VirtualAlloc failed");
        std::memcpy(address_, code.data(), code.size());
        DWORD previous_protection = 0;
        if (!VirtualProtect(address_, code.size(), PAGE_EXECUTE_READ, &previous_protection) ||
            !FlushInstructionCache(GetCurrentProcess(), address_, code.size())) {
            VirtualFree(address_, 0, MEM_RELEASE);
            address_ = nullptr;
            fail("Cannot make native functions executable");
        }
    }
    ~ExecutableCode() {
        if (address_) {
            VirtualFree(address_, 0, MEM_RELEASE);
        }
    }
    ExecutableCode(const ExecutableCode&) = delete;
    ExecutableCode& operator=(const ExecutableCode&) = delete;
    NativeFunction at(Uint32 offset) const {
        return reinterpret_cast<NativeFunction>(static_cast<std::uint8_t*>(address_) + offset);
    }
};
// Both formats use the same functions but consume different PRNG parameter layouts.
void decrypt_native_pages(DecodedImage& image, const PeImage& pe,
                          const NativeDecryptorTable& decryptors, const std::vector<Uint32>& pages,
                          Uint32 seed, bool allow_native_execution) {
    if (pages.empty()) {
        return;
    }
    require(allow_native_execution, "Native page decryption requires --allow-native. It executes "
                                    "code from the input; --inspect does not.");
    std::cerr << "Executing input-supplied native decryptors in this process.\n";
    ExecutableCode code(decryptors.code);
    std::mt19937 parameter_generator(seed);
    alignas(16) std::array<std::uint8_t, 320> parameters{};
    alignas(16) std::array<std::uint8_t, 4096> page_buffer{};
    size_t pages_processed = 0;
    for (Uint32 page_index : pages) {
        if (image.uses_page_encryption) {
            for (unsigned parameter_index = 0; parameter_index < 12; ++parameter_index) {
                write_value<Uint32>(parameters, Uint64(parameter_index) * 4,
                                    static_cast<Uint32>(parameter_generator()));
            }
        } else {
            for (unsigned parameter_index = 0; parameter_index < 309; ++parameter_index) {
                parameters[parameter_index] = static_cast<std::uint8_t>(parameter_generator());
            }
        }
        copy_into(page_buffer, 0, slice(image.bytes, Uint64(page_index) * PageSize, PageSize));
        unsigned function_index =
            static_cast<unsigned>(mix_hash(0, page_index) % NativeFunctionCount);
        DWORD error = invoke_native_decryptor(
            code.at(decryptors.offsets[function_index]),
            parameters.data() + (image.uses_page_encryption ? 0 : 0x50),
            parameters.data() + (image.uses_page_encryption ? 0x20 : 0xcb), page_buffer.data());
        require(error == 0,
                "Native decryptor " + std::to_string(function_index) + " raised " + hex(error));
        verify_page_hash(image, pe.image_size(), page_index, page_buffer);
        copy_into(image.bytes, Uint64(page_index) * PageSize, page_buffer);
        if (++pages_processed % 8192 == 0) {
            std::cerr << "Verified " << pages_processed << " / " << pages.size()
                      << " native pages\n";
        }
    }
}

// Packed pointers are base-zero RVAs. Rebuild them as DIR64 pointers at the preferred base.
size_t apply_base_relocations(DecodedImage& image, const PeImage& pe) {
    auto relocation_directory = pe.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    check_range(pe.image_size(), relocation_directory.VirtualAddress, relocation_directory.Size);
    Uint64 cursor = relocation_directory.VirtualAddress,
           directory_end = cursor + relocation_directory.Size;
    size_t relocation_count = 0;
    while (cursor < directory_end) {
        check_range(directory_end, cursor, 8);
        auto block = read_value<IMAGE_BASE_RELOCATION>(image.bytes, cursor);
        require(block.SizeOfBlock >= 8 && block.SizeOfBlock % 2 == 0 &&
                    block.SizeOfBlock <= directory_end - cursor,
                "Invalid relocation block");
        for (Uint64 entry_offset = 8; entry_offset < block.SizeOfBlock; entry_offset += 2) {
            auto encoded_entry = read_value<std::uint16_t>(image.bytes, cursor + entry_offset);
            unsigned relocation_type = encoded_entry >> 12;
            if (relocation_type == IMAGE_REL_BASED_ABSOLUTE) {
                continue;
            }
            require(relocation_type == IMAGE_REL_BASED_DIR64, "Unsupported relocation type");
            Uint64 target_rva = Uint64(block.VirtualAddress) + (encoded_entry & 0xfff);
            require(target_rva >= PageSize, "Invalid relocation target in header");
            check_range(pe.image_size(), target_rva, 8);
            Uint64 original_rva = read_value<Uint64>(image.bytes, target_rva);
            require(original_rva < pe.image_size(), "Relocation value is not a base-zero RVA");
            write_value<Uint64>(image.bytes, target_rva, original_rva + PreferredImageBase);
            ++relocation_count;
        }
        cursor += block.SizeOfBlock;
    }
    return relocation_count;
}
// Assign file offsets and update section totals. Return the required output size.
Uint64 layout_output_sections(PeImage& pe) {
    auto& optional_header = pe.nt.OptionalHeader;
    optional_header.ImageBase = PreferredImageBase;
    optional_header.CheckSum = 0;
    optional_header.SizeOfCode = optional_header.SizeOfInitializedData =
        optional_header.SizeOfUninitializedData = 0;
    Uint64 next_file_offset =
               align_up(optional_header.SizeOfHeaders, optional_header.FileAlignment),
           previous_section_end = PageSize;
    for (auto& section : pe.sections) {
        require(section.VirtualAddress >= previous_section_end,
                "Overlapping or out-of-order sections");
        previous_section_end = Uint64(section.VirtualAddress) + section.Misc.VirtualSize;
        section.SizeOfRawData =
            checked_uint32(align_up(section.Misc.VirtualSize, optional_header.FileAlignment));
        section.PointerToRawData = section.SizeOfRawData ? checked_uint32(next_file_offset) : 0;
        next_file_offset += section.SizeOfRawData;
        checked_uint32(next_file_offset);
        if (section.Characteristics & IMAGE_SCN_CNT_CODE) {
            optional_header.SizeOfCode =
                checked_uint32(Uint64(optional_header.SizeOfCode) + section.SizeOfRawData);
        }
        if (section.Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
            optional_header.SizeOfInitializedData = checked_uint32(
                Uint64(optional_header.SizeOfInitializedData) + section.SizeOfRawData);
        }
    }
    optional_header.SizeOfImage =
        checked_uint32(align_up(previous_section_end, optional_header.SectionAlignment));
    return next_file_offset;
}

// Debug entries store both an RVA and a file offset; only the latter changes here.
void repair_debug_file_offsets(DecodedImage& image, const PeImage& pe) {
    auto debug = pe.directory(IMAGE_DIRECTORY_ENTRY_DEBUG);
    require(debug.Size % sizeof(IMAGE_DEBUG_DIRECTORY) == 0, "Invalid debug directory size");
    check_range(image.bytes.size(), debug.VirtualAddress, debug.Size);
    for (Uint64 entry_offset = debug.VirtualAddress;
         entry_offset < Uint64(debug.VirtualAddress) + debug.Size;
         entry_offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        auto entry = read_value<IMAGE_DEBUG_DIRECTORY>(image.bytes, entry_offset);
        if (!entry.SizeOfData) {
            continue;
        }
        auto section =
            std::find_if(pe.sections.begin(), pe.sections.end(), [&](const auto& section) {
                return entry.AddressOfRawData >= section.VirtualAddress &&
                       Uint64(entry.AddressOfRawData) + entry.SizeOfData <=
                           Uint64(section.VirtualAddress) + section.Misc.VirtualSize;
            });
        require(section != pe.sections.end(), "Debug data is outside sections");
        entry.PointerToRawData = checked_uint32(Uint64(section->PointerToRawData) +
                                                entry.AddressOfRawData - section->VirtualAddress);
        write_value(image.bytes, entry_offset, entry);
    }
}

ByteBuffer serialize_pe_image(const DecodedImage& image, const PeImage& pe, Uint64 file_size) {
    const auto& optional_header = pe.nt.OptionalHeader;
    ByteBuffer output(static_cast<size_t>(file_size), 0);
    copy_into(output, 0, slice(pe.header, 0, optional_header.SizeOfHeaders));
    check_range(output.size(), 0, 0x3c);
    std::fill_n(output.begin(), 0x3c, std::uint8_t{0});
    output[0] = 'M';
    output[1] = 'Z';
    write_value(output, pe.nt_offset, pe.nt);
    for (size_t section_index = 0; section_index < pe.sections.size(); ++section_index) {
        const auto& section = pe.sections[section_index];
        write_value(output, Uint64(pe.nt_offset) + 0x108 + section_index * 40, section);
        copy_into(output, section.PointerToRawData,
                  slice(image.bytes, section.VirtualAddress, section.Misc.VirtualSize));
    }
    return output;
}

DWORD update_and_verify_checksum(ByteBuffer& output, PeImage& pe) {
    DWORD stored_checksum = 0, computed_checksum = 0, verified_checksum = 0;
    require(CheckSumMappedFile(output.data(), checked_uint32(output.size()), &stored_checksum,
                               &computed_checksum) != nullptr,
            "Cannot compute PE checksum");
    pe.nt.OptionalHeader.CheckSum = computed_checksum;
    write_value(output, pe.nt_offset, pe.nt);
    require(CheckSumMappedFile(output.data(), checked_uint32(output.size()), &stored_checksum,
                               &verified_checksum) != nullptr &&
                stored_checksum == computed_checksum && verified_checksum == computed_checksum,
            "PE checksum verification failed");
    return computed_checksum;
}

// Convert the virtual image into an executable with a normal on-disk PE layout.
ByteBuffer rebuild_executable(DecodedImage& image, PeImage pe) {
    size_t relocation_count = apply_base_relocations(image, pe);
    Uint64 file_size = layout_output_sections(pe);
    repair_debug_file_offsets(image, pe);
    ByteBuffer output = serialize_pe_image(image, pe, file_size);
    DWORD computed_checksum = update_and_verify_checksum(output, pe);
    std::cout << "Relocations applied: " << relocation_count << "\nOutput bytes: " << output.size()
              << "\nChecksum: " << hex(computed_checksum) << "\n";
    return output;
}

struct UnpackOptions {
    bool inspect = false;
    bool allow_native = false;
    fs::path input;
    fs::path output;
    fs::path extract;
};
bool select_files_interactively(UnpackOptions& options) {
    std::array<wchar_t, 32768> filename{};
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.lpstrFilter = L"Executable files (*.exe)\0*.exe\0All files (*.*)\0*.*\0";
    dialog.lpstrFile = filename.data();
    dialog.nMaxFile = static_cast<DWORD>(filename.size());
    dialog.lpstrTitle = L"Select the packed executable";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (!GetOpenFileNameW(&dialog)) {
        require(CommDlgExtendedError() == 0, "Could not open the file picker");
        return false;
    }
    options.input = filename.data();
    auto suggested = options.input.stem().wstring() + L"_dec" + options.input.extension().wstring();
    auto directory = options.input.parent_path().wstring();
    std::copy(suggested.begin(), suggested.end(), filename.begin());
    filename[suggested.size()] = 0;
    dialog.lpstrInitialDir = directory.c_str();
    dialog.lpstrTitle = L"Save the unpacked executable as a new file";
    dialog.lpstrDefExt = L"exe";
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    for (;;) {
        if (!GetSaveFileNameW(&dialog)) {
            require(CommDlgExtendedError() == 0, "Could not open the save picker");
            return false;
        }
        options.output = filename.data();
        if (!fs::exists(options.output)) {
            break;
        }
        MessageBoxW(nullptr,
                    L"That file already exists. Choose a new name to keep existing files safe.",
                    L"Choose a new filename", MB_OK | MB_ICONINFORMATION);
    }
    if (MessageBoxW(nullptr,
                    L"Unpacking runs decryption routines embedded in the selected file with your "
                    L"Windows permissions.\n\n"
                    L"Only continue with a file you trust. The original file will be "
                    L"kept.\n\nStart unpacking?",
                    L"Start unpacking", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return false;
    }
    options.allow_native = true;
    return true;
}
void print_usage() {
    std::cout
        << "EacUnpacker [--inspect] [--allow-native] [--extract-dir DIR] INPUT [OUTPUT]\n"
           "  --inspect       Parse/decrypt metadata and report; never invoke input code.\n"
           "  --allow-native  Permit original-style execution of input-supplied decryptors.\n"
           "  --extract-dir   Write decoded header, native code, and offsets (no overwrite).\n"
           "Without --inspect, output defaults to INPUT_stem_dec.extension.\n";
}
UnpackOptions parse_options(int argc, wchar_t** argv) {
    UnpackOptions options;
    std::vector<fs::path> paths;
    bool positional_only = false;
    for (int argument_index = 1; argument_index < argc; ++argument_index) {
        std::wstring argument = argv[argument_index];
        if (!positional_only && argument == L"--") {
            positional_only = true;
            continue;
        }
        if (!positional_only && argument == L"--inspect") {
            options.inspect = true;
        } else if (!positional_only && argument == L"--allow-native") {
            options.allow_native = true;
        } else if (!positional_only && argument == L"--extract-dir") {
            require(++argument_index < argc, "Missing extraction directory");
            options.extract = argv[argument_index];
        } else if (!positional_only && argument.starts_with(L"--")) {
            fail("Unknown option");
        } else {
            paths.emplace_back(argument);
        }
    }
    require(paths.size() >= 1 && paths.size() <= 2, "Expected input and optional output paths");
    require(!options.inspect || paths.size() == 1,
            "--inspect does not take an output-file argument");
    options.input = paths[0];
    options.output = paths.size() == 2
                         ? paths[1]
                         : options.input.parent_path() / (options.input.stem().wstring() + L"_dec" +
                                                          options.input.extension().wstring());
    return options;
}

void print_inspection_summary(const DecodedImage& image, const PeImage& pe, Uint64 header_hash,
                              size_t metadata_pages, const NativeDecryptorTable& decryptors,
                              const std::vector<Uint32>& pages) {
    std::cout << "Outer mode: " << image.outer_mode << "\nPaged: " << image.uses_page_encryption
              << "\nSections: " << pe.sections.size() << "\nImage bytes: " << pe.image_size()
              << "\nHeader hash: " << hex(header_hash)
              << "\nPRNG seed: " << hex(static_cast<Uint32>(header_hash))
              << "\nAES metadata pages: " << metadata_pages
              << "\nNative code bytes: " << decryptors.code.size()
              << "\nNative container offset: " << hex(decryptors.file_offset)
              << "\nSelected native pages: " << pages.size() << "\n";
    std::array<Uint64, NativeFunctionCount> histogram{};
    for (Uint32 page_index : pages) {
        ++histogram[mix_hash(0, page_index) % NativeFunctionCount];
    }
    std::cout << "Selector histogram:";
    for (Uint64 count : histogram) {
        std::cout << " " << count;
    }
    std::cout << "\n";
}

void export_inspection_files(const fs::path& directory, const PeImage& pe,
                             const NativeDecryptorTable& decryptors) {
    require(!fs::exists(directory), "Extraction directory already exists");
    fs::create_directories(directory);
    write_new_file(directory / L"decoded_header.bin", pe.header);
    write_new_file(directory / L"native_code.bin", decryptors.code);
    ByteBuffer offsets(NativeFunctionCount * sizeof(Uint32));
    for (size_t index = 0; index < NativeFunctionCount; ++index) {
        write_value<Uint32>(offsets, index * sizeof(Uint32), decryptors.offsets[index]);
    }
    write_new_file(directory / L"native_offsets.bin", offsets);
}

// Processing pipeline shared by the command line and interactive file picker.
void unpack_file(const UnpackOptions& options) {
    if (!options.inspect) {
        require(!fs::exists(options.output), "Output already exists; choose a new filename");
    }
    AesCbcDecryptor aes;
    auto image = decode_container(read_file(options.input), aes);
    auto pe = parse_pe_header(image);
    Uint64 header_hash = compute_header_hash(pe.header);
    size_t metadata_pages = decrypt_metadata_pages(image, pe, aes);
    auto decryptors = read_native_decryptors(image, pe);
    auto pages = select_native_pages(image, pe);
    print_inspection_summary(image, pe, header_hash, metadata_pages, decryptors, pages);
    if (!options.extract.empty()) {
        export_inspection_files(options.extract, pe, decryptors);
    }
    if (options.inspect) {
        std::cout << "Inspection complete. No input code executed; native pages not decrypted.\n";
        return;
    }
    decrypt_native_pages(image, pe, decryptors, pages, static_cast<Uint32>(header_hash),
                         options.allow_native);
    if (image.uses_page_encryption) {
        for (Uint32 page_index = 0; page_index < pe.image_size() / PageSize; ++page_index) {
            verify_page_hash(image, pe.image_size(), page_index,
                             slice(image.bytes, Uint64(page_index) * PageSize, PageSize));
        }
    }
    auto output = rebuild_executable(image, pe);
    write_new_file(options.output, output);
    std::wcout << L"Success: " << options.output.wstring() << L"\n";
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && (std::wstring(argv[1]) == L"--help" || std::wstring(argv[1]) == L"-h")) {
        print_usage();
        return 0;
    }
    const bool interactive = argc == 1;
    try {
        UnpackOptions options;
        if (interactive) {
            if (!select_files_interactively(options)) {
                return 0;
            }
        } else {
            options = parse_options(argc, argv);
        }
        unpack_file(options);
        if (interactive) {
            MessageBoxW(
                nullptr,
                (L"Unpacking completed successfully.\n\nSaved to:\n" + options.output.wstring())
                    .c_str(),
                L"Unpacking complete", MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        if (interactive) {
            MessageBoxA(nullptr, e.what(), "Unpacking failed", MB_OK | MB_ICONERROR);
        }
        return 1;
    }
}
