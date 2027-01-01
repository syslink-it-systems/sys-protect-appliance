// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "safe_path.h"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <vector>

namespace abr::agent {

namespace {

constexpr wchar_t TRUSTED_INSTALLER[] = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
constexpr DWORD CHANGES = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD |
                          DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

struct HandleCloser {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, HandleCloser>;

struct LocalFreer {
    void operator()(void* memory) const { LocalFree(memory); }
};

bool isTrustedSid(PSID sid) {
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
        return true;
    }
    PSID installer = nullptr;
    if (!ConvertStringSidToSidW(TRUSTED_INSTALLER, &installer)) {
        return false;
    }
    const std::unique_ptr<void, LocalFreer> held(installer);
    return EqualSid(sid, installer) != FALSE;
}

// Whether the trusted accounts own what is open, and, when asked, whether they alone may change it.
bool isTrusted(HANDLE handle, bool andOnlyTheyChangeIt) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                        &dacl, nullptr, &descriptor) != ERROR_SUCCESS) {
        return false;
    }
    const std::unique_ptr<void, LocalFreer> held(descriptor);
    if (owner == nullptr || !isTrustedSid(owner)) {
        return false;
    }
    if (!andOnlyTheyChangeIt) {
        return true;
    }
    if (dacl == nullptr) {
        return false; // open to everyone
    }
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(dacl, i, &entry)) {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            return false; // a kind the agent does not read
        }
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if ((allowed->Mask & CHANGES) && !isTrustedSid(&allowed->SidStart)) {
            return false;
        }
    }
    return true;
}

Handle openFolder(const std::wstring& path, bool followLink, DWORD share) {
    const HANDLE handle =
        CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, share, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | (followLink ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), nullptr);
    return Handle(handle == INVALID_HANDLE_VALUE ? nullptr : handle);
}

// Where what is open really is; empty when Windows does not say.
std::wstring placeOf(HANDLE handle) {
    std::vector<wchar_t> buffer(1024);
    DWORD length = GetFinalPathNameByHandleW(handle, buffer.data(), static_cast<DWORD>(buffer.size()), VOLUME_NAME_NT);
    if (length >= buffer.size()) {
        buffer.resize(length + 1);
        length = GetFinalPathNameByHandleW(handle, buffer.data(), static_cast<DWORD>(buffer.size()), VOLUME_NAME_NT);
    }
    if (length == 0 || length >= buffer.size()) {
        return {};
    }
    std::wstring place = L"\\\\?\\GLOBALROOT" + std::wstring(buffer.data(), length);
    while (place.back() == L'\\') {
        place.pop_back();
    }
    return place;
}

bool isLink(HANDLE handle, bool& isFolder) {
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof info)) {
        throw std::runtime_error("the folder cannot be looked at: " + errorText(GetLastError()));
    }
    isFolder = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    // Not every reparse point leads elsewhere: OneDrive's folders are where they are
    return (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && IsReparseTagNameSurrogate(info.ReparseTag);
}

// Whether place is directly in folder, whatever its last part is called there (a short name becomes the long one).
bool isDirectlyIn(const std::wstring& folder, const std::wstring& place) {
    return place.size() > folder.size() + 1 && place[folder.size()] == L'\\' &&
           place.find(L'\\', folder.size() + 1) == std::wstring::npos &&
           CompareStringOrdinal(place.c_str(), static_cast<int>(folder.size()), folder.c_str(),
                                static_cast<int>(folder.size()), TRUE) == CSTR_EQUAL;
}

constexpr DWORD SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

} // namespace

bool isTrustedFolder(const std::wstring& path) {
    const Handle folder = openFolder(path, false, SHARE_ALL);
    FILE_ATTRIBUTE_TAG_INFO info{};
    return folder && GetFileInformationByHandleEx(folder.get(), FileAttributeTagInfo, &info, sizeof info) &&
           (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           isTrusted(folder.get(), false);
}

std::wstring placeOfFolder(const std::wstring& path) {
    const Handle drive = openFolder(L"\\\\?\\" + path.substr(0, 3), true, SHARE_ALL);
    if (!drive) {
        throw std::runtime_error(errorText(GetLastError()));
    }
    std::wstring place = placeOf(drive.get());
    if (place.empty()) {
        throw std::runtime_error("the drive cannot be looked at: " + errorText(GetLastError()));
    }
    for (std::size_t at = 3; at < path.size();) {
        const std::size_t end = std::min(path.find(L'\\', at), path.size());
        const std::wstring part = path.substr(at, end - at);
        at = end + 1;
        if (part.empty()) {
            continue;
        }
        const std::wstring next = place + L"\\" + part;
        const DWORD made = CreateDirectoryW(next.c_str(), nullptr) ? ERROR_SUCCESS : GetLastError();
        Handle folder = openFolder(next, false, SHARE_ALL);
        if (!folder) {
            throw std::runtime_error(errorText(made == ERROR_SUCCESS || made == ERROR_ALREADY_EXISTS ? GetLastError() : made));
        }
        const std::string shown = narrow(path.substr(0, end));
        const std::string refusal = shown + " is a link that users of this machine can change. Restore to a folder that "
                                            "no link leads to";
        bool isFolder = false;
        if (isLink(folder.get(), isFolder)) {
            // Held open without letting anyone delete it, so that it is the one followed
            folder = openFolder(next, false, FILE_SHARE_READ | FILE_SHARE_WRITE);
            if (!folder || !isLink(folder.get(), isFolder) || !isTrusted(folder.get(), true)) {
                throw UnsafePath(refusal);
            }
            const Handle target = openFolder(next, true, SHARE_ALL);
            place = target ? placeOf(target.get()) : L"";
            if (place.empty()) {
                throw std::runtime_error("the link " + shown + " leads nowhere");
            }
            continue;
        }
        if (!isFolder) {
            throw std::runtime_error(shown + " is a file");
        }
        const std::wstring found = placeOf(folder.get());
        if (!isDirectlyIn(place, found)) {
            throw UnsafePath(refusal);
        }
        place = found;
    }
    return place;
}

HANDLE createFileIn(const std::wstring& place, const std::wstring& name) {
    const std::wstring path = place + L"\\" + name;
    DeleteFileW(path.c_str()); // a link itself, not what it leads to
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr, CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN |
                                        FILE_FLAG_OPEN_REPARSE_POINT,
                                    nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return file;
    }
    if (!isDirectlyIn(place, placeOf(file))) {
        deleteOpenFile(file);
        CloseHandle(file);
        throw UnsafePath("its folder was exchanged for a link while it was restored");
    }
    return file;
}

bool renameOpenFile(HANDLE file, const std::wstring& newPath) {
    const std::size_t bytes = newPath.size() * sizeof(wchar_t);
    std::vector<unsigned char> buffer(sizeof(FILE_RENAME_INFO) + bytes);
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    info->ReplaceIfExists = TRUE;
    info->FileNameLength = static_cast<DWORD>(bytes);
    std::memcpy(info->FileName, newPath.data(), bytes);
    return SetFileInformationByHandle(file, FileRenameInfo, info, static_cast<DWORD>(buffer.size())) != FALSE;
}

void deleteOpenFile(HANDLE file) {
    FILE_DISPOSITION_INFO remove{};
    remove.DeleteFile = TRUE;
    SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof remove);
}

} // namespace abr::agent
