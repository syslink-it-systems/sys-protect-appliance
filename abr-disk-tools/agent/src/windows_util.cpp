// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "windows_util.h"

#include "safe_path.h"

#include <sddl.h>
#include <shlobj.h>

#include <cstdio>
#include <mutex>
#include <stdexcept>

namespace abr::agent {

namespace {

constexpr ULONGLONG MAX_LOG_BYTES = 5ull << 20;
// Protected (no inherited entries), full control for SYSTEM and the Administrators, inherited by what is inside.
constexpr wchar_t DATA_FOLDER_SDDL[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

// The folder above it: everyone may look, but only SYSTEM and the Administrators put something there. %ProgramData% would
// pass on that every user may.
constexpr wchar_t VENDOR_FOLDER_SDDL[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

bool g_console = false;
std::mutex g_logMutex;

// Makes a folder with that access, or gives it to the one there. A folder that an ordinary user made, with whatever is in
// it, or a link is put aside first: what is in the agent's folder decides which server it obeys.
void createProtectedFolder(const std::wstring& path, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        throw std::runtime_error("cannot protect " + narrow(path) + ": " + errorText(GetLastError()));
    }
    SECURITY_ATTRIBUTES attributes{sizeof attributes, descriptor, FALSE};
    bool ready = false;
    DWORD error = ERROR_SUCCESS;
    // More than once: a user could make the folder again in between
    for (int attempt = 0; attempt < 5 && !ready; ++attempt) {
        if (CreateDirectoryW(path.c_str(), &attributes)) {
            ready = true;
        } else if ((error = GetLastError()) != ERROR_ALREADY_EXISTS) {
            break;
        } else if (isTrustedFolder(path)) {
            ready = SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     descriptor) != FALSE;
            error = ready ? ERROR_SUCCESS : GetLastError();
        } else if (!MoveFileExW(path.c_str(), (path + L".untrusted-" + std::to_wstring(GetTickCount64())).c_str(), 0)) {
            error = GetLastError();
        }
    }
    LocalFree(descriptor);
    if (!ready || !isTrustedFolder(path)) {
        throw std::runtime_error("the folder " + narrow(path) + " cannot be made safe (" + errorText(error) +
                                 "). It was not made by the agent or an Administrator: remove it, then start the agent.");
    }
}

// Makes the data folder of an agent before 1.6.0 the data folder, with the identity and the log in it. False when there
// is one that cannot be moved now.
bool takeOverOldFolder(const std::wstring& base, const std::wstring& folder) {
    const std::wstring oldVendor = base + L"\\AltaStor";
    const std::wstring oldFolder = oldVendor + L"\\Agent";
    if (GetFileAttributesW(folder.c_str()) != INVALID_FILE_ATTRIBUTES || !isTrustedFolder(oldVendor) ||
        !isTrustedFolder(oldFolder)) {
        return true;
    }
    // A virus scanner may hold a file in it for a moment.
    for (int attempt = 0; !MoveFileExW(oldFolder.c_str(), folder.c_str(), 0); ++attempt) {
        if (attempt == 10) {
            return false;
        }
        Sleep(500);
    }
    RemoveDirectoryW(oldVendor.c_str()); // stays when something else is in it
    return true;
}

} // namespace

std::wstring widen(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring wide(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), length);
    return wide;
}

std::string narrow(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int length =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string utf8(static_cast<size_t>(length), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), length, nullptr, nullptr);
    return utf8;
}

std::string errorText(DWORD error) {
    wchar_t* buffer = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD length = FormatMessageW(flags, nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    if (length == 0) {
        // WinHTTP's errors live in its own module.
        length = FormatMessageW(flags | FORMAT_MESSAGE_FROM_HMODULE, GetModuleHandleW(L"winhttp.dll"), error, 0,
                                reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    }
    std::wstring text = length ? std::wstring(buffer, length) : L"";
    if (buffer) {
        LocalFree(buffer);
    }
    while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' || text.back() == L' ' || text.back() == L'.')) {
        text.pop_back();
    }
    return (text.empty() ? std::string("Windows error") : narrow(text)) + " (" + std::to_string(error) + ")";
}

std::wstring dataFolder() {
    static const std::wstring folder = [] {
        PWSTR programData = nullptr;
        std::wstring base = L"C:\\ProgramData";
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData))) {
            base = programData;
        }
        CoTaskMemFree(programData);
        const std::wstring vendor = base + L"\\SYS-PROTECT";
        createProtectedFolder(vendor, VENDOR_FOLDER_SDDL);
        const std::wstring agent = vendor + L"\\Agent";
        if (!takeOverOldFolder(base, agent)) {
            // Used where it is until the next start: a new folder would sign the machine off.
            return base + L"\\AltaStor\\Agent";
        }
        createProtectedFolder(agent, DATA_FOLDER_SDDL);
        return agent;
    }();
    return folder;
}

void setConsoleMode(bool console) {
    g_console = console;
}

void logLine(const std::string& text) {
    SYSTEMTIME now;
    GetLocalTime(&now);
    char stamp[32];
    std::snprintf(stamp, sizeof stamp, "%04u-%02u-%02u %02u:%02u:%02u ", now.wYear, now.wMonth, now.wDay, now.wHour,
                  now.wMinute, now.wSecond);
    const std::string line = stamp + text + "\r\n";

    std::lock_guard lock(g_logMutex);
    if (g_console) {
        std::fputs((stamp + text + "\n").c_str(), stderr);
    }
    const std::wstring path = dataFolder() + L"\\agent.log";
    WIN32_FILE_ATTRIBUTE_DATA attributes;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) &&
        ((ULONGLONG(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow) > MAX_LOG_BYTES) {
        MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(file);
}

} // namespace abr::agent
