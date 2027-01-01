// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "lan.h" // before windows.h, for winsock2.h

#include "share_writer.h"

#include "windows_util.h"

#include <algorithm>
#include <stdexcept>

namespace abr::agent {

namespace {

// Small entries go out together: a file server takes few large writes much faster than many small ones
constexpr std::size_t BUFFER_BYTES = 4u << 20;

} // namespace

ShareWriter::ShareWriter(const BackupOrder::Storage& storage) : name_(storage.path + "\\" + storage.file) {
    buffer_.reserve(BUFFER_BYTES);
    const std::vector<std::string> parts = networkPathParts(storage.path);
    if (parts.size() < 2) {
        throw NetworkError("invalid", storage.path + " is not a share");
    }
    // Only to open the file: what is written through its handle goes with the account it was opened with
    const NetworkSignIn signIn(parts[0], parts[1], storage.username, storage.password);
    file_ = CreateFileW(longNetworkPath(name_).c_str(), GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) {
        throw networkError(storage.path + " cannot be written to", GetLastError());
    }
}

ShareWriter::~ShareWriter() {
    if (file_ == INVALID_HANDLE_VALUE) {
        return;
    }
    if (!finished_) {
        FILE_DISPOSITION_INFO remove{};
        remove.DeleteFile = TRUE;
        if (!SetFileInformationByHandle(file_, FileDispositionInfo, &remove, sizeof remove)) {
            logLine("The unfinished " + name_ + " could not be removed: " + errorText(GetLastError()) +
                    ". The server removes it before the next backup.");
        }
    }
    CloseHandle(file_);
}

void ShareWriter::write(const char* data, std::size_t size) {
    total_ += size;
    while (size > 0) {
        const std::size_t take = std::min(size, BUFFER_BYTES - buffer_.size());
        buffer_.append(data, take);
        data += take;
        size -= take;
        if (buffer_.size() == BUFFER_BYTES) {
            flush();
        }
    }
}

void ShareWriter::flush() {
    for (std::size_t done = 0; done < buffer_.size();) {
        DWORD written = 0;
        if (!WriteFile(file_, buffer_.data() + done, static_cast<DWORD>(buffer_.size() - done), &written, nullptr) ||
            written == 0) {
            throw std::runtime_error("writing to " + name_ + " failed: " + errorText(GetLastError()));
        }
        done += written;
    }
    buffer_.clear();
}

void ShareWriter::finish() {
    flush();
    // What the file server still refuses, such as for a full disk, may show only now
    if (!FlushFileBuffers(file_)) {
        throw std::runtime_error("writing to " + name_ + " failed: " + errorText(GetLastError()));
    }
    finished_ = true;
}

} // namespace abr::agent
