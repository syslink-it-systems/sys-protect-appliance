// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// An archive on its way to a share in the machine's own network, for a server
// that is not in it: the file goes there straight, not over the internet and
// back. The share is opened with the repository's account, which the order
// names; the machine's own files are read with the agent's.

#pragma once

#include "protocol.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>

namespace abr::agent {

class ShareWriter {
public:
    // Makes the order's file in its storage. Throws NetworkError when the share is not reached.
    explicit ShareWriter(const BackupOrder::Storage& storage);
    // Removes the file unless finish() has ended it.
    ~ShareWriter();
    ShareWriter(const ShareWriter&) = delete;
    ShareWriter& operator=(const ShareWriter&) = delete;

    // Throw std::runtime_error when the share does not take it.
    void write(const char* data, std::size_t size);
    void finish();

    std::uint64_t total() const { return total_; }

private:
    void flush();

    std::string name_;
    HANDLE file_ = INVALID_HANDLE_VALUE;
    std::string buffer_;
    std::uint64_t total_ = 0;
    bool finished_ = false;
};

} // namespace abr::agent
