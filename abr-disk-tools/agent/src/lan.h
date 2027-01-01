// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The network the machine is in, as the backup server gets to see it: the file
// servers there, their shares and folders, connections to its addresses, and
// files written to a share with an account of its own.

#pragma once

#include "protocol.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace abr::agent {

// Why something in the network could not be done. code: "sign_in" (another account is needed, or the password is
// wrong), "not_found", "exists", "unreachable", "invalid" or "failed".
struct NetworkError : std::runtime_error {
    NetworkError(std::string errorCode, const std::string& message)
        : std::runtime_error(message), code(std::move(errorCode)) {}
    std::string code;
};

// While it lives, this thread opens files in the network with the account given; without one, with the machine's own.
// share is the one to be opened, or empty for listing the shares of the server. Throws NetworkError.
class NetworkSignIn {
public:
    NetworkSignIn(const std::string& server, const std::string& share, const std::string& username,
                  const std::string& password);
    ~NetworkSignIn();
    NetworkSignIn(const NetworkSignIn&) = delete;
    NetworkSignIn& operator=(const NetworkSignIn&) = delete;

private:
    void end();

    HANDLE token_ = nullptr;
    std::wstring connection_;
};

// \\server\share\folder as Windows opens it whatever its length: \\?\UNC\server\share\folder.
std::wstring longNetworkPath(const std::string& path);
NetworkError networkError(const std::string& what, DWORD error);

// The file servers in the machine's networks (path empty), the shares of \\server, or the folders of \\server\share\...
std::vector<NetworkEntry> browseNetwork(const std::string& path, const std::string& username,
                                        const std::string& password);
void makeNetworkFolder(const std::string& path, const std::string& username, const std::string& password);

// A TCP connection to an address in the machine's network. Throws NetworkError.
SOCKET connectTo(const std::string& host, int port);

// Before any of the above; the process never ends it.
void startSockets();

} // namespace abr::agent
