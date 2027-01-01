// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What a request (https.cpp) and a WebSocket (websocket.cpp) to the backup
// server have in common: WinHTTP's handles, the server's address and the check
// of its certificate.

#pragma once

#include "https.h"
#include "windows_util.h"

#include <winhttp.h>

#include <memory>
#include <string>

namespace abr::agent {

struct WinHttpHandleCloser {
    void operator()(HINTERNET handle) const {
        if (handle) {
            WinHttpCloseHandle(handle);
        }
    }
};
using WinHttpHandle = std::unique_ptr<void, WinHttpHandleCloser>;

// The server answered with another certificate than the pinned one. Thrown before anything secret is sent.
struct OtherCertificate : ConnectionError {
    explicit OtherCertificate(std::string fingerprint);
    std::string seen;
};

struct ServerAddress {
    std::wstring host;
    INTERNET_PORT port = 0;
    bool secure = true;
};

// The parts of https://host[:port]; throws ConnectionError for anything else.
ServerAddress serverAddress(const std::string& serverUrl);

// A WinHTTP session with the machine's proxy settings; flags: 0 or WINHTTP_FLAG_ASYNC. Throws ConnectionError.
WinHttpHandle openWinHttpSession(DWORD flags);

// Leaves the check of the certificate to checkCertificate, when one is pinned.
void prepareCertificateCheck(HINTERNET request, const ServerAddress& address, const std::string& thumbprint);
// Once the request is sent, and before anything secret is: throws OtherCertificate unless the certificate is the pinned
// one. Without a pin, Windows has checked it.
void checkCertificate(HINTERNET request, const ServerAddress& address, const std::string& thumbprint);

} // namespace abr::agent
