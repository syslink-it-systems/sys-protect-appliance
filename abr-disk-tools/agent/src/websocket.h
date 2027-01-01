// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A WebSocket to the backup server through WinHTTP: the agent opens it to the
// same address and port as every other request, with the same check of the
// server's certificate before anything is sent (https.h).
//
// One thread may send while another receives, which needs WinHTTP's
// asynchronous mode; the calls here wait for its answers.

#pragma once

#include "https.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <memory>
#include <string>

namespace abr::agent {

class WebSocket {
public:
    // Connects to path. stopEvent set ends this and every later wait. Throws ConnectionError; a server that has no such
    // path is one with status 0 or an HTTP status in refusedStatus.
    static std::unique_ptr<WebSocket> connect(const std::string& serverUrl, std::string& thumbprint,
                                              const std::string& path, const CertificateCheck& onOtherCertificate,
                                              HANDLE stopEvent, unsigned* refusedStatus = nullptr);
    ~WebSocket();

    // Each a whole message. Throw ConnectionError when the connection is gone or the stop event was set.
    void sendText(const std::string& text) { send(text.data(), text.size(), false); }
    void sendBinary(const char* data, std::size_t size) { send(data, size, true); }

    // The next bytes of a message, up to size of them; 0 when the server closed the connection. endOfMessage says
    // whether the message ends with them. Throws ConnectionError when the connection is gone, the stop event was set or
    // nothing came for timeoutMs.
    std::size_t receive(char* buffer, std::size_t size, bool& endOfMessage, DWORD timeoutMs = INFINITE);
    // A whole text message of at most maxBytes; false when the server closed the connection.
    bool receiveText(std::string& text, std::size_t maxBytes, DWORD timeoutMs);

    // Says that nothing more comes from this side; receive() then ends once the server has answered that.
    void shutdown();

    // Ends the connection from any thread: a call that waits in another one returns with an error.
    void abort();

private:
    struct State;
    explicit WebSocket(std::unique_ptr<State> state);
    void send(const char* data, std::size_t size, bool binary);

    std::unique_ptr<State> state_;
};

} // namespace abr::agent
