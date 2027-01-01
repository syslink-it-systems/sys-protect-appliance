// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "websocket.h"

#include "winhttp_util.h"
#include "windows_util.h"

#include <algorithm>
#include <atomic>
#include <vector>

namespace abr::agent {

namespace {

constexpr int CONNECT_TIMEOUT_MS = 30'000;
constexpr DWORD ANSWER_TIMEOUT_MS = 60'000;
// A message that the server does not take for this long is not going to arrive.
constexpr DWORD SEND_TIMEOUT_MS = 300'000;

// One kind of operation, of which one runs at a time: its end and how it ended.
struct Operation {
    HANDLE done = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    std::atomic<DWORD> error{0};
    std::atomic<DWORD> bytes{0};
    std::atomic<DWORD> kind{0};

    ~Operation() { CloseHandle(done); }
    void end(DWORD result, DWORD count = 0, DWORD type = 0) {
        error = result;
        bytes = count;
        kind = type;
        SetEvent(done);
    }
};

} // namespace

struct WebSocket::State {
    std::string serverUrl;
    HANDLE stopEvent = nullptr;
    HANDLE aborted = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE requestClosed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE socketClosed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Operation request; // sending the request and receiving its answer
    Operation sending;
    Operation receiving;
    // WinHTTP works on these, never on a caller's memory: it may still do so after a caller has stopped waiting
    std::vector<char> outgoing;
    std::vector<char> incoming = std::vector<char>(64 * 1024);
    WinHttpHandle session;
    WinHttpHandle connection;
    WinHttpHandle upgrade;
    std::atomic<HINTERNET> requestHandle{nullptr};
    std::atomic<HINTERNET> socketHandle{nullptr};
    WinHttpHandle socket;

    State() = default;
    State(const State&) = delete;
    State& operator=(const State&) = delete;

    ~State() {
        // WinHTTP calls back until it has said that a handle is closed; what it calls back with must live until then.
        const bool hadSocket = static_cast<bool>(socket);
        const bool hadRequest = static_cast<bool>(upgrade);
        socket.reset();
        upgrade.reset();
        if (hadSocket) {
            WaitForSingleObject(socketClosed, ANSWER_TIMEOUT_MS);
        }
        if (hadRequest) {
            WaitForSingleObject(requestClosed, ANSWER_TIMEOUT_MS);
        }
        connection.reset();
        session.reset();
        CloseHandle(aborted);
        CloseHandle(requestClosed);
        CloseHandle(socketClosed);
    }

    // Waits for the end of an operation that has begun; throws ConnectionError when it failed or is not waited for.
    void wait(Operation& operation, DWORD timeoutMs, const std::string& what) {
        const HANDLE events[] = {operation.done, aborted, stopEvent};
        const DWORD count = stopEvent ? 3 : 2;
        const DWORD result = WaitForMultipleObjects(count, events, FALSE, timeoutMs);
        if (result == WAIT_OBJECT_0) {
            if (operation.error != 0) {
                throw ConnectionError(what + ": " + errorText(operation.error));
            }
            return;
        }
        if (result == WAIT_TIMEOUT) {
            throw ConnectionError(what + ": no answer from " + serverUrl);
        }
        throw ConnectionError(what + ": the connection was ended");
    }

    static void CALLBACK called(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID information, DWORD) {
        auto* state = reinterpret_cast<State*>(context);
        if (state == nullptr) {
            return;
        }
        switch (status) {
        case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
            state->request.end(0);
            break;
        case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: {
            const auto* read = static_cast<const WINHTTP_WEB_SOCKET_STATUS*>(information);
            state->receiving.end(0, read->dwBytesTransferred, read->eBufferType);
            break;
        }
        case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
        case WINHTTP_CALLBACK_STATUS_SHUTDOWN_COMPLETE:
            state->sending.end(0);
            break;
        case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: {
            if (handle != nullptr && handle == state->socketHandle) {
                const auto* failed = static_cast<const WINHTTP_WEB_SOCKET_ASYNC_RESULT*>(information);
                Operation& operation =
                    failed->Operation == WINHTTP_WEB_SOCKET_RECEIVE_OPERATION ? state->receiving : state->sending;
                operation.end(failed->AsyncResult.dwError);
            } else {
                state->request.end(static_cast<const WINHTTP_ASYNC_RESULT*>(information)->dwError);
            }
            break;
        }
        case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
            if (handle == state->socketHandle) {
                SetEvent(state->socketClosed);
            } else if (handle == state->requestHandle) {
                SetEvent(state->requestClosed);
            }
            break;
        default:
            break;
        }
    }
};

namespace {

[[noreturn]] void fail(const std::string& what) {
    throw ConnectionError(what + ": " + errorText(GetLastError()));
}

} // namespace

WebSocket::WebSocket(std::unique_ptr<State> state) : state_(std::move(state)) {}

WebSocket::~WebSocket() = default;

std::unique_ptr<WebSocket> WebSocket::connect(const std::string& serverUrl, std::string& thumbprint,
                                              const std::string& path, const CertificateCheck& onOtherCertificate,
                                              HANDLE stopEvent, unsigned* refusedStatus) {
    const ServerAddress address = serverAddress(serverUrl);
    for (int attempt = 0;; ++attempt) {
        auto state = std::make_unique<State>();
        state->serverUrl = serverUrl;
        state->stopEvent = stopEvent;
        state->session = openWinHttpSession(WINHTTP_FLAG_ASYNC);
        // Receiving waits as long as it takes: receive() has its own limit
        WinHttpSetTimeouts(state->session.get(), CONNECT_TIMEOUT_MS, CONNECT_TIMEOUT_MS, 0, 0);
        const auto context = reinterpret_cast<DWORD_PTR>(state.get());
        state->connection.reset(WinHttpConnect(state->session.get(), address.host.c_str(), address.port, 0));
        if (!state->connection) {
            fail("cannot reach " + serverUrl);
        }
        const std::wstring widePath = widen(path);
        HINTERNET request = WinHttpOpenRequest(state->connection.get(), L"GET", widePath.c_str(), nullptr, WINHTTP_NO_REFERER,
                                               WINHTTP_DEFAULT_ACCEPT_TYPES, address.secure ? WINHTTP_FLAG_SECURE : 0);
        if (request == nullptr) {
            fail("cannot open a request to " + serverUrl);
        }
        DWORD_PTR contextValue = context;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &contextValue, sizeof contextValue) ||
            WinHttpSetStatusCallback(request, State::called, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0) ==
                WINHTTP_INVALID_STATUS_CALLBACK) {
            const DWORD error = GetLastError();
            WinHttpCloseHandle(request);
            SetLastError(error);
            fail("cannot prepare a request to " + serverUrl);
        }
        state->requestHandle = request;
        state->upgrade.reset(request);
        prepareCertificateCheck(request, address, thumbprint);
        if (!WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
            fail("this Windows has no WebSocket");
        }
        if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, context)) {
            fail("cannot connect to " + serverUrl);
        }
        state->wait(state->request, 2 * CONNECT_TIMEOUT_MS, "cannot connect to " + serverUrl);
        // The handshake is done and nothing secret has been sent yet.
        try {
            checkCertificate(request, address, thumbprint);
        } catch (const OtherCertificate& other) {
            if (attempt > 0 || other.seen.empty() || !onOtherCertificate || !onOtherCertificate(serverUrl, other.seen)) {
                throw;
            }
            thumbprint = other.seen;
            continue;
        }
        if (!WinHttpReceiveResponse(request, nullptr)) {
            fail("no answer from " + serverUrl);
        }
        state->wait(state->request, ANSWER_TIMEOUT_MS, "no answer from " + serverUrl);
        DWORD status = 0;
        DWORD statusSize = sizeof status;
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (status != HTTP_STATUS_SWITCH_PROTOCOLS) {
            if (refusedStatus != nullptr) {
                *refusedStatus = status;
            }
            throw ConnectionError("the server at " + serverUrl + " opens no WebSocket at " + path + " (HTTP " +
                                  std::to_string(status) + ")");
        }
        HINTERNET socket = WinHttpWebSocketCompleteUpgrade(request, context);
        if (socket == nullptr) {
            fail("the WebSocket to " + serverUrl + " could not be opened");
        }
        state->socketHandle = socket;
        state->socket.reset(socket);
        return std::unique_ptr<WebSocket>(new WebSocket(std::move(state)));
    }
}

void WebSocket::send(const char* data, std::size_t size, bool binary) {
    if (WaitForSingleObject(state_->aborted, 0) == WAIT_OBJECT_0) {
        throw ConnectionError("cannot send to " + state_->serverUrl + ": the connection was ended");
    }
    state_->outgoing.assign(data, data + size);
    const DWORD error = WinHttpWebSocketSend(
        state_->socketHandle,
        binary ? WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE : WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
        state_->outgoing.data(), static_cast<DWORD>(size));
    if (error != ERROR_SUCCESS) {
        throw ConnectionError("cannot send to " + state_->serverUrl + ": " + errorText(error));
    }
    try {
        state_->wait(state_->sending, SEND_TIMEOUT_MS, "cannot send to " + state_->serverUrl);
    } catch (...) {
        abort();
        throw;
    }
}

std::size_t WebSocket::receive(char* buffer, std::size_t size, bool& endOfMessage, DWORD timeoutMs) {
    if (WaitForSingleObject(state_->aborted, 0) == WAIT_OBJECT_0) {
        throw ConnectionError("cannot receive from " + state_->serverUrl + ": the connection was ended");
    }
    const DWORD want = static_cast<DWORD>(std::min(size, state_->incoming.size()));
    const DWORD error =
        WinHttpWebSocketReceive(state_->socketHandle, state_->incoming.data(), want, nullptr, nullptr);
    if (error != ERROR_SUCCESS) {
        throw ConnectionError("cannot receive from " + state_->serverUrl + ": " + errorText(error));
    }
    try {
        state_->wait(state_->receiving, timeoutMs, "cannot receive from " + state_->serverUrl);
    } catch (...) {
        abort();
        throw;
    }
    const DWORD kind = state_->receiving.kind;
    if (kind == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
        return 0;
    }
    endOfMessage = kind == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE || kind == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
    const std::size_t got = std::min<std::size_t>(state_->receiving.bytes, want);
    std::copy_n(state_->incoming.data(), got, buffer);
    return got;
}

bool WebSocket::receiveText(std::string& text, std::size_t maxBytes, DWORD timeoutMs) {
    text.clear();
    char buffer[16 * 1024];
    for (bool end = false; !end;) {
        const std::size_t got = receive(buffer, sizeof buffer, end, timeoutMs);
        if (got == 0 && !end) {
            return false;
        }
        text.append(buffer, got);
        if (text.size() > maxBytes) {
            throw ConnectionError("a message from " + state_->serverUrl + " is too large");
        }
    }
    return true;
}

void WebSocket::shutdown() {
    const DWORD error =
        WinHttpWebSocketShutdown(state_->socketHandle, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
    if (error != ERROR_SUCCESS) {
        throw ConnectionError("cannot close the connection to " + state_->serverUrl + ": " + errorText(error));
    }
    state_->wait(state_->sending, SEND_TIMEOUT_MS, "cannot close the connection to " + state_->serverUrl);
}

void WebSocket::abort() {
    SetEvent(state_->aborted);
}

} // namespace abr::agent
