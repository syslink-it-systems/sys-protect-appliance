// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "lan.h" // before windows.h, for winsock2.h

#include "channel.h"

#include "protocol.h"
#include "server_follow.h"
#include "settings.h"
#include "websocket.h"
#include "windows_util.h"

#include <algorithm>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace abr::agent {

namespace {

constexpr DWORD RETRY_MIN_MS = 5'000;
constexpr DWORD RETRY_MAX_MS = 60'000;
// A server before this way existed is asked again now and then: it may be updated
constexpr DWORD OLD_SERVER_RETRY_MS = 15 * 60'000;
// The server says something at least every 25 seconds
constexpr DWORD SILENCE_MS = 90'000;
constexpr std::size_t MAX_MESSAGE_BYTES = 1u << 20;
constexpr std::size_t MAX_AT_ONCE = 256;
constexpr std::size_t CHUNK_BYTES = 64 * 1024;

// How long a tunnel may take to deliver what is left when the connection in the network has ended
constexpr DWORD CLOSE_TIMEOUT_MS = 30'000;

// The threads that carry out what the server asked for. A tunnel among them goes on when the channel is interrupted;
// the service ends only after all of them, which its stop event ends too.
class Workers {
public:
    bool start(std::function<void()> work) {
        std::unique_lock lock(mutex_);
        if (running_ >= MAX_AT_ONCE) {
            return false;
        }
        ++running_;
        try {
            std::thread([this, work = std::move(work)] {
                try {
                    work();
                } catch (const std::exception& error) {
                    logLine(std::string("A request of the server failed: ") + error.what());
                }
                std::lock_guard ended(mutex_);
                --running_;
                changed_.notify_all();
            }).detach();
        } catch (const std::system_error&) {
            --running_;
            return false;
        }
        return true;
    }

    void waitForAll() {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [this] { return running_ == 0; });
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::size_t running_ = 0;
};

// The channel as the workers answer over it.
class Channel {
public:
    explicit Channel(std::unique_ptr<WebSocket> socket) : socket_(std::move(socket)) {}
    void send(const std::string& text) {
        std::lock_guard lock(mutex_);
        socket_->sendText(text);
    }
    bool receive(std::string& text) { return socket_->receiveText(text, MAX_MESSAGE_BYTES, SILENCE_MS); }

private:
    std::mutex mutex_;
    std::unique_ptr<WebSocket> socket_;
};

// Ends a socket's calls in every thread, once.
class SharedSocket {
public:
    explicit SharedSocket(SOCKET socket) : socket_(socket) {}
    ~SharedSocket() { closesocket(socket_); }
    SharedSocket(const SharedSocket&) = delete;
    SharedSocket& operator=(const SharedSocket&) = delete;
    SOCKET get() const { return socket_; }
    void end() { shutdown(socket_, SD_BOTH); }

private:
    SOCKET socket_;
};

bool sendAll(SOCKET socket, const char* data, std::size_t size) {
    while (size > 0) {
        const int sent = ::send(socket, data, static_cast<int>(size), 0);
        if (sent <= 0) {
            return false;
        }
        data += sent;
        size -= static_cast<std::size_t>(sent);
    }
    return true;
}

// Carries the bytes of a connection in the network and its tunnel both ways, until either end closes.
void carry(WebSocket& tunnel, SharedSocket& peer) {
    const std::unique_ptr<void, decltype(&CloseHandle)> ended(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    std::thread fromServer([&] {
        try {
            std::vector<char> buffer(CHUNK_BYTES);
            while (true) {
                bool end = false;
                const std::size_t got = tunnel.receive(buffer.data(), buffer.size(), end);
                if ((got == 0 && !end) || !sendAll(peer.get(), buffer.data(), got)) {
                    break;
                }
            }
        } catch (const std::exception&) {
            // The tunnel is gone; so goes the connection
        }
        peer.end();
        SetEvent(ended.get());
    });
    try {
        std::vector<char> buffer(CHUNK_BYTES);
        while (true) {
            const int got = recv(peer.get(), buffer.data(), static_cast<int>(buffer.size()), 0);
            if (got <= 0) {
                break;
            }
            tunnel.sendBinary(buffer.data(), static_cast<std::size_t>(got));
        }
        // The server gets what is still under way before it answers the close, which ends the other thread
        tunnel.shutdown();
        WaitForSingleObject(ended.get(), CLOSE_TIMEOUT_MS);
    } catch (const std::exception&) {
        // As above
    }
    tunnel.abort();
    peer.end();
    fromServer.join();
}

struct Server {
    Identity identity;
    HANDLE stopEvent; // of the service
};

std::unique_ptr<WebSocket> open(const Server& server, const std::string& path, const std::string& stream,
                                unsigned* refusedStatus = nullptr) {
    std::string thumbprint = server.identity.thumbprint;
    auto socket = WebSocket::connect(server.identity.serverUrl, thumbprint, path, followServer(server.identity),
                                     server.stopEvent, refusedStatus);
    socket->sendText(helloMessage(server.identity.agentId, server.identity.agentKey, stream));
    return socket;
}

void answer(const Server& server, Channel& channel, const ChannelRequest& request) {
    try {
        if (request.operation == "browse") {
            channel.send(channelAnswer(request.id, browseNetwork(request.path, request.username, request.password)));
        } else if (request.operation == "make_folder") {
            makeNetworkFolder(request.path, request.username, request.password);
            channel.send(channelAnswer(request.id, {}));
        } else if (request.operation == "connect") {
            SharedSocket peer(connectTo(request.host, request.port));
            channel.send(channelAnswer(request.id, {}));
            const auto tunnel = open(server, "/agent/v1/tunnel", request.id);
            carry(*tunnel, peer);
        } else {
            channel.send(channelRefusal(request.id, "unsupported",
                                        "this agent does not know the request " + request.operation));
        }
    } catch (const NetworkError& error) {
        channel.send(channelRefusal(request.id, error.code, error.what()));
    }
}

// One channel, from its opening to its end. Answers whether the server took it.
bool serve(const Server& server, Workers& workers, unsigned& refusedStatus) {
    const auto channel = std::make_shared<Channel>(open(server, "/agent/v1/channel", {}, &refusedStatus));
    bool ready = false;
    std::string problem;
    try {
        std::string text;
        while (channel->receive(text)) {
            const auto request = parseChannelRequest(text);
            if (!request) {
                continue;
            }
            if (request->operation == "ping") {
                // Signed up at another server, or anew at this one, in the meantime
                if (const auto now = loadIdentity(); !now || now->agentId != server.identity.agentId) {
                    return ready;
                }
                continue;
            }
            if (request->operation == "ready") {
                ready = true;
                logLine("The server reaches this network through the agent.");
                continue;
            }
            if (!workers.start([server, channel, request = *request] { answer(server, *channel, request); })) {
                channel->send(channelRefusal(request->id, "failed", "the agent has too much to do at once"));
            }
        }
        problem = "the server closed it";
    } catch (const std::exception& error) {
        problem = error.what();
    }
    if (ready && WaitForSingleObject(server.stopEvent, 0) != WAIT_OBJECT_0) {
        logLine("The channel to the server ended: " + problem + ". The agent opens it again.");
    }
    return ready;
}

} // namespace

void runChannel(HANDLE stopEvent) {
    startSockets();
    Workers workers;
    DWORD waitMs = RETRY_MIN_MS;
    std::string lastProblem;
    // The agent signs up first, in its other thread
    while (WaitForSingleObject(stopEvent, waitMs) != WAIT_OBJECT_0) {
        const auto identity = loadIdentity();
        if (!identity) {
            continue;
        }
        unsigned refusedStatus = 0;
        std::string problem;
        try {
            if (serve({*identity, stopEvent}, workers, refusedStatus)) {
                waitMs = RETRY_MIN_MS;
                lastProblem.clear();
                continue;
            }
            problem = "the server did not take the agent's channel";
        } catch (const std::exception& error) {
            problem = error.what();
        }
        waitMs = refusedStatus == 403 || refusedStatus == 404 ? OLD_SERVER_RETRY_MS : std::min(waitMs * 2, RETRY_MAX_MS);
        if (problem != lastProblem && WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
            logLine("The server cannot reach this network through the agent: " + problem + ".");
            lastProblem = problem;
        }
    }
    workers.waitForAll();
}

} // namespace abr::agent
