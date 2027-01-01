// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

// Before winsock2.h: a scan waits for all addresses of a /24 network at once.
#define FD_SETSIZE 1024
#include "lan.h"

#include "windows_util.h"

#include <iphlpapi.h>
#include <lm.h>
#include <winnetwk.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

namespace abr::agent {

namespace {

constexpr int SMB_PORT = 445;
constexpr DWORD CONNECT_TIMEOUT_MS = 10'000;
// How long the addresses of a network have to answer, and how long the found ones have to be named
constexpr DWORD SCAN_TIMEOUT_MS = 2'000;
constexpr std::size_t MAX_NETWORKS = 4;
constexpr std::size_t MAX_ENTRIES = 5'000;
constexpr DWORD SHARE_KIND = 0xFF; // STYPE_MASK, which not every SDK names

std::string codeOf(DWORD error) {
    switch (error) {
    case ERROR_ACCESS_DENIED:
    case ERROR_LOGON_FAILURE:
    case ERROR_INVALID_PASSWORD:
    case ERROR_ACCOUNT_RESTRICTION:
    case ERROR_ACCOUNT_DISABLED:
    case ERROR_ACCOUNT_LOCKED_OUT:
    case ERROR_ACCOUNT_EXPIRED:
    case ERROR_PASSWORD_EXPIRED:
    case ERROR_PASSWORD_MUST_CHANGE:
    case ERROR_LOGON_TYPE_NOT_GRANTED:
    case ERROR_NO_SUCH_USER:
    case ERROR_NO_SUCH_LOGON_SESSION:
    case ERROR_SESSION_CREDENTIAL_CONFLICT:
    case ERROR_NETWORK_ACCESS_DENIED:
    case 1272 /* ERROR_SMB_GUEST_LOGON_BLOCKED */:
        return "sign_in";
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_BAD_NET_NAME:
        return "not_found";
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
        return "exists";
    case ERROR_BAD_NETPATH:
    case ERROR_NETWORK_UNREACHABLE:
    case ERROR_HOST_UNREACHABLE:
    case ERROR_CONNECTION_REFUSED:
    case ERROR_NETNAME_DELETED:
    case ERROR_SEM_TIMEOUT:
    case WSAETIMEDOUT:
    case WSAECONNREFUSED:
    case WSAEHOSTUNREACH:
    case WSAENETUNREACH:
    case WSAHOST_NOT_FOUND:
        return "unreachable";
    default:
        return "failed";
    }
}

struct SocketCloser {
    ~SocketCloser() {
        if (socket != INVALID_SOCKET) {
            closesocket(socket);
        }
    }
    SOCKET socket = INVALID_SOCKET;
};

struct AddressListFree {
    void operator()(ADDRINFOW* list) const { FreeAddrInfoW(list); }
};
using AddressList = std::unique_ptr<ADDRINFOW, AddressListFree>;

AddressList resolve(const std::wstring& host, const std::wstring& port, int family) {
    ADDRINFOW hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* found = nullptr;
    const int error = GetAddrInfoW(host.c_str(), port.empty() ? nullptr : port.c_str(), &hints, &found);
    if (error != 0) {
        WSASetLastError(error);
        return nullptr;
    }
    return AddressList(found);
}

// Starts to connect without waiting; INVALID_SOCKET when that fails at once.
SOCKET beginConnect(const sockaddr* address, int length) {
    const SOCKET socket = ::socket(address->sa_family, SOCK_STREAM, IPPROTO_TCP);
    if (socket == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }
    u_long nonBlocking = 1;
    ioctlsocket(socket, FIONBIO, &nonBlocking);
    if (::connect(socket, address, length) != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
        const int error = WSAGetLastError();
        closesocket(socket);
        WSASetLastError(error);
        return INVALID_SOCKET;
    }
    return socket;
}

std::wstring addressText(std::uint32_t address) {
    in_addr value{};
    value.s_addr = htonl(address);
    wchar_t text[INET_ADDRSTRLEN] = L"";
    InetNtopW(AF_INET, &value, text, INET_ADDRSTRLEN);
    return text;
}

// The machine's IPv4 addresses in networks other computers are in.
std::vector<std::uint32_t> ownAddresses() {
    std::vector<std::uint32_t> found;
    ULONG size = 32 * 1024;
    std::vector<char> buffer;
    ULONG error = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && error == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(size);
        error = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                     nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    if (error != ERROR_SUCCESS) {
        return found;
    }
    for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        for (auto* unicast = adapter->FirstUnicastAddress; unicast; unicast = unicast->Next) {
            const auto* address = reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);
            const std::uint32_t value = ntohl(address->sin_addr.s_addr);
            if (address->sin_family == AF_INET && (value >> 24) != 127 && (value >> 16) != 0xA9FE) {
                found.push_back(value);
            }
        }
    }
    return found;
}

// The addresses of the /24 around each own address that answer on the SMB port. A larger network is looked at only
// that far: a file server elsewhere in it is typed in.
std::vector<std::uint32_t> fileServers() {
    std::set<std::uint32_t> networks;
    for (const std::uint32_t own : ownAddresses()) {
        if (networks.size() < MAX_NETWORKS) {
            networks.insert(own & 0xFFFFFF00u);
        }
    }
    std::vector<std::uint32_t> found;
    for (const std::uint32_t network : networks) {
        std::vector<std::pair<SOCKET, std::uint32_t>> pending;
        for (std::uint32_t host = 1; host < 255; ++host) {
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_port = htons(SMB_PORT);
            address.sin_addr.s_addr = htonl(network | host);
            const SOCKET socket = beginConnect(reinterpret_cast<const sockaddr*>(&address), sizeof address);
            if (socket != INVALID_SOCKET) {
                pending.emplace_back(socket, network | host);
            }
        }
        const ULONGLONG deadline = GetTickCount64() + SCAN_TIMEOUT_MS;
        while (!pending.empty()) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) {
                break;
            }
            fd_set connected;
            fd_set failed;
            FD_ZERO(&connected);
            FD_ZERO(&failed);
            for (const auto& [socket, address] : pending) {
                FD_SET(socket, &connected);
                FD_SET(socket, &failed);
            }
            const auto left = static_cast<long>(deadline - now);
            timeval wait{left / 1000, (left % 1000) * 1000};
            if (select(0, nullptr, &connected, &failed, &wait) <= 0) {
                break;
            }
            std::erase_if(pending, [&](const auto& entry) {
                const bool answers = FD_ISSET(entry.first, &connected) != 0;
                if (answers) {
                    found.push_back(entry.second);
                }
                if (answers || FD_ISSET(entry.first, &failed)) {
                    closesocket(entry.first);
                    return true;
                }
                return false;
            });
        }
        for (const auto& [socket, address] : pending) {
            closesocket(socket);
        }
    }
    std::sort(found.begin(), found.end());
    return found;
}

// The name of an address, when the name leads back to it: only then is it good for finding the computer again.
std::string nameOf(std::uint32_t address) {
    sockaddr_in socketAddress{};
    socketAddress.sin_family = AF_INET;
    socketAddress.sin_addr.s_addr = htonl(address);
    wchar_t name[NI_MAXHOST] = L"";
    if (GetNameInfoW(reinterpret_cast<const sockaddr*>(&socketAddress), sizeof socketAddress, name, NI_MAXHOST, nullptr,
                     0, NI_NAMEREQD) != 0) {
        return {};
    }
    const AddressList back = resolve(name, L"", AF_INET);
    for (const ADDRINFOW* entry = back.get(); entry; entry = entry->ai_next) {
        if (reinterpret_cast<const sockaddr_in*>(entry->ai_addr)->sin_addr.s_addr == socketAddress.sin_addr.s_addr) {
            return narrow(name);
        }
    }
    return {};
}

std::vector<NetworkEntry> listServers() {
    const std::vector<std::uint32_t> addresses = fileServers();
    std::vector<std::string> names(addresses.size());
    std::vector<std::thread> lookups;
    lookups.reserve(addresses.size());
    for (std::size_t i = 0; i < addresses.size(); ++i) {
        lookups.emplace_back([&, i] { names[i] = nameOf(addresses[i]); });
    }
    for (auto& lookup : lookups) {
        lookup.join();
    }
    std::vector<NetworkEntry> found;
    for (std::size_t i = 0; i < addresses.size(); ++i) {
        const std::string address = narrow(addressText(addresses[i]));
        const std::string name = names[i].empty() ? address : names[i];
        found.push_back({name, "server", "\\\\" + name, address, ""});
    }
    return found;
}

std::vector<NetworkEntry> listShares(const std::string& server) {
    std::vector<NetworkEntry> found;
    DWORD resume = 0;
    NET_API_STATUS status = ERROR_MORE_DATA;
    const std::wstring name = L"\\\\" + widen(server);
    while (status == ERROR_MORE_DATA && found.size() < MAX_ENTRIES) {
        BYTE* buffer = nullptr;
        DWORD read = 0;
        DWORD total = 0;
        status = NetShareEnum(const_cast<LPWSTR>(name.c_str()), 1, &buffer, MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            NetApiBufferFree(buffer);
            throw networkError("The shares of \\\\" + server + " cannot be listed", status);
        }
        const auto* shares = reinterpret_cast<const SHARE_INFO_1*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            const std::string share = narrow(shares[i].shi1_netname);
            // Not printers and pipes, and not what is hidden: C$, ADMIN$
            if ((shares[i].shi1_type & SHARE_KIND) != STYPE_DISKTREE || (shares[i].shi1_type & STYPE_SPECIAL) ||
                share.empty() || share.back() == '$') {
                continue;
            }
            const std::string remark = shares[i].shi1_remark ? narrow(shares[i].shi1_remark) : "";
            found.push_back({share, "share", "\\\\" + server + "\\" + share, "", remark});
        }
        NetApiBufferFree(buffer);
        if (read == 0) {
            break;
        }
    }
    return found;
}

std::vector<NetworkEntry> listFolders(const std::string& path) {
    WIN32_FIND_DATAW entry{};
    HANDLE search = FindFirstFileExW((longNetworkPath(path) + L"\\*").c_str(), FindExInfoBasic, &entry,
                                     FindExSearchLimitToDirectories, nullptr, 0);
    if (search == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) {
            return {}; // the root of an empty share has not even . and ..
        }
        throw networkError(path + " cannot be opened", error);
    }
    std::vector<NetworkEntry> found;
    do {
        const std::wstring name = entry.cFileName;
        constexpr DWORD SYSTEM_FOLDER = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || name.starts_with(L".") ||
            (entry.dwFileAttributes & SYSTEM_FOLDER) == SYSTEM_FOLDER) {
            continue;
        }
        found.push_back({narrow(name), "folder", path + "\\" + narrow(name), "", ""});
    } while (found.size() < MAX_ENTRIES && FindNextFileW(search, &entry));
    FindClose(search);
    return found;
}

std::string joined(const std::vector<std::string>& parts) {
    std::string path = "\\";
    for (const auto& part : parts) {
        path += "\\" + part;
    }
    return path;
}

} // namespace

NetworkError networkError(const std::string& what, DWORD error) {
    return NetworkError(codeOf(error), what + ": " + errorText(error));
}

NetworkSignIn::NetworkSignIn(const std::string& server, const std::string& share, const std::string& username,
                             const std::string& password) {
    if (username.empty()) {
        return;
    }
    const Account account = splitAccount(username);
    const bool whole = account.user.find('@') != std::string::npos;
    // An account without a domain is one of the file server's own
    const std::wstring domain = widen(account.domain.empty() ? server : account.domain);
    // A sign-in session of its own, so that connections the machine has to the file server with other accounts do not
    // get in the way; it checks nothing yet
    if (!LogonUserW(widen(account.user).c_str(), whole ? nullptr : domain.c_str(), widen(password).c_str(),
                    LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, &token_)) {
        throw networkError("The account " + username + " cannot be used", GetLastError());
    }
    if (!ImpersonateLoggedOnUser(token_)) {
        const DWORD error = GetLastError();
        end();
        throw networkError("The account " + username + " cannot be used", error);
    }
    // Connecting with the account by name: to a share on this very machine, Windows would otherwise go with the account
    // the agent runs as. The file server decides here
    const std::wstring name = L"\\\\" + widen(server) + L"\\" + (share.empty() ? L"IPC$" : widen(share));
    const std::wstring user = whole ? widen(account.user) : domain + L"\\" + widen(account.user);
    NETRESOURCEW target{};
    target.dwType = share.empty() ? RESOURCETYPE_ANY : RESOURCETYPE_DISK;
    target.lpRemoteName = const_cast<LPWSTR>(name.c_str());
    const DWORD error = WNetAddConnection2W(&target, widen(password).c_str(), user.c_str(), CONNECT_TEMPORARY);
    if (error != NO_ERROR) {
        end();
        throw networkError(narrow(name) + " cannot be opened with the account " + username, error);
    }
    connection_ = name;
}

NetworkSignIn::~NetworkSignIn() {
    end();
}

void NetworkSignIn::end() {
    if (token_ == nullptr) {
        return;
    }
    if (!connection_.empty()) {
        // Not by force: a file opened meanwhile stays open, and its connection with it
        WNetCancelConnection2W(connection_.c_str(), 0, FALSE);
    }
    RevertToSelf();
    CloseHandle(token_);
    token_ = nullptr;
}

std::wstring longNetworkPath(const std::string& path) {
    return L"\\\\?\\UNC" + widen(path.substr(1));
}

std::vector<NetworkEntry> browseNetwork(const std::string& path, const std::string& username,
                                        const std::string& password) {
    if (path.empty()) {
        return listServers();
    }
    const std::vector<std::string> parts = networkPathParts(path);
    if (parts.empty()) {
        throw NetworkError("invalid", path + " is not a place in the network");
    }
    const NetworkSignIn signIn(parts[0], parts.size() > 1 ? parts[1] : "", username, password);
    return parts.size() == 1 ? listShares(parts[0]) : listFolders(joined(parts));
}

void makeNetworkFolder(const std::string& path, const std::string& username, const std::string& password) {
    const std::vector<std::string> parts = networkPathParts(path);
    if (parts.size() < 3) {
        throw NetworkError("invalid", path + " is not a folder in a share");
    }
    const NetworkSignIn signIn(parts[0], parts[1], username, password);
    if (!CreateDirectoryW(longNetworkPath(joined(parts)).c_str(), nullptr)) {
        throw networkError("The folder " + path + " cannot be made", GetLastError());
    }
}

SOCKET connectTo(const std::string& host, int port) {
    if (host.empty() || port == 0) {
        throw NetworkError("invalid", "a connection needs a host and a port");
    }
    const AddressList addresses = resolve(widen(host), std::to_wstring(port), AF_UNSPEC);
    if (!addresses) {
        throw NetworkError("unreachable", "the name " + host + " is not known here: " + errorText(WSAGetLastError()));
    }
    int error = WSAHOST_NOT_FOUND;
    for (const ADDRINFOW* address = addresses.get(); address; address = address->ai_next) {
        SocketCloser socket{beginConnect(address->ai_addr, static_cast<int>(address->ai_addrlen))};
        if (socket.socket == INVALID_SOCKET) {
            error = WSAGetLastError();
            continue;
        }
        fd_set connected;
        fd_set failed;
        FD_ZERO(&connected);
        FD_ZERO(&failed);
        FD_SET(socket.socket, &connected);
        FD_SET(socket.socket, &failed);
        timeval wait{CONNECT_TIMEOUT_MS / 1000, 0};
        const int ready = select(0, nullptr, &connected, &failed, &wait);
        if (ready > 0 && FD_ISSET(socket.socket, &connected)) {
            u_long blocking = 0;
            ioctlsocket(socket.socket, FIONBIO, &blocking);
            const BOOL yes = TRUE;
            setsockopt(socket.socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&yes), sizeof yes);
            setsockopt(socket.socket, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&yes), sizeof yes);
            const SOCKET result = socket.socket;
            socket.socket = INVALID_SOCKET;
            return result;
        }
        error = WSAETIMEDOUT;
        if (ready > 0) {
            int length = sizeof error;
            getsockopt(socket.socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length);
        }
    }
    throw networkError(host + " does not answer on port " + std::to_string(port), static_cast<DWORD>(error));
}

void startSockets() {
    static std::once_flag once;
    std::call_once(once, [] {
        WSADATA data{};
        WSAStartup(MAKEWORD(2, 2), &data);
    });
}

} // namespace abr::agent
