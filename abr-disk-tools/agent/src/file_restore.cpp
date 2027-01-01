// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "file_restore.h"

#include "safe_path.h"
#include "sha256.h"
#include "tar.h"
#include "windows_util.h"

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace abr::agent {

namespace {

constexpr int FETCH_ATTEMPTS = 6;
constexpr DWORD CHECK_BYTES = 1u << 20; // a multiple of every disk's sector
constexpr ULONGLONG SIGN_OF_LIFE_MS = 120'000;
constexpr const wchar_t* TEMPORARY_SUFFIX = L".abr-restore";

struct OrderCancelled : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct ServiceStopping : std::runtime_error {
    using std::runtime_error::runtime_error;
};

FILETIME fileTime(std::int64_t unixSeconds, std::uint32_t ticks) {
    ULARGE_INTEGER value;
    value.QuadPart = static_cast<ULONGLONG>(std::max<std::int64_t>(unixSeconds + 11'644'473'600LL, 0)) * 10'000'000ULL + ticks;
    FILETIME time;
    time.dwLowDateTime = value.LowPart;
    time.dwHighDateTime = value.HighPart;
    return time;
}

void enablePrivileges() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return;
    }
    for (const wchar_t* name : {SE_BACKUP_NAME, SE_RESTORE_NAME}) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid)) {
            AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
        }
    }
    CloseHandle(token);
}

// The folder a path is in, with the backslash of a drive's root.
std::wstring parentOf(const std::wstring& path) {
    return path.substr(0, std::max<std::size_t>(path.find_last_of(L'\\'), 3));
}

// Writes the archive's entries to the disk as they come.
class Writer : public tar::Handler {
public:
    // whileChecking is called over and over while a file is read back, which takes long for a large one.
    Writer(const RestoreOrder& order, RestoreReport& report, std::function<void()> whileChecking)
        : order_(order), report_(report), whileChecking_(std::move(whileChecking)) {}
    ~Writer() override { abandon(); }

    void begin(const tar::Entry& entry) override {
        current_ = entry;
        const auto target = tar::windowsPath(entry.name, order_.targetFolder);
        if (!target) {
            fail(entry.name, "the name is not a path on a drive of this machine");
            return;
        }
        path_ = widen(*target);
        shown_ = *target;
        if (entry.type == '5') {
            try {
                placeOfFolder(path_);
                ++report_.folders;
            } catch (const std::runtime_error& error) {
                fail(shown_, std::string("the folder cannot be made: ") + error.what());
            }
            return;
        }
        if (entry.type != '0' && entry.type != '7') {
            fail(shown_, "a link or a device, which a restore leaves out");
            return;
        }
        std::wstring place;
        try {
            place = placeOf(parentOf(path_));
        } catch (const std::runtime_error& error) {
            fail(shown_, std::string("its folder cannot be used: ") + error.what());
            return;
        }
        const std::wstring name = path_.substr(path_.find_last_of(L'\\') + 1);
        target_ = place + L"\\" + name;
        const DWORD attributes = GetFileAttributesW(target_.c_str());
        exists_ = attributes != INVALID_FILE_ATTRIBUTES;
        if (exists_ && (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
            fail(shown_, "a folder of that name is there");
            return;
        }
        if (exists_ && !order_.overwrite) {
            ++report_.existingCount;
            if (report_.existing.size() < MAX_REPORTED_SKIPPED) {
                report_.existing.push_back({shown_, ""});
            }
            return;
        }
        try {
            handle_ = createFileIn(place, name + TEMPORARY_SUFFIX);
        } catch (const UnsafePath& error) {
            lastFolder_.clear();
            fail(shown_, error.what());
            return;
        }
        if (handle_ == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            handle_ = nullptr;
            lastFolder_.clear();
            fail(shown_, "it cannot be written: " + errorText(error));
            return;
        }
        sha_.emplace();
    }

    void data(const char* bytes, std::size_t size) override {
        if (handle_ == nullptr) {
            return;
        }
        sha_->update(bytes, size);
        while (size > 0) {
            DWORD written = 0;
            const DWORD want = static_cast<DWORD>(std::min<std::size_t>(size, 1u << 30));
            if (!WriteFile(handle_, bytes, want, &written, nullptr) || written == 0) {
                const DWORD error = GetLastError();
                abandon();
                fail(shown_, "writing it failed: " + errorText(error));
                return;
            }
            bytes += written;
            size -= written;
        }
    }

    void end() override {
        if (handle_ == nullptr) {
            return;
        }
        const FILETIME time = fileTime(current_.mtime, current_.mtimeTicks);
        SetFileTime(handle_, nullptr, nullptr, &time);
        // Before it takes the place of a file that is there
        if (const std::string problem = check(); !problem.empty()) {
            abandon();
            fail(shown_, problem);
            return;
        }
        if (exists_) {
            // A read-only file would refuse to be replaced
            SetFileAttributesW(target_.c_str(), FILE_ATTRIBUTE_NORMAL);
        }
        // Through the open file, which keeps the folders above it as they were checked
        if (!renameOpenFile(handle_, target_)) {
            const DWORD error = GetLastError();
            abandon();
            fail(shown_, error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED
                             ? "the file there is in use by another program: " + errorText(error)
                             : "it cannot be put in place: " + errorText(error));
            return;
        }
        CloseHandle(handle_);
        handle_ = nullptr;
        ++report_.files;
        ++report_.verified;
        report_.bytes += current_.size;
    }

private:
    void fail(const std::string& path, const std::string& message) {
        ++report_.failedCount;
        if (report_.failed.size() < MAX_REPORTED_SKIPPED) {
            report_.failed.push_back({path, message});
        }
        logLine("Not restored " + path + ": " + message);
    }

    // Reads the written file back from the disk, past Windows' cache, and compares it with what came from the server.
    // Answers what is wrong, or nothing.
    std::string check() {
        constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        HANDLE opened = ReOpenFile(handle_, GENERIC_READ, share, FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN);
        if (opened == INVALID_HANDLE_VALUE) {
            // A file system that only reads through the cache
            opened = ReOpenFile(handle_, GENERIC_READ, share, FILE_FLAG_SEQUENTIAL_SCAN);
        }
        if (opened == INVALID_HANDLE_VALUE) {
            return "it cannot be read back to check it: " + errorText(GetLastError());
        }
        const std::unique_ptr<void, decltype(&CloseHandle)> file(opened, &CloseHandle);
        if (!buffer_) {
            buffer_.reset(VirtualAlloc(nullptr, CHECK_BYTES, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!buffer_) {
                throw std::runtime_error("no memory to check the files with");
            }
        }
        Sha256 found;
        std::uint64_t size = 0;
        while (size < current_.size) {
            DWORD read = 0;
            if (!ReadFile(file.get(), buffer_.get(), CHECK_BYTES, &read, nullptr)) {
                return "it cannot be read back to check it: " + errorText(GetLastError());
            }
            if (read == 0) {
                break;
            }
            found.update(static_cast<const char*>(buffer_.get()), read);
            size += read;
            whileChecking_();
        }
        if (size != current_.size || found.hex() != sha_->hex()) {
            return "what the disk holds differs from the backup (SHA-256)";
        }
        return {};
    }

    // Closes and removes a file that is not whole.
    void abandon() {
        if (handle_ != nullptr) {
            deleteOpenFile(handle_);
            CloseHandle(handle_);
            handle_ = nullptr;
        }
    }

    // The files of a folder come one after the other. A place that has changed since shows when a file is made there.
    const std::wstring& placeOf(const std::wstring& folder) {
        if (lastFolder_.empty() || lastFolder_ != folder) {
            lastFolder_.clear();
            lastPlace_ = placeOfFolder(folder);
            lastFolder_ = folder;
        }
        return lastPlace_;
    }

    const RestoreOrder& order_;
    RestoreReport& report_;
    std::function<void()> whileChecking_;
    std::optional<Sha256> sha_; // of the current file, as it came
    struct FreePages {
        void operator()(void* pages) const { VirtualFree(pages, 0, MEM_RELEASE); }
    };
    std::unique_ptr<void, FreePages> buffer_; // whole pages, as reading past the cache needs
    tar::Entry current_;
    std::wstring path_;
    std::wstring target_; // path_ at its place on the disk
    std::wstring lastFolder_;
    std::wstring lastPlace_;
    std::string shown_;
    bool exists_ = false;

protected: // for the test
    HANDLE handle_ = nullptr;
};

std::string fetch(const HttpsClient& client, const Identity& identity, const RestoreOrder& order,
                  std::uint64_t offset, HANDLE stopEvent) {
    const std::string path = "/agent/v1/restores/" + order.id + "/data";
    const std::string body = restoreDataBody(identity.agentId, identity.agentKey, offset);
    std::string problem;
    for (int attempt = 0; attempt < FETCH_ATTEMPTS; ++attempt) {
        if (attempt > 0) {
            const DWORD waitMs = static_cast<DWORD>(std::min(5 << attempt, 60)) * 1000;
            if (WaitForSingleObject(stopEvent, waitMs) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service is stopping");
            }
        }
        try {
            HttpResponse response = client.post(path, "application/json", body, MAX_PART_BYTES + 4096);
            if (response.status == 200) {
                if (response.body.empty()) {
                    throw std::runtime_error("the server sent nothing at offset " + std::to_string(offset));
                }
                return std::move(response.body);
            }
            problem = "HTTP " + std::to_string(response.status) + ": " + errorMessage(response.body);
            if (response.status == 404 || response.status == 409) {
                throw OrderCancelled(problem);
            }
            if (response.status < 500) {
                throw std::runtime_error("the server refused the restore's data (" + problem + ")");
            }
        } catch (const ConnectionError& error) {
            problem = error.what();
        }
        logLine("Fetching the restore's data at offset " + std::to_string(offset) + " failed (" + problem +
                "); trying again.");
    }
    throw std::runtime_error("the restore's data could not be fetched: " + problem);
}

void sendReport(const HttpsClient& client, const Identity& identity, const RestoreOrder& order,
                const RestoreReport& report) {
    const std::string path = "/agent/v1/restores/" + order.id + "/finish";
    for (int attempt = 0; attempt < 3; ++attempt) {
        try {
            const HttpResponse response =
                client.postJson(path, restoreFinishBody(identity.agentId, identity.agentKey, report));
            if (response.status != 200) {
                logLine("The server did not take the restore's report (HTTP " + std::to_string(response.status) +
                        "): " + errorMessage(response.body));
            }
            return;
        } catch (const ConnectionError& error) {
            logLine(std::string("Sending the restore's report failed: ") + error.what());
            Sleep(5000);
        }
    }
}

} // namespace

void runRestoreOrder(const HttpsClient& client, const Identity& identity, const RestoreOrder& order, HANDLE stopEvent) {
    logLine("Restore " + order.id + " started: " + std::to_string(order.size) + " bytes, " +
            (order.targetFolder.empty() ? std::string("to the files' own places") : "below " + order.targetFolder) +
            (order.overwrite ? ", replacing files that are there." : ", keeping files that are there."));
    enablePrivileges();
    RestoreReport report;
    try {
        std::uint64_t offset = 0;
        ULONGLONG lastFetch = GetTickCount64();
        // The server gives up on an agent that asks for nothing for minutes: while a large file is checked, the part it
        // ended in is asked for again. That also tells when the restore was stopped.
        Writer writer(order, report, [&] {
            if (WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service was stopped during the restore");
            }
            if (GetTickCount64() - lastFetch > SIGN_OF_LIFE_MS) {
                fetch(client, identity, order, offset, stopEvent);
                lastFetch = GetTickCount64();
            }
        });
        tar::Reader reader(writer);
        Sha256 sha;
        while (offset < order.size) {
            if (WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service was stopped during the restore");
            }
            const std::string part = fetch(client, identity, order, offset, stopEvent);
            lastFetch = GetTickCount64();
            sha.update(part.data(), part.size());
            reader.feed(part.data(), part.size());
            offset += part.size();
        }
        if (sha.hex() != order.sha256) {
            throw std::runtime_error("the archive that came differs from the one the server sent (SHA-256); the "
                                     "files written so far are whole, the rest was not restored");
        }
        report.completed = true;
        logLine("Restore " + order.id + " done: " + std::to_string(report.files) + " files written and checked, " +
                std::to_string(report.existingCount) + " left as they were, " + std::to_string(report.failedCount) +
                " not written.");
    } catch (const OrderCancelled& error) {
        logLine("Restore " + order.id + " stopped by the server: " + error.what());
        return;
    } catch (const std::exception& error) {
        report.completed = false;
        report.message = error.what();
        logLine("Restore " + order.id + " failed: " + report.message);
    }
    sendReport(client, identity, order, report);
}

} // namespace abr::agent
