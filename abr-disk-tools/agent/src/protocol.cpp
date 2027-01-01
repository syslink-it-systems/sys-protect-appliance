// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "protocol.h"

#include "json.h"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace abr::agent {

namespace {

json::Object machineMembers(const Machine& machine) {
    json::Array volumes;
    for (const auto& volume : machine.volumes) {
        json::Object item{
            {"mount_point", volume.mountPoint},
            {"label", volume.label},
            {"file_system", volume.fileSystem},
        };
        if (volume.sizeBytes) {
            item["size_bytes"] = *volume.sizeBytes;
        }
        if (volume.freeBytes) {
            item["free_bytes"] = *volume.freeBytes;
        }
        volumes.emplace_back(std::move(item));
    }
    return {
        {"hostname", machine.hostname},
        {"domain", machine.domain},
        {"os_name", machine.osName},
        {"os_version", machine.osVersion},
        {"os_kind", machine.osKind},
        {"agent_version", machine.agentVersion},
        {"volumes", std::move(volumes)},
        {"server_key", machine.serverKey},
    };
}

std::optional<json::Value> tryParse(const std::string& body) {
    try {
        return json::parse(body);
    } catch (const json::ParseError&) {
        return std::nullopt;
    }
}

} // namespace

std::string registerBody(const std::string& token, const Machine& machine, const std::string& previousId,
                         const std::string& previousKeyDigest) {
    json::Object body = machineMembers(machine);
    body["token"] = token;
    body["machine_id"] = machine.machineId;
    if (!previousId.empty() && !previousKeyDigest.empty()) {
        body["previous_agent_id"] = previousId;
        body["previous_key_digest"] = previousKeyDigest;
    }
    return json::write(json::Value(std::move(body)));
}

std::string heartbeatBody(const std::string& agentId, const std::string& agentKey, const Machine& machine) {
    json::Object body = machineMembers(machine);
    body["agent_id"] = agentId;
    body["agent_key"] = agentKey;
    return json::write(json::Value(std::move(body)));
}

Registration parseRegistration(const std::string& body) {
    const auto value = tryParse(body);
    if (!value) {
        throw std::runtime_error("the server's answer to the sign-up is not JSON");
    }
    Registration registration;
    registration.agentId = value->stringAt("agent_id").value_or("");
    registration.agentKey = value->stringAt("agent_key").value_or("");
    if (registration.agentId.empty() || registration.agentKey.empty()) {
        throw std::runtime_error("the server's answer to the sign-up has no agent ID or key");
    }
    registration.pollSeconds = parsePollSeconds(body);
    return registration;
}

int parsePollSeconds(const std::string& body) {
    const auto value = tryParse(body);
    const auto seconds = value ? value->numberAt("poll_seconds") : std::nullopt;
    if (!seconds) {
        return DEFAULT_POLL_SECONDS;
    }
    return static_cast<int>(std::clamp(*seconds, double(MIN_POLL_SECONDS), double(MAX_POLL_SECONDS)));
}

std::string errorCode(const std::string& body) {
    const auto value = tryParse(body);
    const json::Value* error = value ? value->find("error") : nullptr;
    return error ? error->stringAt("code").value_or("") : "";
}

std::string errorMessage(const std::string& body) {
    const auto value = tryParse(body);
    const json::Value* error = value ? value->find("error") : nullptr;
    if (error) {
        if (auto message = error->stringAt("message")) {
            return *message;
        }
    }
    return body.size() > 200 ? body.substr(0, 200) + "..." : body;
}

std::string normalizeThumbprint(const std::string& text) {
    return normalizeHex(text, 64);
}

std::string normalizeHex(const std::string& text, std::size_t digits) {
    std::string hex;
    for (const char c : text) {
        if (c == ':' || c == ' ' || c == '-') {
            continue;
        }
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            return "";
        }
        hex += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return hex.size() == digits ? hex : "";
}

ServerIntroduction parseIntroduction(const std::string& body) {
    ServerIntroduction introduction;
    const auto value = tryParse(body);
    if (!value) {
        return introduction;
    }
    introduction.key = normalizeHex(value->stringAt("server_key").value_or(""), 128);
    const json::Value* urls = value->find("server_urls");
    if (urls != nullptr && urls->isArray()) {
        for (const auto& url : urls->asArray()) {
            if (introduction.urls.size() == MAX_SERVER_URLS) {
                break;
            }
            if (url.isString() && url.asString().size() <= 300 && url.asString().starts_with("https://")) {
                introduction.urls.push_back(url.asString());
            }
        }
    }
    return introduction;
}

std::vector<std::string> serverCandidates(const std::string& inUse, const std::vector<std::string>& announced,
                                          const std::string& signedUpAt, const std::string& inSettings) {
    std::vector<std::string> candidates{inUse};
    const auto add = [&](const std::string& url) {
        if (url.starts_with("https://") && std::find(candidates.begin(), candidates.end(), url) == candidates.end()) {
            candidates.push_back(url);
        }
    };
    // What was set by hand comes before the server's own guesses.
    add(inSettings);
    add(signedUpAt);
    for (const auto& url : announced) {
        add(url);
    }
    return candidates;
}

std::string proofBody(const std::string& nonce) {
    return json::write(json::Value(json::Object{{"nonce", nonce}}));
}

std::string parseProofSignature(const std::string& body) {
    const auto value = tryParse(body);
    return value ? normalizeHex(value->stringAt("signature").value_or(""), 128) : "";
}

std::string proofMessage(const std::string& nonce, const std::string& certificate) {
    return "SYS-PROTECT agent server proof v1\n" + nonce + "\n" + certificate + "\n";
}

std::vector<BackupOrder> parseOrders(const std::string& body) {
    std::vector<BackupOrder> found;
    const auto value = tryParse(body);
    const json::Value* orders = value ? value->find("orders") : nullptr;
    if (orders == nullptr || !orders->isArray()) {
        return found;
    }
    for (const auto& item : orders->asArray()) {
        if (item.stringAt("type").value_or("") != "file-backup") {
            continue;
        }
        BackupOrder order;
        order.id = item.stringAt("id").value_or("");
        for (const char* key : {"paths", "excludes"}) {
            const json::Value* list = item.find(key);
            if (list == nullptr || !list->isArray()) {
                continue;
            }
            for (const auto& entry : list->asArray()) {
                if (entry.isString() && !entry.asString().empty()) {
                    (std::string(key) == "paths" ? order.paths : order.excludes).push_back(entry.asString());
                }
            }
        }
        const double part = item.numberAt("part_bytes").value_or(double(DEFAULT_PART_BYTES));
        order.partBytes = static_cast<std::size_t>(std::clamp(part, double(MIN_PART_BYTES), double(MAX_PART_BYTES)));
        order.mode = item.stringAt("mode").value_or("");
        if (const json::Value* base = item.find("base")) {
            const double size = base->numberAt("size").value_or(0);
            order.baseSize = size > 0 ? static_cast<std::uint64_t>(size) : 0;
            order.baseSha256 = base->stringAt("sha256").value_or("");
        }
        if (const json::Value* storage = item.find("storage")) {
            order.storage = {storage->stringAt("path").value_or(""), storage->stringAt("file").value_or(""),
                             storage->stringAt("username").value_or(""), storage->stringAt("password").value_or("")};
            if (networkPathParts(order.storage.path).size() < 2 || order.storage.file.empty() ||
                order.storage.file.find_first_of("\\/:") != std::string::npos) {
                order.storage = {};
            }
        }
        if (!order.id.empty() && !order.paths.empty()) {
            found.push_back(std::move(order));
        }
    }
    return found;
}

std::string partPreamble(const std::string& agentId, const std::string& agentKey, std::uint64_t index) {
    const json::Object header{{"agent_id", agentId}, {"agent_key", agentKey}, {"index", index}};
    return json::write(json::Value(header)) + "\n";
}

std::string baseBody(const std::string& agentId, const std::string& agentKey, std::uint64_t offset) {
    const json::Object body{{"agent_id", agentId}, {"agent_key", agentKey}, {"offset", offset}};
    return json::write(json::Value(body));
}

std::string finishBody(const std::string& agentId, const std::string& agentKey, const BackupReport& report) {
    json::Array skipped;
    for (const auto& entry : report.skipped) {
        skipped.emplace_back(json::Object{{"path", entry.path}, {"message", entry.message}});
    }
    json::Object body{
        {"agent_id", agentId},
        {"agent_key", agentKey},
        {"status", report.completed ? "completed" : "failed"},
        {"message", report.message},
        {"files", report.files},
        {"folders", report.folders},
        {"bytes", report.bytes},
        {"skipped_count", report.skippedCount},
        {"skipped", std::move(skipped)},
        {"used_base", report.usedBase},
        {"unchanged", report.unchanged},
        {"removed", report.removed},
        {"archive_bytes", report.archiveBytes},
        {"archive_sha256", report.archiveSha256},
    };
    if (report.storedBytes > 0) {
        body["stored_bytes"] = report.storedBytes;
    }
    if (!report.storageProblem.empty()) {
        body["storage_problem"] = report.storageProblem;
    }
    return json::write(json::Value(std::move(body)));
}

std::string progressBody(const std::string& agentId, const std::string& agentKey, std::uint64_t writtenBytes) {
    const json::Object body{{"agent_id", agentId}, {"agent_key", agentKey}, {"written_bytes", writtenBytes}};
    return json::write(json::Value(body));
}

std::string contentsLine(char kind, const std::string& size, const std::string& time, const std::string& offset,
                         const std::string& name) {
    return std::string(1, kind) + "\t" + size + "\t" + time + "\t" + offset + "\t" + name + "\n";
}

std::string helloMessage(const std::string& agentId, const std::string& agentKey, const std::string& stream) {
    json::Object hello{{"agent_id", agentId}, {"agent_key", agentKey}};
    if (!stream.empty()) {
        hello["stream"] = stream;
    }
    return json::write(json::Value(std::move(hello)));
}

std::optional<ChannelRequest> parseChannelRequest(const std::string& text) {
    const auto value = tryParse(text);
    if (!value || value->stringAt("op").value_or("").empty()) {
        return std::nullopt;
    }
    ChannelRequest request;
    request.operation = *value->stringAt("op");
    request.id = value->stringAt("id").value_or("");
    request.host = value->stringAt("host").value_or("");
    const double port = value->numberAt("port").value_or(0);
    request.port = port >= 1 && port <= 65535 ? static_cast<int>(port) : 0;
    request.path = value->stringAt("path").value_or("");
    request.username = value->stringAt("username").value_or("");
    request.password = value->stringAt("password").value_or("");
    return request;
}

std::string channelAnswer(const std::string& id, const std::vector<NetworkEntry>& entries) {
    json::Array list;
    for (const auto& entry : entries) {
        json::Object item{{"name", entry.name}, {"kind", entry.kind}, {"path", entry.path}};
        if (!entry.address.empty()) {
            item["address"] = entry.address;
        }
        if (!entry.comment.empty()) {
            item["comment"] = entry.comment;
        }
        list.emplace_back(std::move(item));
    }
    return json::write(json::Value(json::Object{{"id", id}, {"ok", true}, {"entries", std::move(list)}}));
}

std::string channelRefusal(const std::string& id, const std::string& code, const std::string& message) {
    return json::write(json::Value(json::Object{{"id", id}, {"ok", false}, {"code", code}, {"message", message}}));
}

std::vector<std::string> networkPathParts(const std::string& path) {
    if (!path.starts_with("\\\\")) {
        return {};
    }
    std::vector<std::string> parts;
    std::string part;
    for (std::size_t at = 2; at <= path.size(); ++at) {
        if (at < path.size() && path[at] != '\\') {
            part += path[at];
            continue;
        }
        if (part == "." || part == ".." || part == "?" || part.find_first_of("/:*?\"<>|") != std::string::npos) {
            return {};
        }
        if (!part.empty()) {
            parts.push_back(part);
        }
        part.clear();
    }
    return parts;
}

Account splitAccount(const std::string& username) {
    const std::size_t slash = username.find('\\');
    if (slash == std::string::npos) {
        return {"", username};
    }
    return {username.substr(0, slash), username.substr(slash + 1)};
}

std::vector<RestoreOrder> parseRestoreOrders(const std::string& body) {
    std::vector<RestoreOrder> found;
    const auto value = tryParse(body);
    const json::Value* orders = value ? value->find("orders") : nullptr;
    if (orders == nullptr || !orders->isArray()) {
        return found;
    }
    for (const auto& item : orders->asArray()) {
        if (item.stringAt("type").value_or("") != "file-restore") {
            continue;
        }
        RestoreOrder order;
        order.id = item.stringAt("id").value_or("");
        order.sha256 = item.stringAt("sha256").value_or("");
        order.targetFolder = item.stringAt("target_folder").value_or("");
        const double size = item.numberAt("size").value_or(0);
        order.size = size > 0 ? static_cast<std::uint64_t>(size) : 0;
        const json::Value* overwrite = item.find("overwrite");
        order.overwrite = overwrite != nullptr && overwrite->isBool() && overwrite->asBool();
        const double part = item.numberAt("part_bytes").value_or(double(DEFAULT_PART_BYTES));
        order.partBytes = static_cast<std::size_t>(std::clamp(part, double(MIN_PART_BYTES), double(MAX_PART_BYTES)));
        if (!order.id.empty() && order.sha256.size() == 64) {
            found.push_back(std::move(order));
        }
    }
    return found;
}

std::string restoreDataBody(const std::string& agentId, const std::string& agentKey, std::uint64_t offset) {
    const json::Object body{{"agent_id", agentId}, {"agent_key", agentKey}, {"offset", offset}};
    return json::write(json::Value(body));
}

namespace {

json::Array entries(const std::vector<SkippedEntry>& list) {
    json::Array out;
    for (const auto& entry : list) {
        out.emplace_back(json::Object{{"path", entry.path}, {"message", entry.message}});
    }
    return out;
}

} // namespace

std::string restoreFinishBody(const std::string& agentId, const std::string& agentKey, const RestoreReport& report) {
    json::Object body{
        {"agent_id", agentId},
        {"agent_key", agentKey},
        {"status", report.completed ? "completed" : "failed"},
        {"message", report.message},
        {"files", report.files},
        {"folders", report.folders},
        {"bytes", report.bytes},
        {"verified_count", report.verified},
        {"existing_count", report.existingCount},
        {"existing", entries(report.existing)},
        {"failed_count", report.failedCount},
        {"failed", entries(report.failed)},
    };
    return json::write(json::Value(std::move(body)));
}

} // namespace abr::agent
