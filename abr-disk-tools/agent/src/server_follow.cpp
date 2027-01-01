// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "server_follow.h"

#include "server_proof.h"
#include "windows_util.h"

namespace abr::agent {

CertificateCheck followServer(const Identity& identity) {
    return [identity](const std::string& url, const std::string& seen) {
        if (!serverProves(url, seen, identity.serverKey)) {
            return false;
        }
        logLine("The server has a new certificate (fingerprint " + seen +
                ") and proved that it is its own. The agent accepts it from now on.");
        if (auto current = loadIdentity(); current && current->agentId == identity.agentId) {
            current->thumbprint = seen;
            saveIdentity(*current);
        }
        return true;
    };
}

} // namespace abr::agent
