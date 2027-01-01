// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Going with the server when it has a new certificate (server_proof.h).

#pragma once

#include "https.h"
#include "settings.h"

namespace abr::agent {

// Accepts another certificate of the server when it proves that it is its own, and pins that one from then on.
CertificateCheck followServer(const Identity& identity);

} // namespace abr::agent
