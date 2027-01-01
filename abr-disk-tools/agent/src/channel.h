// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The backup server's way into the network of the machine.
//
// A server on the internet reaches nothing in this network, but the agent
// reaches the server. So it keeps a channel open, a WebSocket to the server's
// /agent/v1/channel, over which the server asks it to look for file servers,
// their shares and folders, and to connect to an address here. Each connection
// goes through a tunnel, a WebSocket of its own to /agent/v1/tunnel that carries
// its bytes both ways. Nothing in the network needs to be opened for that, and
// nothing listens on the machine.

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace abr::agent {

// Keeps the channel open, whenever the agent is signed up, until stopEvent is set.
void runChannel(HANDLE stopEvent);

} // namespace abr::agent
