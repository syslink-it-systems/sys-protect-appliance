// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Paths that an ordinary user of the machine may have prepared. The agent runs as SYSTEM: a folder that such a user
// turned into a link would have it write anywhere, and a file they left would be taken for its own.

#pragma once

#include "windows_util.h"

#include <stdexcept>
#include <string>

namespace abr::agent {

struct UnsafePath : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Whether a folder is one itself, not a link to one, and belongs to SYSTEM, the Administrators or Windows.
bool isTrustedFolder(const std::wstring& path);

// The place of a folder on the disk (\\?\GLOBALROOT\Device\...), with no link in it any more; makes the folder, and
// those above it, when they are missing. Links on the way are followed only when no ordinary user can change them.
// Throws UnsafePath for others, and std::runtime_error when the folder cannot be made. path is C:\folder\...
std::wstring placeOfFolder(const std::wstring& path);

// Makes a new file in such a place, in the way of nothing: one of that name is removed first. The handle can write, rename
// and delete, and others may only read the file meanwhile. Throws UnsafePath when the folder was exchanged for a link meanwhile; INVALID_HANDLE_VALUE and the last
// error for anything else. While the handle is open, no folder above the file can be renamed or made a link.
HANDLE createFileIn(const std::wstring& place, const std::wstring& name);

// Gives an open file of createFileIn its name, in place of a file that has it. False with the last error.
bool renameOpenFile(HANDLE file, const std::wstring& newPath);

void deleteOpenFile(HANDLE file);

} // namespace abr::agent
