// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Small Windows helpers the agent's parts share: UTF-8 and UTF-16, error text,
// the agent's folder and its log.

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <string>

namespace abr::agent {

std::wstring widen(const std::string& text);
std::string narrow(const std::wstring& text);

// FormatMessage's text for a Win32 error, with its number.
std::string errorText(DWORD error);

// %ProgramData%\SYS-PROTECT\Agent, created on first use with access for SYSTEM and the Administrators only. The folder of
// an agent before 1.6.0, %ProgramData%\AltaStor\Agent, becomes it, so that the machine stays signed up. Throws
// when an ordinary user's folder is there and cannot be put aside.
std::wstring dataFolder();

// Appends a line, with its time, to agent.log in the data folder (kept under 5 MiB, one older file beside it),
// and to the console when the agent runs in one.
void logLine(const std::string& text);

// Whether the agent runs in a console (sys-protect-agent.exe run, or a command), not as the service.
void setConsoleMode(bool console);

} // namespace abr::agent
