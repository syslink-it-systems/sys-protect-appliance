// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/* What tells the machines of the agents' inventory apart: Windows machines,
 * Linux machines and web servers. No React here: `npm test` loads this file. */
import type { MachinePlatform } from "@/types";

/** Machines whose folders are written alike, so that one job can have them together: C:\\Data or /var/www. */
export type PathFamily = "windows" | "posix";

export const familyOf = (platform: MachinePlatform): PathFamily => (platform === "windows" ? "windows" : "posix");

/** "SFTP", "FTPS", "FTP": names, the same in every language. */
export const protocolLabel = (protocol: string): string => protocol.toUpperCase();
