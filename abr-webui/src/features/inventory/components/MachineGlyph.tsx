// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import { Globe, LinuxLogo, Monitor } from "@/lib/icons";
import type { MachinePlatform } from "@/types";

/** The mark of a Windows machine, a Linux machine or a web server. */
export function MachineGlyph({ platform, className }: { platform: MachinePlatform; className?: string }) {
  const Glyph = platform === "linux" ? LinuxLogo : platform === "web" ? Globe : Monitor;
  return <Glyph className={className} aria-hidden />;
}
