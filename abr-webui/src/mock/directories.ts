// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import type {
  BackupJob,
  Directory,
  DirectoryComputer,
  DirectoryInput,
  NetworkDevice,
  ProtectComputersInput,
  WindowsAgent,
} from "@/types";

const DAY = 86_400_000;
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();

type SimComputer = Pick<DirectoryComputer, "name" | "folder" | "osName" | "osKind"> &
  Partial<Pick<DirectoryComputer, "domainController" | "description">> & { seenDaysAgo: number };

const COMPUTERS: SimComputer[] = [
  { name: "DC01", folder: "Domain Controllers", osName: "Windows Server 2025 Standard", osKind: "server", domainController: true, seenDaysAgo: 1 },
  { name: "FS01", folder: "Wien/Server", osName: "Windows Server 2022 Standard", osKind: "server", seenDaysAgo: 1, description: "File server" },
  { name: "SQL01", folder: "Wien/Server", osName: "Windows Server 2022 Standard", osKind: "server", seenDaysAgo: 2, description: "ERP database" },
  { name: "PRINT01", folder: "Wien/Server", osName: "Windows Server 2019 Standard", osKind: "server", seenDaysAgo: 3 },
  { name: "WS17", folder: "Wien/Clients", osName: "Windows 11 Pro", osKind: "client", seenDaysAgo: 9 },
  { name: "WS18", folder: "Wien/Clients", osName: "Windows 11 Pro", osKind: "client", seenDaysAgo: 1 },
  { name: "WS19", folder: "Wien/Clients", osName: "Windows 10 Pro", osKind: "client", seenDaysAgo: 210 },
  { name: "SRV-GRAZ", folder: "Graz/Server", osName: "Windows Server 2025 Standard", osKind: "server", seenDaysAgo: 4 },
  { name: "nas-graz", folder: "Graz/Server", osName: "Linux", osKind: "other", seenDaysAgo: 5 },
];

/** The demo's Active Directory domain, corp.example, and whatever else is added: every domain has the same computers. */
export function createSimDirectories() {
  let directories: Directory[] = [
    {
      id: "sim-directory-corp",
      name: "corp.example",
      server: "",
      port: 389,
      security: "sealed",
      username: "svc-backup@corp.example",
      searchBase: "",
      certificateSha256: "",
      device: { id: "sim-agent-fs01", name: "FS01", connected: true },
      scannedAt: ago(0.1),
      scanError: null,
      computerCount: COMPUTERS.length,
      agentCount: 2,
      truncated: false,
    },
  ];
  /** Computers the demo pretends to install the agent on. */
  const installs = new Map<string, NonNullable<DirectoryComputer["install"]>>();
  const agentOf = (agents: readonly WindowsAgent[], name: string) => agents.find((a) => a.hostname === name);

  return {
    list: () => [...directories],
    save(id: string | null, input: DirectoryInput, device: NetworkDevice | null): Directory {
      const previous = directories.find((d) => d.id === id);
      const security = input.security ?? previous?.security ?? "sealed";
      const saved: Directory = {
        id: previous?.id ?? `sim-directory-${Date.now()}`,
        name: input.domain ?? previous?.name ?? "",
        server: input.server ?? previous?.server ?? "",
        port: input.port ?? (security === "ldaps" ? 636 : 389),
        security,
        username: input.username ?? previous?.username ?? "",
        searchBase: input.searchBase ?? previous?.searchBase ?? "",
        certificateSha256: input.certificateSha256 ?? previous?.certificateSha256 ?? "",
        device: input.agentId === undefined ? (previous?.device ?? null) : device,
        scannedAt: new Date().toISOString(),
        scanError: null,
        computerCount: COMPUTERS.length,
        agentCount: 2,
        truncated: false,
      };
      directories = previous ? directories.map((d) => (d.id === saved.id ? saved : d)) : [...directories, saved];
      return saved;
    },
    remove(id: string): void {
      directories = directories.filter((d) => d.id !== id);
    },
    rescan(id: string): { ok: true; value: Directory } | { ok: false; message: string; code: string } {
      directories = directories.map((d) => (d.id === id ? { ...d, scannedAt: new Date().toISOString() } : d));
      const found = directories.find((d) => d.id === id);
      return found
        ? { ok: true, value: found }
        : { ok: false, message: "The domain is not in the inventory", code: "directory_not_found" };
    },
    computers(agents: readonly WindowsAgent[], jobs: readonly BackupJob[]): DirectoryComputer[] {
      return COMPUTERS.map(({ seenDaysAgo, ...computer }) => {
        const agent = agentOf(agents, computer.name);
        return {
          id: `sim-computer-${computer.name}`,
          domainController: false,
          description: "",
          ...computer,
          lastLogonAt: ago(seenDaysAgo),
          inactive: seenDaysAgo > 60,
          agent: agent ? { id: agent.id, status: agent.status, agentVersion: agent.agentVersion } : null,
          jobs: agent
            ? jobs
                .filter((job) => job.fileBackup?.agents.some((member) => member.id === agent.id))
                .map((job) => ({ id: job.id, name: job.name }))
            : [],
          install: installs.get(computer.name) ?? null,
        };
      });
    },
    protect(input: ProtectComputersInput, agents: readonly WindowsAgent[]) {
      const names = input.computerIds.map((id) => id.replace("sim-computer-", ""));
      const agentIds = names.flatMap((name) => agentOf(agents, name)?.id ?? []);
      const missing = names.filter((name) => !agentOf(agents, name));
      for (const name of missing) installs.set(name, { state: "installing", message: null, jobId: input.jobId ?? null });
      return { agentIds, installing: missing.length };
    },
  };
}
