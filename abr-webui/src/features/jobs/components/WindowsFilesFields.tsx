// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/* Which machines and web servers a job backs up, and what of them: shared by the
 * file backup form and the machines of a backup job (a group). One list of
 * folders counts for all of them, so a job has either Windows machines or Linux
 * machines and web servers. */
import type React from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { FolderOpen, Search } from "@/lib/icons";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { MachineGlyph } from "@/features/inventory/components/MachineGlyph";
import { useAgents } from "@/features/inventory/components/WindowsAgents";
import { familyOf, type PathFamily } from "@/features/inventory/platforms";
import { cn } from "@/lib/utils";
import type { FileBackupMachine, FileBackupSettings, MachinePlatform, WindowsAgent } from "@/types";
import { WebFolderDialog } from "./WebFolderDialog";

export const FILE_BACKUP_KEEP = { min: 1, max: 3650, default: 14 };
/** Days between the full backups of a job that takes only changes; 0: the first alone is full. */
export const FILE_BACKUP_FULL_EVERY = { min: 0, max: 3650, default: 0 };
/** The first agent that can leave out unchanged files. An older one sends all, and the run is stored as a full. */
const CHANGES_AGENT = [1, 3];

/** What a new job backs up and leaves out until the form says otherwise. A web server's folders are its own: none. */
const DEFAULTS: Record<MachinePlatform, { paths: string; excludes: string }> = {
  windows: { paths: "C:\\Users", excludes: "*.tmp\n~$*\nThumbs.db\nC:\\Users\\*\\AppData\\Local\\Temp" },
  linux: { paths: "/etc\n/home", excludes: "*.tmp\n*.swp\n/home/*/.cache" },
  web: { paths: "", excludes: "*.tmp\n*.swp" },
};
/** A folder on one of the machine's drives, as the server takes it. */
const WINDOWS_PATH = /^[A-Za-z]:\\(?:[^<>:"/\\|?*\x00-\x1f]+\\?)*$/;
/** A folder of a Linux machine or a web server. */
const POSIX_PATH = /^\/[^\x00-\x1f]*$/;
/** From this many machines on, the list has a search field. */
const SEARCH_FROM = 9;

function agentTakesChanges(version: string): boolean {
  const [major = 0, minor = 0] = version.split(".").map((part) => Number.parseInt(part, 10) || 0);
  return major > CHANGES_AGENT[0] || (major === CHANGES_AGENT[0] && minor >= CHANGES_AGENT[1]);
}

/** One per line; empty lines and repeats are dropped. */
function lines(text: string): string[] {
  return [...new Set(text.split(/[\r\n;]+/).map((line) => line.trim()).filter(Boolean))];
}

/** The fields as typed. */
export interface WindowsFilesForm {
  agentIds: string[];
  paths: string;
  excludes: string;
  keep: string;
  fullEveryDays: string;
}

export function windowsFilesForm(
  stored: FileBackupSettings | undefined,
  defaults: { agentIds?: string[]; fullEveryDays?: number } = {},
): WindowsFilesForm {
  return {
    agentIds: stored?.agents.map((agent) => agent.id) ?? defaults.agentIds ?? [],
    paths: stored?.paths.length ? stored.paths.join("\n") : DEFAULTS.windows.paths,
    excludes: stored?.excludes.join("\n") ?? DEFAULTS.windows.excludes,
    keep: String(stored?.keep ?? FILE_BACKUP_KEEP.default),
    fullEveryDays: String(stored?.fullEveryDays ?? defaults.fullEveryDays ?? FILE_BACKUP_FULL_EVERY.default),
  };
}

/** What the job's folders are written for: the chosen machines decide, and without any the folders themselves. */
function usePlatform(form: WindowsFilesForm): MachinePlatform {
  const { data: agents = [] } = useAgents();
  const chosen = agents.filter((agent) => form.agentIds.includes(agent.id)).map((agent) => agent.platform);
  if (chosen.includes("linux")) return "linux";
  if (chosen.includes("web")) return "web";
  return !chosen.length && form.paths.trimStart().startsWith("/") ? "linux" : "windows";
}

/** What the fields say, and what is wrong with them. Folders nobody has changed follow the machines chosen. */
export function useWindowsFiles(
  form: WindowsFilesForm,
  takesChanges: boolean,
  onChange: (patch: Partial<WindowsFilesForm>) => void,
) {
  const { t } = useTranslation("jobs");
  const platform = usePlatform(form);
  // A new form starts with the folders for Windows, also when it opens for another machine
  const before = useRef<MachinePlatform>(form.paths === DEFAULTS.windows.paths ? "windows" : platform);
  useEffect(() => {
    if (before.current === platform) return;
    const old = DEFAULTS[before.current];
    before.current = platform;
    onChange({
      ...(form.paths === old.paths && { paths: DEFAULTS[platform].paths }),
      ...(form.excludes === old.excludes && { excludes: DEFAULTS[platform].excludes }),
    });
  }, [platform, form.paths, form.excludes, onChange]);

  const windows = platform === "windows";
  const paths = lines(form.paths).map((path) => (windows && /^[A-Za-z]:$/.test(path) ? `${path}\\` : path));
  const badPath = paths.find(
    (path) => !(windows ? WINDOWS_PATH : POSIX_PATH).test(path) || path.split(/[\\/]/).includes(".."),
  );
  const badPathText = badPath && t(windows ? "fileBackup.errors.badPath" : "fileBackup.errors.badPosixPath", { path: badPath });
  const keep = Number(form.keep);
  const keepValid = Number.isInteger(keep) && keep >= FILE_BACKUP_KEEP.min && keep <= FILE_BACKUP_KEEP.max;
  const fullEvery = form.fullEveryDays.trim() === "" ? NaN : Number(form.fullEveryDays);
  const fullEveryValid =
    Number.isInteger(fullEvery) && fullEvery >= FILE_BACKUP_FULL_EVERY.min && fullEvery <= FILE_BACKUP_FULL_EVERY.max;
  return {
    platform,
    pathsHint: t(windows ? "fileBackup.form.pathsHint" : "fileBackup.form.posixPathsHint"),
    excludesHint: t(windows ? "fileBackup.form.excludesHint" : "fileBackup.form.posixExcludesHint"),
    paths,
    badPath,
    badPathText,
    excludes: lines(form.excludes),
    keep,
    keepValid,
    // Hidden in full mode, where it changes nothing: whatever it was stays
    fullEveryDays: fullEveryValid ? fullEvery : FILE_BACKUP_FULL_EVERY.default,
    fullEveryValid,
    errors: [
      paths.length === 0 && t("fileBackup.errors.paths"),
      badPathText,
      !keepValid && t("fileBackup.errors.keep", { min: FILE_BACKUP_KEEP.min, max: FILE_BACKUP_KEEP.max }),
      takesChanges && !fullEveryValid && t("fileBackup.errors.fullEvery", { max: FILE_BACKUP_FULL_EVERY.max }),
    ].filter((error): error is string => Boolean(error)),
  };
}

export type WindowsFilesValue = ReturnType<typeof useWindowsFiles>;

/** Says which of the chosen machines store every run as a full, since their agent is too old for changes. */
export function useOldAgentsWarning(agentIds: string[], takesChanges: boolean): string | null {
  const { t } = useTranslation("jobs");
  const { data: agents = [] } = useAgents();
  const old = agents.filter(
    (agent) => agent.platform === "windows" && agentIds.includes(agent.id) && !agentTakesChanges(agent.agentVersion),
  );
  if (!takesChanges || !old.length) return null;
  return old.length === 1
    ? t("backupMode.agentTooOld", { name: old[0].hostname, version: old[0].agentVersion })
    : t("backupMode.agentsTooOld", { names: old.map((agent) => agent.hostname).join(", ") });
}

/** The machines with the backup agent and the web servers, to pick any number of, also none. Windows machines stand
 *  apart from the others: a job that has one kind cannot have the other. */
export function MachinePicker({
  selected,
  onChange,
  stored = [],
}: {
  selected: string[];
  onChange: (agentIds: string[]) => void;
  /** The machines the job has: one gone from the inventory is only named there. */
  stored?: FileBackupMachine[];
}) {
  const { t } = useTranslation("jobs");
  const { data: agents, isLoading } = useAgents();
  const [query, setQuery] = useState("");

  const rows = useMemo(() => {
    const known = new Set((agents ?? []).map((agent) => agent.id));
    const gone = agents ? stored.filter((machine) => !known.has(machine.id)) : [];
    return [
      ...(agents ?? []).map((agent) => ({ id: agent.id, name: agent.hostname, agent: agent as WindowsAgent | null })),
      ...gone.map((machine) => ({ id: machine.id, name: machine.name ?? machine.id, agent: null })),
    ].sort((a, b) => a.name.localeCompare(b.name));
  }, [agents, stored]);
  const q = query.trim().toLowerCase();
  const shown = q ? rows.filter((row) => row.name.toLowerCase().includes(q)) : rows;
  const chosen = new Set(selected);
  const familyIn = (row: (typeof rows)[number]): PathFamily | null => (row.agent ? familyOf(row.agent.platform) : null);
  const taken = rows.find((row) => chosen.has(row.id) && row.agent);
  const takenFamily = taken ? familyIn(taken) : null;
  const groups = (["windows", "posix", null] as const)
    .map((family) => ({ family, rows: shown.filter((row) => familyIn(row) === family) }))
    .filter((group) => group.rows.length > 0);

  if (isLoading) return <p className="text-sm text-muted-foreground">{t("fileBackup.form.loadingMachines")}</p>;
  if (!rows.length) return <p className="text-sm text-muted-foreground">{t("fileBackup.form.noMachine")}</p>;

  const setMany = (ids: string[], on: boolean) => {
    const next = new Set(selected);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    onChange([...next]);
  };

  return (
    <div className="space-y-3" data-testid="machine-picker">
      {rows.length >= SEARCH_FROM && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("machines.search")}
            aria-label={t("machines.search")}
            className="pl-9"
          />
        </div>
      )}
      <div className="max-h-80 overflow-y-auto border border-border">
        {shown.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">{t("machines.noMatch", { query })}</p>
        ) : (
          <>
            {groups.map((group) => {
              const count = group.rows.filter((row) => chosen.has(row.id)).length;
              const other = takenFamily !== null && group.family !== null && group.family !== takenFamily;
              const label = t(
                group.family === "windows"
                  ? "machines.groups.windows"
                  : group.family === "posix"
                    ? "machines.groups.posix"
                    : "objects.noLongerInInventory",
              );
              return (
              <div key={group.family ?? "gone"} role="group" aria-label={label}>
            <label
              className={cn(
                "sticky top-0 z-10 flex items-center gap-2 border-b border-border/50 bg-card px-3 py-1.5",
                other ? "text-muted-foreground" : "cursor-pointer",
              )}
            >
              <Checkbox
                checked={count === group.rows.length ? true : count ? "indeterminate" : false}
                onCheckedChange={() => setMany(group.rows.map((row) => row.id), count !== group.rows.length)}
                disabled={other}
                aria-label={t("machines.selectAllOf", { group: label })}
              />
              <span className="text-xs font-semibold">{label}</span>
              <span className="nums text-[11px] text-muted-foreground">
                {count}/{group.rows.length}
              </span>
              {other && <span className="truncate text-[11px]">{t("machines.otherFamily")}</span>}
            </label>
            {group.rows.map(({ id, name, agent }) => (
              <label
                key={id}
                className={cn(
                  "flex items-center gap-2.5 px-3 py-1.5 transition-colors",
                  other ? "opacity-50" : "cursor-pointer hover:bg-muted/40",
                  chosen.has(id) && "bg-primary/[0.04]",
                )}
              >
                <Checkbox
                  disabled={other}
                  checked={chosen.has(id)}
                  onCheckedChange={(on) => setMany([id], on === true)}
                  aria-label={t("scope.selectVm", { name })}
                />
                <MachineGlyph platform={agent?.platform ?? "windows"} className="h-4 w-4 shrink-0 text-muted-foreground" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm">
                    {name}
                    {agent?.status === "offline" && (
                      <span className="text-xs text-muted-foreground"> · {t("fileBackup.form.offline")}</span>
                    )}
                  </span>
                  <span className={cn("block truncate text-xs", agent ? "text-muted-foreground" : "text-warning-text")}>
                    {agent
                      ? agent.website
                        ? `${agent.website.protocol.toUpperCase()} · ${agent.address}`
                        : agent.osName
                      : t("objects.noLongerInInventory")}
                  </span>
                </span>
                {agent && agent.volumes.length > 0 && (
                  <span className="hidden max-w-[45%] shrink-0 truncate font-mono text-xs text-muted-foreground sm:block">
                    {agent.volumes.map((volume) => volume.mountPoint).join("  ")}
                  </span>
                )}
              </label>
            ))}
              </div>
              );
            })}
          </>
        )}
      </div>
      <p className="flex items-center gap-1.5 bg-muted/30 px-3 py-2 text-sm text-muted-foreground">
        <Badge variant={selected.length ? "default" : "outline"}>{selected.length}</Badge>
        {selected.length ? t("machines.selected", { count: selected.length }) : t("machines.addLater")}
      </p>
    </div>
  );
}

/** A plain multi-line field, styled as the console's inputs. */
function Textarea({ className, ...props }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      spellCheck={false}
      autoComplete="off"
      rows={4}
      {...props}
      className={cn(
        "block w-full resize-y border border-input bg-background/40 px-3 py-2 font-mono text-sm leading-5 transition-colors duration-250",
        "placeholder:text-muted-foreground",
        className,
      )}
    />
  );
}

interface FieldProps {
  form: WindowsFilesForm;
  value: WindowsFilesValue;
  onChange: (patch: Partial<WindowsFilesForm>) => void;
}

const PLACEHOLDER: Record<MachinePlatform, string> = {
  windows: "C:\\Users\nD:\\Data",
  linux: "/etc\n/home",
  web: "/var/www/html",
};

export function PathsField({ form, value, onChange, touched }: FieldProps & { touched: boolean }) {
  const { t } = useTranslation("jobs");
  const { data: agents = [] } = useAgents();
  const [browsing, setBrowsing] = useState(false);
  const webServers = agents.filter((agent) => agent.platform === "web" && form.agentIds.includes(agent.id));
  return (
    <>
      <Textarea
        id="file-job-paths"
        className={cn(touched && (value.paths.length === 0 || value.badPath) && "border-danger")}
        value={form.paths}
        aria-label={t("fileBackup.form.paths")}
        onChange={(e) => onChange({ paths: e.target.value })}
        placeholder={PLACEHOLDER[value.platform]}
      />
      {value.badPathText && <p className="text-xs text-danger">{value.badPathText}</p>}
      {webServers.length > 0 && (
        <Button type="button" variant="outline" size="sm" onClick={() => setBrowsing(true)}>
          <FolderOpen className="h-3.5 w-3.5" />
          {t("fileBackup.form.browseWeb")}
        </Button>
      )}
      <WebFolderDialog
        open={browsing}
        servers={webServers}
        chosen={value.paths}
        onClose={() => setBrowsing(false)}
        onAdd={(path) => onChange({ paths: [...value.paths, path].join("\n") })}
      />
    </>
  );
}

export function ExcludesField({ form, onChange }: Pick<FieldProps, "form" | "onChange">) {
  const { t } = useTranslation("jobs");
  return (
    <Textarea
      id="file-job-excludes"
      value={form.excludes}
      aria-label={t("fileBackup.form.excludes")}
      onChange={(e) => onChange({ excludes: e.target.value })}
    />
  );
}

export function KeepField({ form, value, onChange }: FieldProps) {
  const { t } = useTranslation("jobs");
  return (
    <div className="flex items-center gap-2">
      <Input
        id="file-job-keep"
        type="number"
        inputMode="numeric"
        min={FILE_BACKUP_KEEP.min}
        max={FILE_BACKUP_KEEP.max}
        className={cn("w-28", !value.keepValid && "border-danger")}
        value={form.keep}
        aria-label={t("fileBackup.form.keep")}
        onChange={(e) => onChange({ keep: e.target.value })}
      />
      <span className="text-sm text-muted-foreground">
        {t("fileBackup.form.keepUnit", { count: value.keepValid ? value.keep : 0 })}
      </span>
    </div>
  );
}

export function FullEveryField({ form, value, onChange }: FieldProps) {
  const { t } = useTranslation("jobs");
  return (
    <div className="space-y-1.5">
      <Label htmlFor="file-job-full-every">{t("fileBackup.form.fullEvery")}</Label>
      <div className="flex items-center gap-2">
        <Input
          id="file-job-full-every"
          type="number"
          inputMode="numeric"
          min={FILE_BACKUP_FULL_EVERY.min}
          max={FILE_BACKUP_FULL_EVERY.max}
          className={cn("w-28", !value.fullEveryValid && "border-danger")}
          value={form.fullEveryDays}
          onChange={(e) => onChange({ fullEveryDays: e.target.value })}
        />
        <span className="text-sm text-muted-foreground">
          {t("fileBackup.form.fullEveryUnit", { count: value.fullEveryValid ? value.fullEveryDays : 0 })}
        </span>
      </div>
      <p className="text-xs text-muted-foreground">{t("fileBackup.form.fullEveryHint")}</p>
    </div>
  );
}
