// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/**
 * The inventory source "Active Directory": domains whose computers the
 * appliance lists, itself or through a device in their network (abr-core
 * doc/ActiveDirectory.md).
 *
 * A click on a domain opens its computers. Those chosen go into a file-backup
 * job; where the agent is missing, the appliance installs it first.
 */
import { useDeferredValue, useMemo, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Building2, FileCode, Loader2, Pencil, Plus, RefreshCw, Trash2 } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PasswordInput } from "@/components/ui/password-input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Hint } from "@/components/ui/tooltip";
import { toast } from "@/components/ui/sonner";
import { downloadBlob } from "@/lib/download";
import { qk } from "@/lib/query";
import { cn } from "@/lib/utils";
import { useCan } from "@/store/permissions";
import { useWorldStore } from "@/store/world";
import type { Directory, DirectoryComputer, DirectoryInput } from "@/types";
import { DevicePicker } from "./DevicePicker";

const REFRESH_MS = 60_000;
/** While agents are being installed. */
const INSTALL_REFRESH_MS = 4_000;
/** Rows drawn at once; a domain may have thousands of computers. */
const MAX_ROWS = 300;
const NO_JOB = "none";

type Failure = { message: string; code: string | null; details?: Record<string, unknown> };

/** A refusal of the appliance with its code, for a form that acts on it. */
class Refused extends Error {
  constructor(readonly failure: Failure) {
    super(failure.message);
  }
}

function valueOf<T>(outcome: { ok: true; value: T } | ({ ok: false } & Failure)): T {
  if (!outcome.ok) throw new Refused(outcome);
  return outcome.value;
}

function formatMoment(iso: string, language: string, withTime = true): string {
  const moment = new Date(iso);
  if (Number.isNaN(moment.getTime())) return iso;
  return moment.toLocaleString(language, withTime ? { dateStyle: "medium", timeStyle: "short" } : { dateStyle: "medium" });
}

function useDirectories() {
  const listDirectories = useWorldStore((s) => s.listDirectories);
  const mode = useWorldStore((s) => s.mode);
  const allowed = useCan("inventory.view");
  return useQuery({
    queryKey: [...qk.directories, mode],
    queryFn: async () => valueOf(await listDirectories()),
    enabled: allowed,
    refetchInterval: REFRESH_MS,
  });
}

/** The Inventory page's card for Active Directory domains. */
export function DirectoriesCard() {
  const { t } = useTranslation("inventory");
  const { data: directories = [], isLoading, error } = useDirectories();
  const canCreate = useCan("inventory.create");
  const [form, setForm] = useState<{ directory: Directory | null } | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Directory | null>(null);
  const opened = directories.find((d) => d.id === openId) ?? null;

  return (
    <Card className="h-max">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
        <h2 className="flex min-w-0 items-center gap-2 px-1.5 py-1 text-sm font-semibold text-foreground">
          <Building2 className="h-4 w-4 shrink-0" />
          <span className="truncate">{t("directories.title")}</span>
        </h2>
        {canCreate && (
          <Hint label={t("directories.add")}>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-muted-foreground"
              aria-label={t("directories.add")}
              onClick={() => setForm({ directory: null })}
            >
              <Plus className="h-4 w-4" />
            </Button>
          </Hint>
        )}
      </div>

      <div className="p-2">
        {isLoading ? (
          <p className="flex items-center gap-2 px-2 py-1.5 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            {t("directories.loading")}
          </p>
        ) : error ? (
          <p className="px-2 py-1.5 text-sm text-danger-text">{(error as Error).message}</p>
        ) : directories.length === 0 ? (
          <div className="space-y-2 px-2 py-1.5">
            <p className="text-sm text-muted-foreground">{t("directories.empty")}</p>
            {canCreate && (
              <Button variant="subtle" size="sm" onClick={() => setForm({ directory: null })}>
                <Plus className="h-3.5 w-3.5" />
                {t("directories.add")}
              </Button>
            )}
          </div>
        ) : (
          <ul className="space-y-0.5">
            {directories.map((directory) => (
              <DirectoryRow
                key={directory.id}
                directory={directory}
                onOpen={() => setOpenId(directory.id)}
                onEdit={() => setForm({ directory })}
                onRemove={() => setRemoving(directory)}
              />
            ))}
          </ul>
        )}
      </div>

      {form && (
        <DirectoryFormDialog
          directory={form.directory}
          onClose={() => setForm(null)}
          onAdded={(added) => setOpenId(added.id)}
        />
      )}
      {opened && <DirectoryComputersDialog directory={opened} onClose={() => setOpenId(null)} />}
      <RemoveDirectoryDialog directory={removing} onClose={() => setRemoving(null)} />
    </Card>
  );
}

function DirectoryRow({
  directory,
  onOpen,
  onEdit,
  onRemove,
}: {
  directory: Directory;
  onOpen: () => void;
  onEdit: () => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation("inventory");
  const canEdit = useCan("inventory.edit");
  const canDelete = useCan("inventory.delete");
  const reveal =
    "shrink-0 text-muted-foreground opacity-100 sm:opacity-0 sm:group-hover/directory:opacity-100 sm:focus-visible:opacity-100";
  const failed = directory.scanError && t("directories.scanFailed", { reason: directory.scanError });
  return (
    <li className="group/directory flex items-center gap-1 rounded-sm px-2 py-1.5 hover:bg-muted/60">
      <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left" aria-haspopup="dialog">
        <p className="truncate text-sm text-foreground group-hover/directory:text-primary">{directory.name}</p>
        <p className="text-xs text-muted-foreground">
          {t("directories.summary", { agents: directory.agentCount, total: directory.computerCount })}
          {directory.device && <> · {t("directories.through", { name: directory.device.name })}</>}
        </p>
        {failed && (
          <Hint label={failed}>
            <p className="truncate text-xs text-warning-text">{failed}</p>
          </Hint>
        )}
      </button>
      {canEdit && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={reveal}
          aria-label={t("directories.edit", { name: directory.name })}
          title={t("directories.edit", { name: directory.name })}
          onClick={onEdit}
        >
          <Pencil className="h-3.5 w-3.5" />
        </Button>
      )}
      {canDelete && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={reveal}
          aria-label={t("directories.remove", { name: directory.name })}
          title={t("directories.remove", { name: directory.name })}
          onClick={onRemove}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </Button>
      )}
    </li>
  );
}

/** Adds a domain, or changes one. The appliance signs in and reads the domain before it keeps anything. */
function DirectoryFormDialog({
  directory,
  onClose,
  onAdded,
}: {
  directory: Directory | null;
  onClose: () => void;
  onAdded: (directory: Directory) => void;
}) {
  const { t } = useTranslation("inventory");
  const queryClient = useQueryClient();
  const saveDirectory = useWorldStore((s) => s.saveDirectory);
  const [domain, setDomain] = useState(directory?.name ?? "");
  const [server, setServer] = useState(directory?.server ?? "");
  const [security, setSecurity] = useState<Directory["security"]>(directory?.security ?? "sealed");
  const [username, setUsername] = useState(directory?.username ?? "");
  const [password, setPassword] = useState("");
  const [searchBase, setSearchBase] = useState(directory?.searchBase ?? "");
  const [agentId, setAgentId] = useState(directory?.device?.id ?? "");

  const save = useMutation({
    mutationFn: async (certificateSha256: string | undefined) => {
      const input: DirectoryInput = {
        domain: domain.trim(),
        server: server.trim(),
        security,
        username: username.trim(),
        searchBase: searchBase.trim(),
        agentId,
        certificateSha256,
      };
      // A port other than the usual one, set through the API, stays while the kind of connection does
      if (!directory || directory.security !== security) input.port = security === "ldaps" ? 636 : 389;
      if (password) input.password = password;
      return valueOf(await saveDirectory(directory?.id ?? null, input));
    },
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: qk.directories });
      toast.success(
        directory
          ? t("directories.saved", { name: saved.name })
          : t("directories.added", { name: saved.name, count: saved.computerCount }),
      );
      onClose();
      if (!directory) onAdded(saved);
    },
  });
  const failure = save.error instanceof Refused ? save.error.failure : null;
  const offered = failure?.code === "directory_certificate_untrusted" ? failure.details?.certificate_sha256 : null;
  const fingerprint = typeof offered === "string" && offered ? offered : null;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate(undefined);
  };
  // What was refused belongs to the settings it was refused for
  const changed =
    <T,>(set: (value: T) => void) =>
    (value: T) => {
      if (save.isError) save.reset();
      set(value);
    };
  const ready = domain.trim() && username.trim() && (password || directory);

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {directory ? t("directories.edit", { name: directory.name }) : t("directories.addTitle")}
          </DialogTitle>
          <DialogDescription>{t("directories.addText")}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="directory-domain">{t("directories.domain")}</Label>
            <Input
              id="directory-domain"
              value={domain}
              onChange={(e) => changed(setDomain)(e.target.value)}
              placeholder="corp.example"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <DevicePicker
            id="directory-device"
            value={agentId}
            onChange={changed(setAgentId)}
            saved={directory?.device}
            hint={t("directories.reachedDirect")}
            hintChosen={(name) => t("directories.reachedThrough", { name })}
          />
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="directory-username">{t("directories.username")}</Label>
              <Input
                id="directory-username"
                value={username}
                onChange={(e) => changed(setUsername)(e.target.value)}
                placeholder="backup@corp.example"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="directory-password">{t("directories.password")}</Label>
              <PasswordInput
                id="directory-password"
                value={password}
                onChange={(e) => changed(setPassword)(e.target.value)}
                placeholder={directory ? t("directories.passwordKeep") : undefined}
                autoComplete="new-password"
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="directory-server">{t("directories.server")}</Label>
            <Input
              id="directory-server"
              value={server}
              onChange={(e) => changed(setServer)(e.target.value)}
              placeholder="dc01.corp.example"
              autoComplete="off"
              spellCheck={false}
            />
            <p className="text-[11px] leading-relaxed text-muted-foreground">{t("directories.serverHint")}</p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="directory-security">{t("directories.security")}</Label>
              <Select value={security} onValueChange={(v) => changed(setSecurity)(v === "ldaps" ? "ldaps" : "sealed")}>
                <SelectTrigger id="directory-security">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="sealed">{t("directories.sealed")}</SelectItem>
                  <SelectItem value="ldaps">{t("directories.ldaps")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="directory-base">{t("directories.searchBase")}</Label>
              <Input
                id="directory-base"
                value={searchBase}
                onChange={(e) => changed(setSearchBase)(e.target.value)}
                placeholder="OU=Wien,DC=corp,DC=example"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          </div>

          {fingerprint ? (
            <div className="space-y-2 border border-warning/40 bg-warning/10 p-3 text-sm" role="alert">
              <p>{t("directories.certificate")}</p>
              <code className="block break-all font-mono text-xs leading-5">{fingerprint}</code>
              <Button type="button" size="sm" onClick={() => save.mutate(fingerprint)} disabled={save.isPending}>
                {t("directories.trust")}
              </Button>
            </div>
          ) : (
            save.error && (
              <p className="text-sm text-danger-text" role="alert">
                {(save.error as Error).message}
              </p>
            )
          )}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>
              {t("common:actions.cancel")}
            </Button>
            <Button type="submit" disabled={!ready || save.isPending}>
              {save.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
              {directory ? t("directories.save") : t("directories.connect")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

const FILTERS = ["filterAll", "filterServer", "filterClient", "filterUnprotected"] as const;
type Filter = (typeof FILTERS)[number];

const underWay = (computer: DirectoryComputer) =>
  computer.install !== null && computer.install.state !== "failed" && !computer.agent;
/** Windows machines can be backed up; one whose agent is being installed is on its way. */
const selectable = (computer: DirectoryComputer) =>
  (computer.agent !== null || computer.osKind !== "other") && !underWay(computer);

function passes(computer: DirectoryComputer, filter: Filter, words: string[]): boolean {
  if (filter === "filterServer" && computer.osKind !== "server") return false;
  if (filter === "filterClient" && computer.osKind !== "client") return false;
  if (filter === "filterUnprotected" && (computer.jobs.length > 0 || computer.osKind === "other")) return false;
  const text = `${computer.name} ${computer.folder} ${computer.osName} ${computer.description}`.toLowerCase();
  return words.every((word) => text.includes(word));
}

/** The computers of a domain, and taking those chosen into the backup. */
function DirectoryComputersDialog({ directory, onClose }: { directory: Directory; onClose: () => void }) {
  const { t, i18n } = useTranslation("inventory");
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const listComputers = useWorldStore((s) => s.listDirectoryComputers);
  const rescanDirectory = useWorldStore((s) => s.rescanDirectory);
  const protectComputers = useWorldStore((s) => s.protectDirectoryComputers);
  const downloadScript = useWorldStore((s) => s.downloadAgentStartupScript);
  const mode = useWorldStore((s) => s.mode);
  const allJobs = useWorldStore((s) => s.jobs);
  const jobs = useMemo(() => allJobs.filter((job) => job.type === "file-backup"), [allJobs]);
  const canProtect = useCan("inventory.create");
  const canRescan = useCan("inventory.rescan");
  const canEditJobs = useCan("job.edit");
  const canCreateJob = useCan("job.create");

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<Filter>("filterAll");
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [jobChoice, setJobChoice] = useState<string | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const { data: computers = [], isLoading, error } = useQuery({
    queryKey: [...qk.directoryComputers(directory.id), mode],
    queryFn: async () => valueOf(await listComputers(directory.id)),
    refetchInterval: (query) => (query.state.data?.some(underWay) ? INSTALL_REFRESH_MS : REFRESH_MS),
  });

  const needle = useDeferredValue(search);
  const shown = useMemo(() => {
    const words = needle.toLowerCase().split(/\s+/).filter(Boolean);
    return computers.filter((computer) => passes(computer, filter, words));
  }, [computers, filter, needle]);
  const shownSelectable = shown.filter(selectable);
  const selected = computers.filter((computer) => chosen.has(computer.id) && selectable(computer));
  const withoutAgent = selected.filter((computer) => !computer.agent).length;
  const allShown = shownSelectable.length > 0 && shownSelectable.every((computer) => chosen.has(computer.id));
  const someShown = shownSelectable.some((computer) => chosen.has(computer.id));

  // The only job is the likely one; with several, the choice is the person's
  const jobId = !canEditJobs ? NO_JOB : (jobChoice ?? (jobs.length === 1 ? jobs[0].id : NO_JOB));
  const withJob = jobId !== NO_JOB;

  const toggle = (ids: string[], on: boolean) => {
    const next = new Set(chosen);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setChosen(next);
  };

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: qk.directories });
    void queryClient.invalidateQueries({ queryKey: qk.agents });
  };
  const rescan = useMutation({
    mutationFn: async () => valueOf(await rescanDirectory(directory.id)),
    onSettled: refresh,
    onError: (err) => toast.error(t("directories.failed"), { description: (err as Error).message }),
  });
  const protect = useMutation({
    mutationFn: async () =>
      valueOf(
        await protectComputers(directory.id, {
          computerIds: selected.map((computer) => computer.id),
          jobId: withJob ? jobId : undefined,
          ...(withoutAgent > 0 ? { username: username.trim(), password } : {}),
        }),
      ),
    onSuccess: ({ addedToJob, installing }) => {
      const done = [
        addedToJob > 0 && t("directories.doneAdded", { count: addedToJob }),
        installing > 0 && t("directories.doneInstalling", { count: installing }),
      ].filter(Boolean);
      toast.success(done.join(". ") || t("directories.doneAlready"));
      setChosen(new Set());
      setPassword("");
    },
    onSettled: refresh,
  });
  const script = useMutation({
    mutationFn: async () => valueOf(await downloadScript()),
    onSuccess: ({ filename, blob }) => downloadBlob(filename, blob),
    onError: (err) => toast.error(t("directories.failed"), { description: (err as Error).message }),
  });

  const ready =
    selected.length > 0 && (withoutAgent > 0 ? Boolean(username.trim() && password) : withJob) && !protect.isPending;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (ready) protect.mutate();
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-4xl">
        <DialogHeader>
          <DialogTitle>{t("directories.computersOf", { name: directory.name })}</DialogTitle>
          <DialogDescription>{t("directories.computersText")}</DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("directories.search")}
            aria-label={t("directories.search")}
            className="min-w-48 flex-1"
          />
          <Select value={filter} onValueChange={(v) => setFilter(v as Filter)}>
            <SelectTrigger className="w-44" aria-label={t("directories.filterAll")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {FILTERS.map((name) => (
                <SelectItem key={name} value={name}>
                  {t(`directories.${name}`)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {canRescan && (
            <Button variant="outline" onClick={() => rescan.mutate()} disabled={rescan.isPending}>
              <RefreshCw className={cn("h-4 w-4", rescan.isPending && "animate-spin")} />
              {t("directories.rescan")}
            </Button>
          )}
        </div>

        {directory.scanError && (
          <p className="text-sm text-warning-text">{t("directories.scanFailed", { reason: directory.scanError })}</p>
        )}
        {directory.truncated && <p className="text-sm text-warning-text">{t("directories.truncated")}</p>}

        <div className="max-h-[42dvh] min-h-32 overflow-auto border border-border">
          {isLoading ? (
            <p className="flex items-center gap-2 p-3 text-sm text-muted-foreground">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              {t("common:generic.loading")}
            </p>
          ) : error ? (
            <p className="p-3 text-sm text-danger-text">{(error as Error).message}</p>
          ) : shown.length === 0 ? (
            <p className="p-3 text-sm text-muted-foreground">{t("directories.none")}</p>
          ) : (
            <table className="w-full text-sm">
              <thead className="sticky top-0 z-10 bg-card text-left text-xs text-muted-foreground">
                <tr className="border-b border-border">
                  <th className="w-10 px-3 py-2">
                    {canProtect && (
                      <Checkbox
                        checked={allShown ? true : someShown ? "indeterminate" : false}
                        onCheckedChange={(on) => toggle(shownSelectable.map((computer) => computer.id), on === true)}
                        disabled={shownSelectable.length === 0}
                        aria-label={t("directories.selectAll")}
                      />
                    )}
                  </th>
                  <th className="px-2 py-2 font-medium">{t("directories.colComputer")}</th>
                  <th className="px-2 py-2 font-medium">{t("directories.colAgent")}</th>
                  <th className="px-2 py-2 font-medium">{t("directories.colJob")}</th>
                </tr>
              </thead>
              <tbody>
                {shown.slice(0, MAX_ROWS).map((computer) => (
                  <ComputerRow
                    key={computer.id}
                    computer={computer}
                    checked={chosen.has(computer.id) && selectable(computer)}
                    onCheck={canProtect ? (on) => toggle([computer.id], on) : undefined}
                  />
                ))}
              </tbody>
            </table>
          )}
          {shown.length > MAX_ROWS && (
            <p className="p-3 text-xs text-muted-foreground">
              {t("directories.more", { count: shown.length - MAX_ROWS })}
            </p>
          )}
        </div>

        <form onSubmit={submit} className="space-y-4">
          {canProtect && selected.length > 0 && (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="directory-job">{t("directories.job")}</Label>
                {canEditJobs && jobs.length === 0 ? (
                  <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
                    <span>{t("directories.noJobsYet")}</span>
                    {canCreateJob && (
                      <Button type="button" variant="subtle" size="sm" onClick={() => navigate("/jobs/new/file-backup")}>
                        {t("directories.createJob")}
                      </Button>
                    )}
                  </div>
                ) : (
                  <Select value={jobId} onValueChange={setJobChoice} disabled={!canEditJobs}>
                    <SelectTrigger id="directory-job">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={NO_JOB}>{t("directories.noJob")}</SelectItem>
                      {jobs.map((job) => (
                        <SelectItem key={job.id} value={job.id}>
                          {job.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>
              {withoutAgent > 0 && (
                <div className="space-y-2">
                  <p className="text-sm">{t("directories.installFor", { count: withoutAgent })}</p>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="directory-admin">{t("directories.adminUser")}</Label>
                      <Input
                        id="directory-admin"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder={`admin@${directory.name}`}
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="directory-admin-password">{t("directories.password")}</Label>
                      <PasswordInput
                        id="directory-admin-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="new-password"
                      />
                    </div>
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">{t("directories.winrm")}</p>
                </div>
              )}
              {protect.error && (
                <p className="text-sm text-danger-text" role="alert">
                  {(protect.error as Error).message}
                </p>
              )}
            </>
          )}

          <div className="flex flex-wrap items-center gap-2">
            {canProtect && (
              <Hint label={t("directories.scriptHint")}>
                <Button type="button" variant="outline" onClick={() => script.mutate()} disabled={script.isPending}>
                  {script.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileCode className="h-4 w-4" />}
                  {t("directories.script")}
                </Button>
              </Hint>
            )}
            <span className="ml-auto text-xs text-muted-foreground">
              {selected.length > 0
                ? t("directories.selected", { count: selected.length })
                : directory.scannedAt &&
                  t("directories.scannedAt", { date: formatMoment(directory.scannedAt, i18n.language) })}
            </span>
            {canProtect && (
              <Button type="submit" disabled={!ready}>
                {protect.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
                {withJob || withoutAgent === 0 ? t("directories.protect") : t("directories.installOnly")}
              </Button>
            )}
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ComputerRow({
  computer,
  checked,
  onCheck,
}: {
  computer: DirectoryComputer;
  checked: boolean;
  onCheck?: (on: boolean) => void;
}) {
  const { t, i18n } = useTranslation("inventory");
  const { agent, install } = computer;
  return (
    <tr className="border-b border-border/60 align-top last:border-b-0 hover:bg-muted/40">
      <td className="px-3 py-2.5">
        {onCheck && (
          <Checkbox
            checked={checked}
            onCheckedChange={(on) => onCheck(on === true)}
            disabled={!selectable(computer)}
            aria-label={t("directories.select", { name: computer.name })}
          />
        )}
      </td>
      <td className="px-2 py-2">
        <p className="text-foreground">
          {computer.name}
          {computer.domainController && (
            <span className="ml-2 text-xs text-muted-foreground">{t("directories.dc")}</span>
          )}
        </p>
        <p className="text-xs text-muted-foreground">
          {[computer.osName, computer.folder, computer.description].filter(Boolean).join(" · ")}
        </p>
        {computer.inactive && computer.lastLogonAt && (
          <p className="text-xs text-warning-text">
            {t("directories.inactive", { date: formatMoment(computer.lastLogonAt, i18n.language, false) })}
          </p>
        )}
      </td>
      <td className="max-w-64 px-2 py-2 text-xs">
        {agent ? (
          <span className="inline-flex items-center gap-1.5 text-foreground">
            <span
              className={cn(
                "h-2 w-2 shrink-0 rounded-full",
                agent.status === "online" ? "bg-online" : "bg-muted-foreground/50",
              )}
            />
            {agent.status === "online" ? t("directories.agentOnline") : t("directories.agentOffline")}
          </span>
        ) : install ? (
          <>
            <span
              className={cn(
                "inline-flex items-center gap-1.5",
                install.state === "failed" ? "text-danger-text" : "text-foreground",
              )}
            >
              {install.state !== "failed" && <Loader2 className="h-3 w-3 animate-spin" />}
              {t(`directories.state_${install.state}`)}
            </span>
            {install.message && <p className="break-words text-muted-foreground">{install.message}</p>}
          </>
        ) : (
          <span className="text-muted-foreground">
            {computer.osKind === "other" ? t("directories.notWindows") : t("directories.agentNone")}
          </span>
        )}
      </td>
      <td className="px-2 py-2 text-xs text-foreground">{computer.jobs.map((job) => job.name).join(", ") || "–"}</td>
    </tr>
  );
}

function RemoveDirectoryDialog({ directory, onClose }: { directory: Directory | null; onClose: () => void }) {
  const { t } = useTranslation("inventory");
  const deleteDirectory = useWorldStore((s) => s.deleteDirectory);
  const queryClient = useQueryClient();
  const remove = useMutation({
    mutationFn: async (id: string) => valueOf(await deleteDirectory(id)),
    onSuccess: () => {
      toast.success(t("directories.removed", { name: directory?.name ?? "" }));
      void queryClient.invalidateQueries({ queryKey: qk.directories });
      onClose();
    },
    onError: (err) => toast.error(t("directories.failed"), { description: (err as Error).message }),
  });
  return (
    <Dialog open={directory !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-md" lightDismiss>
        <DialogHeader>
          <DialogTitle>{t("directories.removeTitle", { name: directory?.name ?? "" })}</DialogTitle>
          <DialogDescription>{t("directories.removeText")}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={remove.isPending}>
            {t("common:actions.cancel")}
          </Button>
          <Button
            variant="destructive"
            onClick={() => directory && remove.mutate(directory.id)}
            disabled={remove.isPending}
          >
            {remove.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
            {t("directories.removeConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
