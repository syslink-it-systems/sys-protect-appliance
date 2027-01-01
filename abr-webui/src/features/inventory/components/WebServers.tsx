// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/**
 * The inventory source "Web server": the files of a website, which the
 * appliance fetches itself over SFTP, FTPS or FTP (abr-core doc/WebServers.md).
 *
 * The appliance signs in before it keeps anything. An SSH host key, or a
 * certificate no public authority vouches for, is shown for comparison first
 * and accepted only once it is confirmed here.
 */
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, DatabaseBackup, Globe, Loader2, Pencil, RefreshCw, Trash2 } from "@/lib/icons";
import { Button } from "@/components/ui/button";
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
import { qk } from "@/lib/query";
import { cn } from "@/lib/utils";
import { useCan } from "@/store/permissions";
import { useWorldStore } from "@/store/world";
import type { WebsiteInput, WebsiteProtocol, WindowsAgent } from "@/types";
import { protocolLabel } from "../platforms";
import { SourceCard } from "./SourceCard";
import { RemoveAgentDialog, useMachines } from "./WindowsAgents";

const DEFAULT_PORT: Record<WebsiteProtocol, number> = { sftp: 22, ftps: 21, ftp: 21 };
const PROTOCOLS: WebsiteProtocol[] = ["sftp", "ftps", "ftp"];
/** The refusals that name an identity to confirm: a server not seen before, and one that shows another than it did. */
const IDENTITY_CODES = ["website_unknown_identity", "website_wrong_identity"];

/** The Inventory page's card for web servers. */
export function WebServersCard() {
  const { t } = useTranslation("inventory");
  const { machines, isLoading, error } = useMachines("web");
  const canAdd = useCan("inventory.create");
  const canDelete = useCan("inventory.delete");
  const [editing, setEditing] = useState<WindowsAgent | "new" | null>(null);
  const [removing, setRemoving] = useState<WindowsAgent | null>(null);
  return (
    <SourceCard
      icon={Globe}
      title={t("webServers.title")}
      machines={machines}
      isLoading={isLoading}
      error={error}
      empty={t("webServers.empty")}
      addLabel={t("webServers.add")}
      onAdd={canAdd ? () => setEditing("new") : undefined}
    >
      {machines.map((server) => (
        <WebServerRow
          key={server.id}
          server={server}
          onEdit={() => setEditing(server)}
          onRemove={canDelete ? () => setRemoving(server) : undefined}
        />
      ))}
      <WebServerDialog
        open={editing !== null}
        server={editing === "new" ? null : editing}
        onClose={() => setEditing(null)}
      />
      <RemoveAgentDialog agent={removing} onClose={() => setRemoving(null)} />
    </SourceCard>
  );
}

function WebServerRow({ server, onEdit, onRemove }: { server: WindowsAgent; onEdit: () => void; onRemove?: () => void }) {
  const { t } = useTranslation("inventory");
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const checkWebsite = useWorldStore((s) => s.checkWebsite);
  const canCreateJob = useCan("job.create");
  const canEdit = useCan("inventory.edit");
  const canTest = useCan("inventory.test");
  const site = server.website;
  const reached = server.status === "online";
  const check = useMutation({
    mutationFn: async () => {
      const outcome = await checkWebsite(server.id);
      if (!outcome.ok) throw new Error(outcome.message);
    },
    onSuccess: () => toast.success(t("webServers.checked", { name: server.hostname })),
    onError: (err) => toast.error(t("webServers.checkFailed", { name: server.hostname }), { description: (err as Error).message }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: qk.agents }),
  });
  const reveal =
    "shrink-0 text-muted-foreground opacity-100 sm:opacity-0 sm:group-hover/agent:opacity-100 sm:focus-visible:opacity-100";
  const state = t(reached ? "webServers.reached" : "webServers.notReached");
  return (
    <li className="group/agent flex items-center gap-1 rounded-sm px-2 py-1.5 hover:bg-muted/60">
      <Hint label={state}>
        <span
          className={cn("mr-1 h-2 w-2 shrink-0 rounded-full", reached ? "bg-online" : "bg-danger")}
          aria-label={state}
          role="img"
        />
      </Hint>
      <div className="min-w-0 flex-1">
        <Hint label={site ? `${site.username}@${site.host}:${site.port ?? ""}` : server.address}>
          <p className="truncate text-sm text-foreground">{server.hostname}</p>
        </Hint>
        <p className="truncate text-xs text-muted-foreground">
          {[site && protocolLabel(site.protocol), server.address].filter(Boolean).join(" · ")}
        </p>
        {site?.message && (
          <Hint label={site.message}>
            <p className="truncate text-xs text-danger-text">{site.message}</p>
          </Hint>
        )}
      </div>
      {canCreateJob && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={reveal}
          aria-label={t("windowsAgents.backUp", { name: server.hostname })}
          title={t("windowsAgents.backUp", { name: server.hostname })}
          onClick={() => navigate(`/jobs/new/file-backup?agent=${encodeURIComponent(server.id)}`)}
        >
          <DatabaseBackup className="h-3.5 w-3.5" />
        </Button>
      )}
      {canTest && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={cn(reveal, check.isPending && "sm:opacity-100")}
          aria-label={t("webServers.check", { name: server.hostname })}
          title={t("webServers.check", { name: server.hostname })}
          onClick={() => check.mutate()}
          disabled={check.isPending}
        >
          <RefreshCw className={cn("h-3.5 w-3.5", check.isPending && "animate-spin")} />
        </Button>
      )}
      {canEdit && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={reveal}
          aria-label={t("webServers.edit", { name: server.hostname })}
          title={t("webServers.edit", { name: server.hostname })}
          onClick={onEdit}
        >
          <Pencil className="h-3.5 w-3.5" />
        </Button>
      )}
      {onRemove && (
        <Button
          variant="ghost"
          size="icon-sm"
          className={reveal}
          aria-label={t("windowsAgents.remove", { name: server.hostname })}
          title={t("windowsAgents.remove", { name: server.hostname })}
          onClick={onRemove}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </Button>
      )}
    </li>
  );
}

/** Adds a web server, or changes one. */
export function WebServerDialog({
  open,
  server,
  onClose,
}: {
  open: boolean;
  server: WindowsAgent | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-lg overflow-y-auto">
        <WebServerForm key={server?.id ?? "new"} server={server} onClose={onClose} />
      </DialogContent>
    </Dialog>
  );
}

function WebServerForm({ server, onClose }: { server: WindowsAgent | null; onClose: () => void }) {
  const { t } = useTranslation("inventory");
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const saveWebsite = useWorldStore((s) => s.saveWebsite);
  const canCreateJob = useCan("job.create");
  const known = server?.website ?? null;
  const [name, setName] = useState(server?.hostname ?? "");
  const [protocol, setProtocol] = useState<WebsiteProtocol>(known?.protocol ?? "sftp");
  const [host, setHost] = useState(known?.host ?? "");
  const [port, setPort] = useState(String(known?.port ?? DEFAULT_PORT.sftp));
  const [username, setUsername] = useState(known?.username ?? "");
  const [secret, setSecret] = useState<"password" | "key">(known?.usesKey ? "key" : "password");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  /** The identity the server showed and nobody has confirmed yet. */
  const [asked, setAsked] = useState<{ fingerprint: string; changed: boolean } | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const portNumber = Number(port);
  const portOk = Number.isInteger(portNumber) && portNumber >= 1 && portNumber <= 65535;
  const usesKey = protocol === "sftp" && secret === "key";
  // The stored password goes only where it was meant for: the appliance asks for it again otherwise
  const samePlace =
    known !== null &&
    known.protocol === protocol &&
    known.host === host.trim() &&
    known.port === portNumber &&
    known.username === username.trim();
  const secretKept = samePlace && known.usesKey === usesKey;
  const secretGiven = usesKey ? privateKey.trim() !== "" : password !== "";
  const ready = host.trim() !== "" && username.trim() !== "" && portOk && (secretGiven || secretKept);

  /** What was confirmed holds for the address it was shown for: another account there is the same server. */
  const edit = (change: () => void, elsewhere = false) => {
    change();
    setFailure(null);
    if (elsewhere) setAsked(null);
  };
  const chooseProtocol = (next: WebsiteProtocol) =>
    edit(() => {
      if (port === "" || portNumber === DEFAULT_PORT[protocol]) setPort(String(DEFAULT_PORT[next]));
      setProtocol(next);
    }, true);

  const save = useMutation({
    mutationFn: async ({ fingerprint }: { fingerprint?: string }) => {
      const input: WebsiteInput = {
        name: name.trim(),
        protocol,
        host: host.trim(),
        port: portNumber,
        username: username.trim(),
        ...(usesKey ? { privateKey: privateKey.trim() || undefined } : { password: password || undefined }),
        fingerprint,
      };
      return saveWebsite(server?.id ?? null, input);
    },
    onSuccess: (outcome) => {
      if (!outcome.ok) {
        const shown = outcome.details?.fingerprint;
        if (outcome.code && IDENTITY_CODES.includes(outcome.code) && typeof shown === "string" && shown) {
          setAsked({ fingerprint: shown, changed: outcome.code === "website_wrong_identity" });
          setFailure(null);
        } else {
          setFailure(outcome.message);
        }
        return;
      }
      const saved = outcome.value;
      void queryClient.invalidateQueries({ queryKey: qk.agents });
      toast.success(
        t(server ? "webServers.saved" : "webServers.added", { name: saved.hostname }),
        !server && canCreateJob
          ? {
              action: {
                label: t("webServers.backUpNow"),
                onClick: () => navigate(`/jobs/new/file-backup?agent=${encodeURIComponent(saved.id)}`),
              },
            }
          : undefined,
      );
      onClose();
    },
    onError: (err) => setFailure((err as Error).message),
  });

  return (
    <form
      className="contents"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready && !save.isPending) save.mutate({ fingerprint: asked?.fingerprint });
      }}
    >
      <DialogHeader>
        <DialogTitle>{server ? t("webServers.edit", { name: server.hostname }) : t("webServers.add")}</DialogTitle>
        <DialogDescription>{t("webServers.dialogDescription")}</DialogDescription>
      </DialogHeader>

      <div className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="web-name">{t("webServers.name")}</Label>
          <Input
            id="web-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={host.trim() || t("webServers.namePlaceholder")}
            maxLength={120}
            autoComplete="off"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="web-protocol">{t("webServers.protocol")}</Label>
          <Select value={protocol} onValueChange={(value) => chooseProtocol(value as WebsiteProtocol)}>
            <SelectTrigger id="web-protocol">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PROTOCOLS.map((value) => (
                <SelectItem key={value} value={value}>
                  {t(`webServers.protocols.${value}`)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className={cn("text-xs", protocol === "ftp" ? "text-warning-text" : "text-muted-foreground")}>
            {t(`webServers.protocolHints.${protocol}`)}
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_7rem]">
          <div className="space-y-1.5">
            <Label htmlFor="web-host">{t("webServers.host")}</Label>
            <Input
              id="web-host"
              value={host}
              onChange={(e) => edit(() => setHost(e.target.value), true)}
              placeholder="ftp.example.com"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="web-port">{t("addEnvironment.portLabel")}</Label>
            <Input
              id="web-port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => edit(() => setPort(e.target.value), true)}
              aria-invalid={!portOk}
              className={cn(!portOk && "border-danger")}
            />
          </div>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="web-user">{t("addEnvironment.usernameLabel")}</Label>
            <Input
              id="web-user"
              value={username}
              onChange={(e) => edit(() => setUsername(e.target.value))}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          {!usesKey && (
            <div className="space-y-1.5">
              <Label htmlFor="web-password">{t("addEnvironment.passwordLabel")}</Label>
              <PasswordInput
                id="web-password"
                value={password}
                onChange={(e) => edit(() => setPassword(e.target.value))}
                placeholder={secretKept ? t("webServers.unchanged") : "••••••••"}
                autoComplete="new-password"
              />
            </div>
          )}
        </div>
        {usesKey && (
          <div className="space-y-1.5">
            <Label htmlFor="web-key">{t("webServers.key")}</Label>
            <textarea
              id="web-key"
              rows={5}
              value={privateKey}
              onChange={(e) => edit(() => setPrivateKey(e.target.value))}
              placeholder={secretKept ? t("webServers.unchanged") : "-----BEGIN OPENSSH PRIVATE KEY-----"}
              autoComplete="off"
              spellCheck={false}
              className="block w-full resize-y border border-input bg-background/40 px-3 py-2 font-mono text-xs leading-5 placeholder:text-muted-foreground"
            />
            <p className="text-xs text-muted-foreground">{t("webServers.keyHint")}</p>
          </div>
        )}
        {protocol === "sftp" && (
          <button
            type="button"
            className="text-xs text-primary hover:underline"
            onClick={() => edit(() => setSecret(usesKey ? "password" : "key"))}
          >
            {t(usesKey ? "webServers.usePassword" : "webServers.useKey")}
          </button>
        )}

        {asked && (
          <div className="space-y-2 border border-warning/40 bg-warning/[0.06] px-3 py-2 text-sm" role="alert" data-testid="web-fingerprint">
            <p className="font-medium">{t(asked.changed ? "webServers.identityChanged" : "webServers.identityUnknown")}</p>
            <p className="break-all font-mono text-xs">{asked.fingerprint}</p>
            <p className="text-xs text-muted-foreground">
              {t(
                asked.changed
                  ? "webServers.identityChangedText"
                  : protocol === "sftp"
                    ? "webServers.identityTextSsh"
                    : "webServers.identityTextTls",
              )}
            </p>
          </div>
        )}
        {failure && (
          <div
            className="flex items-start gap-2 border border-danger/30 bg-danger-subtle px-3 py-2 text-sm text-danger-text"
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="min-w-0 break-words">{failure}</span>
          </div>
        )}
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
        <Button type="submit" disabled={!ready || save.isPending}>
          {save.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          {t(asked ? "webServers.trust" : "webServers.connect")}
        </Button>
      </DialogFooter>
    </form>
  );
}
