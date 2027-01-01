// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronRight, Folder, Loader2, Network, Plus, Server } from "@/lib/icons";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { useWorldStore } from "@/store/world";
import type { NetworkEntry } from "@/types";
import { parentPlace, placeParts } from "./share";

const ENTRY_ICON = { server: Server, share: Network, folder: Folder };

export interface ChosenPlace {
  path: string;
  username: string;
  password: string;
}

/** Runs an action on Enter and keeps the key from sending the form around the dialog. */
function onEnter(action: () => void) {
  return (event: React.KeyboardEvent) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    action();
  };
}

/**
 * Looks around in a device's network for the folder a repository goes to: file
 * servers, their shares, the folders in these. A file server that asks for an
 * account gets the one of the form, or one typed here, which goes back into
 * the form with the folder. A file server the device does not find by itself is
 * opened by its name or address.
 */
export function NetworkBrowseDialog({
  open,
  onOpenChange,
  device,
  start,
  onChoose,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  device: { id: string; name: string };
  /** Where to begin, and the account to begin with. */
  start: ChosenPlace;
  onChoose: (place: ChosenPlace) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg" data-testid="network-browse">
        {open && (
          <Browser
            device={device}
            start={start}
            onCancel={() => onOpenChange(false)}
            onChoose={(place) => {
              onChoose(place);
              onOpenChange(false);
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

function Browser({
  device,
  start,
  onChoose,
  onCancel,
}: {
  device: { id: string; name: string };
  start: ChosenPlace;
  onChoose: (place: ChosenPlace) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation("repositories");
  const browse = useWorldStore((s) => s.browseAgentNetwork);
  const createFolder = useWorldStore((s) => s.createAgentNetworkFolder);
  const [path, setPath] = useState("");
  const [address, setAddress] = useState(start.path);
  const [entries, setEntries] = useState<NetworkEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<{ message: string; signIn: boolean } | null>(null);
  const [username, setUsername] = useState(start.username);
  const [password, setPassword] = useState(start.password);
  const [newFolder, setNewFolder] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  // Only the answer to the last question counts: a NAS that wakes up its
  // disks answers after the operator has gone on.
  const asked = useRef(0);

  const go = useCallback(
    async (to: string, account: { username: string; password: string }) => {
      const mine = ++asked.current;
      setPath(to);
      setAddress(to);
      setEntries([]);
      setProblem(null);
      setNewFolder(null);
      setLoading(true);
      const outcome = await browse(device.id, { path: to, ...account });
      if (asked.current !== mine) return;
      setLoading(false);
      if (outcome.ok) setEntries(outcome.value);
      else setProblem({ message: outcome.message, signIn: outcome.code === "network_sign_in_refused" });
    },
    [browse, device.id],
  );

  const begin = useRef(start);
  useEffect(() => {
    void go(begin.current.path, { username: begin.current.username, password: begin.current.password });
    return () => {
      asked.current += 1;
    };
  }, [go]);

  const account = { username: username.trim(), password };
  const parts = placeParts(path);
  const inShare = parts.length >= 2;
  const typed = address.trim();
  const openTyped = () => {
    if (!typed) {
      void go("", account);
      return;
    }
    // Also a bare name or address, such as 192.168.2.10
    void go(`\\\\${placeParts(typed).join("\\")}`, account);
  };

  async function makeFolder() {
    const name = newFolder?.trim();
    if (!name || creating) return;
    setCreating(true);
    const target = `${path}\\${name}`;
    const outcome = await createFolder(device.id, { path: target, ...account });
    setCreating(false);
    if (outcome.ok) void go(target, account);
    else setProblem({ message: outcome.message, signIn: false });
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{t("browse.title", { name: device.name })}</DialogTitle>
        <DialogDescription>{t("browse.description")}</DialogDescription>
      </DialogHeader>

      <div className="min-w-0 space-y-3">
        <div className="flex gap-2">
          <Input
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            onKeyDown={onEnter(openTyped)}
            placeholder="\\192.168.2.10"
            aria-label={t("browse.address")}
            spellCheck={false}
            className="nums"
          />
          <Button type="button" variant="outline" onClick={openTyped}>
            {t("browse.open")}
          </Button>
        </div>

        <nav className="flex flex-wrap items-center gap-0.5 text-xs" aria-label={t("browse.address")}>
          <button type="button" className="px-1 py-0.5 hover:text-primary" onClick={() => void go("", account)}>
            {t("browse.network")}
          </button>
          {parts.map((part, index) => (
            <span key={index} className="flex min-w-0 items-center gap-0.5">
              <ChevronRight className="h-3 w-3 shrink-0 text-muted-foreground" />
              <button
                type="button"
                className="truncate px-1 py-0.5 hover:text-primary"
                aria-current={index === parts.length - 1 ? "location" : undefined}
                onClick={() => void go(`\\\\${parts.slice(0, index + 1).join("\\")}`, account)}
              >
                {part}
              </button>
            </span>
          ))}
        </nav>

        <div className="h-64 overflow-y-auto border border-border" aria-busy={loading}>
          {loading ? (
            <p className="flex items-center gap-2 p-3 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" />
              {path ? t("browse.loading") : t("browse.searching")}
            </p>
          ) : problem ? (
            <div className="space-y-3 p-3">
              <p className="break-words text-sm text-danger-text" role="alert">
                {problem.message}
              </p>
              {problem.signIn ? (
                <div className="space-y-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="browse-user">{t("browse.username")}</Label>
                    <Input
                      id="browse-user"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      onKeyDown={onEnter(() => void go(path, account))}
                      autoComplete="off"
                      spellCheck={false}
                      autoFocus
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="browse-password">{t("share.passwordLabel")}</Label>
                    <PasswordInput
                      id="browse-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onKeyDown={onEnter(() => void go(path, account))}
                      autoComplete="new-password"
                    />
                  </div>
                  <Button type="button" size="sm" disabled={!account.username} onClick={() => void go(path, account)}>
                    {t("browse.signIn")}
                  </Button>
                </div>
              ) : (
                <div className="flex gap-2">
                  <Button type="button" size="sm" variant="outline" onClick={() => void go(path, account)}>
                    {t("browse.retry")}
                  </Button>
                  {path && (
                    <Button type="button" size="sm" variant="ghost" onClick={() => void go(parentPlace(path), account)}>
                      {t("browse.back")}
                    </Button>
                  )}
                </div>
              )}
            </div>
          ) : entries.length === 0 ? (
            <p className="p-3 text-sm text-muted-foreground">
              {path ? (inShare ? t("browse.emptyFolder") : t("browse.emptyServer")) : t("browse.emptyNetwork")}
            </p>
          ) : (
            <ul>
              {entries.map((entry) => {
                const Icon = ENTRY_ICON[entry.kind];
                return (
                  <li key={entry.path}>
                    <button
                      type="button"
                      className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-muted/60"
                      onClick={() => void go(entry.path, account)}
                    >
                      <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
                      <span className="truncate">{entry.name}</span>
                      {(entry.address || entry.comment) && (
                        <span className="nums truncate text-xs text-muted-foreground">{entry.address ?? entry.comment}</span>
                      )}
                      <ChevronRight className="ml-auto h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {inShare && !loading && !problem?.signIn && (
          newFolder === null ? (
            <Button type="button" variant="ghost" size="sm" onClick={() => setNewFolder("")}>
              <Plus className="h-4 w-4" />
              {t("browse.newFolder")}
            </Button>
          ) : (
            <div className="flex gap-2">
              <Input
                value={newFolder}
                onChange={(e) => setNewFolder(e.target.value)}
                onKeyDown={onEnter(() => void makeFolder())}
                aria-label={t("browse.newFolder")}
                placeholder="sys-protect"
                spellCheck={false}
                autoFocus
              />
              <Button
                type="button"
                variant="outline"
                disabled={!newFolder.trim() || creating}
                onClick={() => void makeFolder()}
              >
                {creating && <Loader2 className="h-4 w-4 animate-spin" />}
                {t("browse.create")}
              </Button>
            </div>
          )
        )}
      </div>

      <DialogFooter>
        <Button type="button" variant="ghost" onClick={onCancel}>
          {t("common:actions.cancel")}
        </Button>
        <Button
          type="button"
          disabled={!inShare || loading || problem !== null}
          onClick={() => onChoose({ path, ...account })}
        >
          {t("browse.choose")}
        </Button>
      </DialogFooter>
    </>
  );
}
