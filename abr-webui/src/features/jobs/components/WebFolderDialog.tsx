// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/* The folders of a web server, to choose from what a job backs up: where a
 * website lies differs from one hoster to the next. */
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useQuery } from "@tanstack/react-query";
import { ArrowUp, Check, Folder, Loader2, Plus } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useWorldStore } from "@/store/world";
import type { WindowsAgent } from "@/types";

export function WebFolderDialog({
  open,
  servers,
  chosen,
  onClose,
  onAdd,
}: {
  open: boolean;
  servers: WindowsAgent[];
  /** The folders the job has already. */
  chosen: string[];
  onClose: () => void;
  onAdd: (path: string) => void;
}) {
  const { t } = useTranslation("jobs");
  const browseWebsite = useWorldStore((s) => s.browseWebsite);
  const [picked, setPicked] = useState<string | null>(null);
  const [path, setPath] = useState("");
  const server = servers.find((s) => s.id === picked) ?? servers[0];

  useEffect(() => {
    if (!open) setPath("");
  }, [open]);

  const { data, isFetching, error } = useQuery({
    queryKey: ["website-folders", server?.id, path],
    queryFn: async () => {
      const outcome = await browseWebsite(server.id, path);
      if (!outcome.ok) throw new Error(outcome.message);
      return outcome.value;
    },
    enabled: open && !!server,
    retry: false,
    staleTime: 30_000,
  });
  const has = (folder: string) => chosen.includes(folder);

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-lg" lightDismiss>
        <DialogHeader>
          <DialogTitle>{t("fileBackup.browse.title")}</DialogTitle>
          <DialogDescription>{t("fileBackup.browse.description")}</DialogDescription>
        </DialogHeader>
        {servers.length > 1 && (
          <Select
            value={server?.id}
            onValueChange={(id) => {
              setPicked(id);
              setPath("");
            }}
          >
            <SelectTrigger aria-label={t("fileBackup.browse.server")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {servers.map((s) => (
                <SelectItem key={s.id} value={s.id}>
                  {s.hostname}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        <div className="border border-border" data-testid="web-folders">
          <div className="flex items-center gap-2 border-b border-border/50 bg-muted/20 px-2 py-1.5">
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={t("fileBackup.browse.up")}
              title={t("fileBackup.browse.up")}
              disabled={!data?.parent || isFetching}
              onClick={() => data?.parent && setPath(data.parent)}
            >
              <ArrowUp className="h-3.5 w-3.5" />
            </Button>
            <span className="min-w-0 flex-1 truncate font-mono text-xs">{data?.path ?? path}</span>
            {isFetching && <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />}
            {data && (
              <Button size="sm" variant="outline" disabled={has(data.path)} onClick={() => onAdd(data.path)}>
                {has(data.path) ? <Check className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                {t(has(data.path) ? "fileBackup.browse.added" : "fileBackup.browse.addThis")}
              </Button>
            )}
          </div>
          <div className="h-64 overflow-y-auto py-1">
            {error ? (
              <p className="px-3 py-2 text-sm text-danger-text">{(error as Error).message}</p>
            ) : (
              data?.folders.map((folder) => (
                <div key={folder.path} className="flex items-center gap-1 px-2 hover:bg-muted/40">
                  <button
                    type="button"
                    className="flex min-w-0 flex-1 items-center gap-2 px-1 py-1.5 text-left text-sm hover:text-primary"
                    onClick={() => setPath(folder.path)}
                  >
                    <Folder className="h-4 w-4 shrink-0 text-muted-foreground" />
                    <span className="truncate">{folder.name}</span>
                  </button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("fileBackup.browse.add", { name: folder.name })}
                    title={t("fileBackup.browse.add", { name: folder.name })}
                    disabled={has(folder.path)}
                    onClick={() => onAdd(folder.path)}
                  >
                    {has(folder.path) ? <Check className="h-3.5 w-3.5 text-success" /> : <Plus className="h-3.5 w-3.5" />}
                  </Button>
                </div>
              ))
            )}
            {data && !error && (
              <p className="px-3 py-1.5 text-xs text-muted-foreground">
                {data.folders.length === 0 && `${t("fileBackup.browse.noFolders")} `}
                {t("fileBackup.browse.files", { count: data.files })}
              </p>
            )}
          </div>
        </div>
        <DialogFooter>
          <Button onClick={onClose}>{t("fileBackup.browse.done")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
