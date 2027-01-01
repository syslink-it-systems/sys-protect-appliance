// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import type { ComponentType, ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Plus } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Hint } from "@/components/ui/tooltip";
import type { WindowsAgent } from "@/types";

/** A card of the Inventory's left column: the machines of one source, and a way to add one. */
export function SourceCard({
  icon: Icon,
  title,
  machines,
  isLoading,
  error,
  empty,
  addLabel,
  onAdd,
  children,
}: {
  icon: ComponentType<{ className?: string }>;
  title: string;
  machines: WindowsAgent[];
  isLoading: boolean;
  error: Error | null;
  empty: string;
  addLabel: string;
  /** Left out for whoever may not add one. */
  onAdd?: () => void;
  /** The rows, and the card's dialogs. */
  children: ReactNode;
}) {
  const { t } = useTranslation("inventory");
  const online = machines.filter((a) => a.status === "online").length;
  return (
    <Card className="h-max">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
        <div className="flex min-w-0 items-center gap-2 px-1.5 py-1 text-sm font-semibold text-foreground">
          <Icon className="h-4 w-4 shrink-0" />
          <span className="truncate">{title}</span>
          {machines.length > 0 && (
            <Hint label={t("windowsAgents.onlineOf", { online, total: machines.length })}>
              <span className="nums text-xs font-normal text-muted-foreground">
                {online}/{machines.length}
              </span>
            </Hint>
          )}
        </div>
        {onAdd && (
          <Hint label={addLabel}>
            <Button variant="ghost" size="icon-sm" className="text-muted-foreground" aria-label={addLabel} onClick={onAdd}>
              <Plus className="h-4 w-4" />
            </Button>
          </Hint>
        )}
      </div>
      <div className="p-2">
        {isLoading ? (
          <p className="flex items-center gap-2 px-2 py-1.5 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            {t("windowsAgents.loading")}
          </p>
        ) : error ? (
          <p className="px-2 py-1.5 text-sm text-danger-text">{error.message}</p>
        ) : machines.length === 0 ? (
          <div className="space-y-2 px-2 py-1.5">
            <p className="text-sm text-muted-foreground">{empty}</p>
            {onAdd && (
              <Button variant="subtle" size="sm" onClick={onAdd}>
                <Plus className="h-3.5 w-3.5" />
                {addLabel}
              </Button>
            )}
          </div>
        ) : null}
        <ul className="space-y-0.5">{children}</ul>
      </div>
    </Card>
  );
}
