// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

/**
 * The inventory source "Linux": machines, physical or virtual, backed up
 * through the SYS-PROTECT agent for Linux (abr-core doc/LinuxAgent.md).
 *
 * The card's dialog makes a registration token and shows one line for a root
 * shell: it fetches the agent from this appliance, checks it and signs the
 * machine up. The tokens are the same as for Windows and revoked there.
 */
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { LinuxLogo, Loader2 } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useCan } from "@/store/permissions";
import { useWorldStore } from "@/store/world";
import type { AgentRegistrationToken, WindowsAgent } from "@/types";
import { SourceCard } from "./SourceCard";
import { AgentRow, CopyValue, RemoveAgentDialog, formatMoment, useMachines } from "./WindowsAgents";

/** The Inventory page's card for Linux machines. */
export function LinuxMachinesCard() {
  const { t } = useTranslation("inventory");
  const { machines, isLoading, error } = useMachines("linux");
  const canAdd = useCan("inventory.create");
  const canDelete = useCan("inventory.delete");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<WindowsAgent | null>(null);
  return (
    <SourceCard
      icon={LinuxLogo}
      title={t("linuxMachines.title")}
      machines={machines}
      isLoading={isLoading}
      error={error}
      empty={t("linuxMachines.empty")}
      addLabel={t("linuxMachines.add")}
      onAdd={canAdd ? () => setAdding(true) : undefined}
    >
      {machines.map((machine) => (
        <AgentRow key={machine.id} agent={machine} onRemove={canDelete ? () => setRemoving(machine) : undefined} />
      ))}
      <LinuxInstallDialog open={adding} onOpenChange={setAdding} />
      <RemoveAgentDialog agent={removing} onClose={() => setRemoving(null)} />
    </SourceCard>
  );
}

/** The command that installs the agent, with a fresh token in it. */
export function LinuxInstallDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t, i18n } = useTranslation("inventory");
  const canCreate = useCan("inventory.create");
  const createToken = useWorldStore((s) => s.createAgentRegistrationToken);
  const [token, setToken] = useState<AgentRegistrationToken | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const asked = useRef(false);

  // One token per opening, as for Windows: it is shown once
  useEffect(() => {
    if (!open) {
      asked.current = false;
      setToken(null);
      setFailure(null);
      return;
    }
    if (!canCreate || asked.current) return;
    asked.current = true;
    void createToken().then((outcome) => {
      if (outcome.ok) setToken(outcome.value);
      else setFailure(outcome.message);
    });
  }, [open, canCreate, createToken]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto" lightDismiss>
        <DialogHeader>
          <DialogTitle>{t("linuxMachines.add")}</DialogTitle>
          <DialogDescription>{t("linuxMachines.dialogDescription")}</DialogDescription>
        </DialogHeader>
        {!canCreate ? (
          <p className="text-sm text-muted-foreground">{t("windowsAgents.notAllowed")}</p>
        ) : failure ? (
          <p className="text-sm text-danger-text">{failure}</p>
        ) : !token ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            {t("windowsAgents.preparing")}
          </p>
        ) : !token.linuxInstallCommand ? (
          <p className="text-sm text-warning-text">{t("linuxMachines.notServed")}</p>
        ) : (
          <div className="space-y-3 text-sm" data-testid="linux-install">
            <p>{t("linuxMachines.run")}</p>
            <CopyValue value={token.linuxInstallCommand} label={t("windowsAgents.copyCommand")} />
            <p className="text-muted-foreground">
              {t("linuxMachines.then")} {t("linuxMachines.validUntil", { date: formatMoment(token.expiresAt, i18n.language) })}
            </p>
            <p className="border-l-2 border-primary/40 pl-3 text-xs text-muted-foreground">{t("linuxMachines.needs")}</p>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("common:actions.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
