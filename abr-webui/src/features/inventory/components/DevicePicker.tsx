// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Monitor } from "@/lib/icons";
import type { NetworkDevice } from "@/types";
import { useAgents } from "./WindowsAgents";

const DIRECT = "direct";

/**
 * How the appliance reaches something: itself, or through a device in its
 * network, a Windows machine with the agent, for an appliance on the internet.
 */
export function DevicePicker({
  id,
  value,
  onChange,
  saved,
  hint,
  hintChosen,
  disabled = false,
  action,
}: {
  id: string;
  /** The agent's ID; empty when the appliance reaches it itself. */
  value: string;
  onChange: (agentId: string) => void;
  /** The device in use, which still shows when the list no longer has it. */
  saved?: NetworkDevice | null;
  /** Under the field: without a device, and with the one of this name. */
  hint: string;
  hintChosen: (name: string) => string;
  disabled?: boolean;
  /** Beside the field while a device is chosen. */
  action?: (device: NetworkDevice) => ReactNode;
}) {
  const { t } = useTranslation("components");
  const { data: agents = [], error } = useAgents();
  const listed = agents.find((agent) => agent.id === value);
  const unlisted = value && !listed && saved?.id === value ? saved : null;
  const device: NetworkDevice | null = value
    ? {
        id: value,
        name: listed?.hostname ?? unlisted?.name ?? value,
        connected: listed?.connected ?? unlisted?.connected ?? false,
      }
    : null;

  return (
    <div className="space-y-1.5">
      <Label htmlFor={id} className="flex items-center gap-1.5">
        <Monitor className="h-3.5 w-3.5 text-muted-foreground" />
        {t("devicePicker.label")}
      </Label>
      <div className="flex gap-2">
        <Select value={value || DIRECT} disabled={disabled} onValueChange={(next) => onChange(next === DIRECT ? "" : next)}>
          <SelectTrigger id={id} className="min-w-0 flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={DIRECT}>{t("devicePicker.direct")}</SelectItem>
            {device && !listed && <SelectItem value={device.id}>{device.name}</SelectItem>}
            {agents.map((agent) => (
              <SelectItem
                key={agent.id}
                value={agent.id}
                disabled={agent.id !== value && !(agent.reachesNetwork && agent.connected)}
              >
                {agent.reachesNetwork
                  ? agent.connected
                    ? agent.hostname
                    : t("devicePicker.offline", { name: agent.hostname })
                  : t("devicePicker.tooOld", { name: agent.hostname })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {device && action?.(device)}
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {error ? (
          <span className="text-danger">{(error as Error).message}</span>
        ) : device && !device.connected ? (
          <span className="text-warning-text">{t("devicePicker.notConnected", { name: device.name })}</span>
        ) : device ? (
          hintChosen(device.name)
        ) : (
          hint
        )}
      </p>
    </div>
  );
}
