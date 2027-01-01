// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { FolderOpen, LockKeyhole, Network } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import { DevicePicker } from "@/features/inventory/components/DevicePicker";
import { cn } from "@/lib/utils";
import type { NetworkDevice, RepositoryShare } from "@/types";
import { NetworkBrowseDialog } from "./NetworkBrowseDialog";
import { placeParts, shareDraftProblem, type ShareDraft } from "./share";

/**
 * An SMB repository's share for Hyper-V hosts and Proxmox VE nodes. They
 * write the backups themselves and cannot see a folder of the appliance: they
 * reach the repository through this share, opened for each run with the
 * repository's account, or with its host account when it has one. The
 * inventory's account is never lent to the share, so without an account only
 * vSphere jobs can use it.
 *
 * The host account is what locks the backups against the hosts: they get only
 * it, the repository's account stays on the appliance, and each backup
 * session is locked against the host account once its backup is written.
 *
 * A share the appliance mounts itself may be in a network it does not reach,
 * such as a customer's NAS when the appliance is on the internet: then a
 * device there, a Windows machine with the agent, is the way to it, and its
 * network can be looked through for the folder.
 */
export function ShareFields({
  idPrefix,
  draft,
  onChange,
  saved,
  savedDevice,
  accountRequired = false,
  disabled = false,
}: {
  idPrefix: string;
  draft: ShareDraft;
  onChange: (next: ShareDraft) => void;
  /** The share already saved, whose password an empty field keeps. */
  saved?: RepositoryShare | null;
  /** The device the saved share is reached through. */
  savedDevice?: NetworkDevice | null;
  /** The appliance mounts the share itself, which takes an account, and may go through a device. */
  accountRequired?: boolean;
  disabled?: boolean;
}) {
  const { t } = useTranslation("repositories");
  // An empty path is only *missing* once the operator has been to the field
  // and left it, not the moment the dialog opens.
  const [uncTouched, setUncTouched] = useState(false);
  const [userTouched, setUserTouched] = useState(false);
  const problem = shareDraftProblem(draft, saved, accountRequired);
  const accountMissing = problem === "accountRequired" && userTouched;
  const uncProblem = problem === "unc" || (problem === "uncRequired" && uncTouched);
  const keepsPassword = Boolean(saved?.username) && saved?.username === draft.username.trim();
  const hostUsername = draft.hostUsername.trim();
  const keepsHostPassword = Boolean(saved?.hostUsername) && saved?.hostUsername === hostUsername;
  const hostProblem =
    problem === "hostPassword" || problem === "hostNeedsAccount" || problem === "hostSameAccount" ? problem : null;
  // Clearing a saved host account removes it on save, and that unlocks nothing
  // but leaves every later session open to the hosts: worth saying.
  const removesHost = Boolean(saved?.hostUsername) && !hostUsername;

  const throughDevice = Boolean(draft.agentId);

  return (
    <div className="space-y-3 border border-border bg-muted/30 p-3">
      {accountRequired && (
        <DeviceSelect
          id={`${idPrefix}-share-device`}
          draft={draft}
          onChange={onChange}
          savedDevice={savedDevice}
          disabled={disabled}
        />
      )}
      <div className="min-w-0">
        <Label htmlFor={`${idPrefix}-share-unc`} className="flex items-center gap-1.5 text-xs font-medium">
          <Network className="h-3.5 w-3.5 text-muted-foreground" />
          {t("share.label")}
        </Label>
        <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
          {throughDevice ? t("share.hintDevice") : accountRequired ? t("share.hintMounted") : t("share.hint")}
        </p>
      </div>

      <div className="space-y-1.5">
        <Input
          id={`${idPrefix}-share-unc`}
          value={draft.unc}
          disabled={disabled}
          onChange={(e) => onChange({ ...draft, unc: e.target.value })}
          onBlur={() => setUncTouched(true)}
          placeholder="\\backup01\hyperv"
          spellCheck={false}
          aria-invalid={uncProblem}
          className={cn("nums", uncProblem && "border-danger")}
        />
        {uncProblem && (
          <p className="text-xs text-danger">
            {problem === "unc" ? t("share.uncInvalid") : t("share.uncRequired")}
          </p>
        )}
      </div>

      <div className="grid grid-cols-2 items-end gap-3">
        <div className="space-y-1.5">
          <Label htmlFor={`${idPrefix}-share-user`}>
            {t("share.usernameLabel")}{" "}
            {!accountRequired && <span className="text-muted-foreground">{t("share.optional")}</span>}
          </Label>
          <Input
            id={`${idPrefix}-share-user`}
            value={draft.username}
            disabled={disabled}
            onChange={(e) => onChange({ ...draft, username: e.target.value })}
            onBlur={() => setUserTouched(true)}
            placeholder="CORP\backupsvc"
            autoComplete="off"
            spellCheck={false}
            aria-invalid={accountMissing}
            className={cn(accountMissing && "border-danger")}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor={`${idPrefix}-share-password`}>{t("share.passwordLabel")}</Label>
          <PasswordInput
            id={`${idPrefix}-share-password`}
            value={draft.password}
            disabled={disabled}
            onChange={(e) => onChange({ ...draft, password: e.target.value })}
            placeholder={keepsPassword ? t("share.passwordUnchanged") : "••••••••"}
            autoComplete="new-password"
            aria-invalid={problem === "password"}
            className={cn(problem === "password" && "border-danger")}
          />
        </div>
        <p className="col-span-2 text-[11px] leading-relaxed text-muted-foreground">
          {problem === "password" ? (
            <span className="text-danger">{t("share.passwordRequired")}</span>
          ) : accountMissing ? (
            <span className="text-danger">{t("share.accountRequired")}</span>
          ) : accountRequired ? (
            throughDevice ? t("share.accountHintDevice") : t("share.accountHintMounted")
          ) : (
            t("share.accountHint")
          )}
        </p>
      </div>

      <div className="flex items-start gap-2">
        <Checkbox
          id={`${idPrefix}-share-smb2`}
          className="mt-0.5"
          checked={draft.smb2}
          disabled={disabled}
          onCheckedChange={(checked) => onChange({ ...draft, smb2: checked === true })}
        />
        <div className="min-w-0">
          <Label htmlFor={`${idPrefix}-share-smb2`}>{t("share.smb2.label")}</Label>
          <p className={cn("mt-1 text-[11px] leading-relaxed", draft.smb2 ? "text-warning-text" : "text-muted-foreground")}>
            {draft.smb2 ? t("share.smb2.warning") : t("share.smb2.hint")}
          </p>
        </div>
      </div>

      {/* The hosts' sessions are locked with rights the appliance sets on the
          share as Windows does, which it does not through a device. */}
      {!throughDevice && (
        <div className="space-y-3 border-t border-border pt-3" data-testid="share-host-account">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="flex items-center gap-1.5 text-xs font-medium">
                <LockKeyhole className="h-3.5 w-3.5 text-muted-foreground" />
                {t("share.host.label")} <span className="font-normal text-muted-foreground">{t("share.optional")}</span>
              </p>
              <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{t("share.host.hint")}</p>
            </div>
            {/* Edit: the saved host account goes with Save, which asks first. */}
            {saved?.hostUsername && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="shrink-0"
                disabled={disabled}
                onClick={() =>
                  onChange(
                    removesHost
                      ? { ...draft, hostUsername: saved.hostUsername ?? "", hostPassword: "" }
                      : { ...draft, hostUsername: "", hostPassword: "" },
                  )
                }
                data-testid="share-host-remove"
              >
                {removesHost ? t("share.host.keep") : t("share.host.remove")}
              </Button>
            )}
          </div>
          <div className="grid grid-cols-2 items-end gap-3">
            <div className="space-y-1.5">
              <Label htmlFor={`${idPrefix}-share-host-user`}>{t("share.host.usernameLabel")}</Label>
              <Input
                id={`${idPrefix}-share-host-user`}
                value={draft.hostUsername}
                disabled={disabled}
                onChange={(e) => onChange({ ...draft, hostUsername: e.target.value })}
                placeholder="CORP\abr-hosts"
                autoComplete="off"
                spellCheck={false}
                aria-invalid={problem === "hostSameAccount" || problem === "hostNeedsAccount"}
                className={cn((problem === "hostSameAccount" || problem === "hostNeedsAccount") && "border-danger")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`${idPrefix}-share-host-password`}>{t("share.passwordLabel")}</Label>
              <PasswordInput
                id={`${idPrefix}-share-host-password`}
                value={draft.hostPassword}
                disabled={disabled || !hostUsername}
                onChange={(e) => onChange({ ...draft, hostPassword: e.target.value })}
                placeholder={keepsHostPassword ? t("share.passwordUnchanged") : "••••••••"}
                autoComplete="new-password"
                aria-invalid={problem === "hostPassword"}
                className={cn(problem === "hostPassword" && "border-danger")}
              />
            </div>
            <p className="col-span-2 text-[11px] leading-relaxed text-muted-foreground">
              {hostProblem ? (
                <span className="text-danger">{t(`share.host.problem.${hostProblem}`)}</span>
              ) : removesHost ? (
                <span className="text-warning-text">{t("share.host.removes", { account: saved?.hostUsername })}</span>
              ) : (
                t("share.host.checkHint")
              )}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}

/** How the appliance reaches the share: itself, or through a device in its network, whose network can be browsed. */
function DeviceSelect({
  id,
  draft,
  onChange,
  savedDevice,
  disabled,
}: {
  id: string;
  draft: ShareDraft;
  onChange: (next: ShareDraft) => void;
  savedDevice?: NetworkDevice | null;
  disabled: boolean;
}) {
  const { t } = useTranslation("repositories");
  const [browsing, setBrowsing] = useState(false);
  const start = draft.unc.trim();

  return (
    <div className="border-b border-border pb-3">
      <DevicePicker
        id={id}
        value={draft.agentId}
        saved={savedDevice}
        disabled={disabled}
        onChange={(agentId) =>
          onChange(agentId ? { ...draft, agentId, hostUsername: "", hostPassword: "" } : { ...draft, agentId })
        }
        hint={t("share.device.hint")}
        hintChosen={(name) => t("share.device.hintChosen", { name })}
        action={(device) => (
          <>
            <Button
              type="button"
              variant="outline"
              disabled={disabled || !device.connected}
              onClick={() => setBrowsing(true)}
            >
              <FolderOpen className="h-4 w-4" />
              {t("share.device.browse")}
            </Button>
            <NetworkBrowseDialog
              open={browsing}
              onOpenChange={setBrowsing}
              device={device}
              start={{
                path: start ? `\\\\${placeParts(start).join("\\")}` : "",
                username: draft.username.trim(),
                password: draft.password,
              }}
              onChoose={(place) =>
                onChange({
                  ...draft,
                  unc: place.path,
                  username: place.username || draft.username,
                  password: place.password || draft.password,
                })
              }
            />
          </>
        )}
      />
    </div>
  );
}
