// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { Loader2, X } from "@/lib/icons";
import { Button } from "@/components/ui/button";
import { toast } from "@/components/ui/sonner";
import { useCan } from "@/store/permissions";
import { FILE_SESSIONS_KEY } from "@/features/restore/files/OpenFileSessions";
import { flrRefusal, useFlr } from "@/features/restore/files/lib";
import type { Session } from "@/types";

/**
 * "Close session" for a restore point that is open for browsing, where a run
 * has "Cancel run": closing it stops no work and loses nothing, so it asks for
 * no confirmation.
 */
export function CloseFileSessionButton({ session }: { session: Session }) {
  const { t } = useTranslation("restore");
  const flr = useFlr();
  const queryClient = useQueryClient();
  const [closing, setClosing] = useState(false);
  const mayBrowse = useCan("restore.files_browse");
  if (!mayBrowse) return null;

  const close = async () => {
    setClosing(true);
    try {
      await flr.close(session.id);
      toast.success(t("flr.sessions.closed", { vm: session.vmResults[0]?.vmName ?? session.jobName }));
    } catch (err) {
      toast.error(t("flr.sessions.closeFailed"), { description: flrRefusal(err).message ?? undefined });
    } finally {
      setClosing(false);
      void queryClient.invalidateQueries({ queryKey: FILE_SESSIONS_KEY });
    }
  };

  return (
    <Button type="button" variant="outline" size="sm" disabled={closing} onClick={() => void close()}>
      {closing ? <Loader2 className="h-4 w-4 animate-spin" /> : <X className="h-4 w-4" />}
      {t("flr.closeSession")}
    </Button>
  );
}
