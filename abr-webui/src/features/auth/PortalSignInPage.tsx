// SPDX-License-Identifier: Apache-2.0

/**
 * The end of "open console" in the provider's portal (cloud edition). The
 * portal sends the browser here with a ticket behind the `#`, the part of an
 * address that browsers send to no server, so it is in no access log.
 */
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Loader2 } from "@/lib/icons";
import { useAuthStore } from "@/store/auth";
import { AuthLayout } from "./components/AuthLayout";

let signingIn: Promise<boolean> | null = null;

/** Once for each ticket: it is used up by the first request, and React runs an effect twice in development. */
function signIn(): Promise<boolean> {
  const ticket = new URLSearchParams(window.location.hash.slice(1)).get("ticket");
  if (ticket) {
    window.history.replaceState(window.history.state, "", window.location.pathname);
    signingIn = useAuthStore.getState().loginFromPortal(ticket);
  }
  return signingIn ?? Promise.resolve(false);
}

export default function PortalSignInPage() {
  const { t } = useTranslation("auth");
  const navigate = useNavigate();
  const error = useAuthStore((s) => s.error);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let current = true;
    void signIn().then((ok) => {
      if (!current) return;
      if (ok) navigate("/", { replace: true });
      else setFailed(true);
    });
    return () => {
      current = false;
    };
  }, [navigate]);

  if (!failed) {
    return (
      <AuthLayout title={t("portal.title")} subtitle={t("portal.subtitle")}>
        <Loader2 className="mx-auto h-5 w-5 animate-spin text-muted-foreground" aria-hidden />
      </AuthLayout>
    );
  }
  return (
    <AuthLayout title={t("portal.failedTitle")} subtitle={t("portal.failedDesc")}>
      <div className="space-y-4">
        {error && <p className="text-xs leading-relaxed text-muted-foreground">{error}</p>}
        <Button variant="outline" className="w-full" onClick={() => navigate("/login", { replace: true })}>
          {t("portal.useLogin")}
        </Button>
      </div>
    </AuthLayout>
  );
}
