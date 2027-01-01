# 9. Linux-Maschinen und Webserver

[Zurück: Fehlerbehebung](08-fehlerbehebung.md) · [Inhalt](README.md)

## Linux-Maschinen

Der Agent für Linux sichert **Ordner und Dateien** von Linux-Servern, virtuell oder physisch. Er braucht systemd und Python ab
3.6, also zum Beispiel Debian ab 10, Ubuntu ab 18.04 oder AlmaLinux ab 8.

1. In der Web-Konsole **Inventory > Linux > Add Linux machine** öffnen. Es erscheint ein Befehl.
2. Den Befehl als root auf der Linux-Maschine ausführen. Er lädt den Agent vom SYS-PROTECT-Server, prüft ihn und startet ihn
   als Dienst.
3. Nach wenigen Sekunden steht die Maschine im Inventory.

Der Befehl gilt für beliebig viele Maschinen, bis er nach sieben Tagen abläuft. Geben Sie ihn nicht weiter. Auf einer
Maschine, die den Agent schon hat, aktualisiert er ihn.

Im [Backup-Job](05-backup-jobs.md) geben Sie die Ordner an, zum Beispiel `/etc`, `/home` und `/var/www`, oder `/` für alles.
Eigentümer, Rechte und Verknüpfungen bleiben erhalten. Windows-Rechner brauchen einen eigenen Job.

**Datenbanken** (MySQL, PostgreSQL) sichert der Agent nicht im laufenden Betrieb. Lassen Sie vor dem Backup einen Dump in einen
Ordner schreiben, den der Job sichert.

Eine ganze Maschine lässt sich aus einem Agent-Backup nicht auf leere Platten zurückholen. Virtuelle Maschinen sichern Sie
dafür zusätzlich über den Hypervisor.

`sys-protect-agent status` zeigt den Zustand, `sys-protect-agent uninstall` entfernt den Agent.

## Webserver

Für Webspace bei einem Hoster, auf dem sich nichts installieren lässt: Der SYS-PROTECT-Server meldet sich selbst an und holt die
Dateien.

1. **Inventory > Web server > Add web server** öffnen und Protokoll, Adresse, Benutzer und Passwort eintragen.
2. Den angezeigten Fingerabdruck mit dem des Hosters vergleichen und bestätigen.
3. Einen Backup-Job mit den Ordnern der Website anlegen, zum Beispiel `/httpdocs`.

Nehmen Sie **SFTP**, wenn der Hoster es anbietet, sonst **FTPS**. Bei **FTP** gehen Passwort und Dateien unverschlüsselt durch
das Internet.

Die **Datenbank** einer Website (WordPress, Shop) ist keine Datei des Webspace. Lassen Sie sie von der Website oder vom Hoster
regelmäßig als Dump in einen Ordner schreiben, den der Job sichert.

In der Cloud-Konsole muss der Webserver im Internet erreichbar sein. Einen Webserver im eigenen Netz sichern Sie mit dem Agent
für Linux.

Details: [LinuxAgent.md](../LinuxAgent.md) und [WebServers.md](../WebServers.md) (Englisch).
