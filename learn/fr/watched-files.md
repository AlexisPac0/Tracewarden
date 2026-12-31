# Réglages du système

Pour les alertes TW-FIL-001, TW-IDN-009, TW-SELF-011, TW-SELF-012 et TW-SELF-013.

## Ce qui s'est passé

Un fichier qui décide comment la machine se défend n'est plus comme avant.

| Alerte | Ce qui a changé | Quoi en penser |
| --- | --- | --- |
| TW-FIL-001 | Les réglages de `sshd`, de SELinux, de l'éditeur de liens, des modules du noyau | Basse : les mises à jour le font, et toi aussi |
| TW-IDN-009 | PAM ou `nsswitch.conf` : ce qu'est un bon mot de passe, et d'où viennent les comptes | Une mise à jour, `authselect` ou `pam-auth-update` le fait. Si aucun n'a tourné, c'est grave |
| TW-SELF-011 | `/etc/tracewarden` : les réglages et les règles | Une mise à jour de Tracewarden, ou toi. Sinon quelqu'un l'aveugle |
| TW-SELF-012 | `/etc/tracewarden/approvals.json` : ce qui a été déclaré normal | Toi, avec `tracewarden approve` ou le bouton de l'application. Sinon, `tracewarden approve` montre ce qui a été ajouté, et le retire |
| TW-SELF-013 | `/etc/tracewarden/stopping.json` : ce qui est arrêté pour de vrai | Toi, avec `tracewarden stopping` ou le bouton de l'application. Sinon, `tracewarden stopping` montre ce qu'il en est, et choisit à nouveau |

D'abord, y a-t-il eu une mise à jour à ce moment-là ? `dnf history` sur Fedora, `/var/log/apt/history.log` sur Debian et Ubuntu. Sinon :

```sh
sudo rpm -Va --nomtime | grep ' c '     # Fedora : les réglages qui diffèrent de ceux du paquet
sudo debsums -ce                        # Debian, Ubuntu : la même chose
sudo sshd -T | grep -iE 'permitroot|password|authorizedkeys'
getenforce                              # SELinux : Enforcing attendu sur Fedora
grep -r pam_exec /etc/pam.d /etc/authselect
```

## Comment marche l'attaque

Un intrus qui a root change un réglage plutôt que d'ajouter un programme : il n'y a alors rien de nouveau à trouver.

- **PAM** ([T1556.003](https://attack.mitre.org/techniques/T1556/003/)) vérifie chaque mot de passe, pour `sshd`, `sudo` et l'écran de connexion.
  `pam_permit.so` au bon endroit les accepte tous. `pam_exec.so expose_authtok` donne à un programme chaque mot de passe tapé. Le malware Skidmap
  remplaçait un module de PAM pour accepter un mot de passe à lui.
- **sshd** : `PermitRootLogin yes`, ou `AuthorizedKeysFile` déplacé là où personne ne regarde.
- **Les protections** ([T1685](https://attack.mitre.org/techniques/T1685/)) : SELinux mis en `permissive`, une règle de Tracewarden enlevée.
- **L'éditeur de liens** ([T1574.006](https://attack.mitre.org/techniques/T1574/006/)) : un dossier ajouté à `/etc/ld.so.conf.d` donne aux programmes
  une fausse bibliothèque.

## Comment se défendre

- **Garde l'historique de `/etc`** : avec `etckeeper`, `git diff` dans `/etc` montre la ligne exacte qui a changé.
- Garde une session root ouverte quand tu changes PAM ou `sshd`, et essaie de te connecter depuis une autre avant de la fermer.
- `tracewarden audit` vérifie les réglages de `sshd` et les protections du système.

**Ce que fait Tracewarden :** il dit quel fichier a changé, en moins de 10 secondes, ou au démarrage s'il était arrêté.

**Ce qu'il ne voit pas :** quelle ligne, et qui. Un module de PAM remplacé dans `/usr/lib64/security` : `sudo rpm -V pam` le trouve. Un intrus qui a
root peut aussi arrêter Tracewarden, ou changer ce qu'il a retenu : contre ça, seule une copie du journal sur une autre machine aide.

## Essayer chez soi

Sur ta propre machine, avec des fichiers qui ne changent rien :

1. `sudo touch /etc/modprobe.d/tw-test.conf` : vide, sans effet.
2. En moins de 10 secondes, `tracewarden watch` montre TW-FIL-001. Ensuite `sudo rm /etc/modprobe.d/tw-test.conf`.
3. `sudo touch /etc/tracewarden/tw-test` : TW-SELF-011. Puis supprime-le.

N'essaie pas avec PAM sur une machine dont tu as besoin : une mauvaise ligne met tout le monde dehors.

## Pour aller plus loin

- [MITRE ATT&CK T1556.003, modules d'authentification](https://attack.mitre.org/techniques/T1556/003/)
- [MITRE ATT&CK T1685, couper ou changer les outils](https://attack.mitre.org/techniques/T1685/)
- `man pam.d`, `man sshd_config`, `man authselect`, [etckeeper](https://etckeeper.branchable.com/)
