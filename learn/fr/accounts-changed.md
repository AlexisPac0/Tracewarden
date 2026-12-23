# Comptes et sudo

Pour les alertes TW-IDN-003 et TW-IDN-015.

## Ce qui s'est passé

| Alerte | Ce qui a changé | Quoi en penser |
| --- | --- | --- |
| TW-IDN-003 | `/etc/passwd` (les comptes), `/etc/shadow` (les mots de passe) ou `/etc/group` (les groupes) | Tu as ajouté un utilisateur ou changé un mot de passe, ou un paquet l'a fait : beaucoup ajoutent un compte pour leur service. Sinon, regarde de près |
| TW-IDN-015 | `/etc/sudoers` ou un fichier de `/etc/sudoers.d` | Les paquets y touchent rarement. Si ce n'est pas toi, quelqu'un s'est donné root |

Une seule commande peut lever plusieurs alertes : `useradd` écrit dans les trois fichiers.

Pour voir ce qui a changé, compare avec la copie que les outils gardent à côté de chaque fichier :

```sh
sudo diff /etc/passwd- /etc/passwd
sudo diff /etc/group- /etc/group
awk -F: '$3 == 0' /etc/passwd          # qui est root : une seule ligne attendue
getent group wheel sudo                # qui peut utiliser sudo
sudo ls -l /etc/sudoers.d
```

L'heure de l'alerte aide : `dnf history` sur Fedora, `/var/log/apt/history.log` sur Debian et Ubuntu disent ce qui a été installé à ce
moment-là.

Si ce n'est pas toi, celui qui a fait ça a les droits de root. Ne te contente pas d'annuler le changement : sauvegarde tes données et
réinstalle. En attendant, `sudo usermod -L NAME` verrouille un compte, et `sudo vipw` modifie la liste. Ne supprime pas un deuxième compte
d'uid 0 par son nom avec `userdel` : avec ses fichiers, il emporterait ceux de root.

## Comment marche l'attaque

Seul root peut écrire dans ces fichiers. Ce n'est donc pas ainsi qu'on entre, mais ainsi qu'on reste.

- **Un nouveau compte** ([T1136.001](https://attack.mitre.org/techniques/T1136/001/)), souvent avec un nom qui ressemble à un service :
  `sysd`, `backup`, `support`.
- **Un deuxième root** : Linux reconnaît root à son numéro, 0, pas à son nom. Un compte `toor` d'uid 0 est root.
- **Un groupe** ([T1098](https://attack.mitre.org/techniques/T1098/)) : un vieux compte, ajouté à `wheel` ou à `sudo`. Dans `docker`
  aussi, un utilisateur vaut root.
- **Une ligne pour sudo** ([T1548.003](https://attack.mitre.org/techniques/T1548/003/)) : `www-data ALL=(ALL) NOPASSWD: ALL` donne root à
  quiconque entre de nouveau dans le serveur web.

## Comment se défendre

- **Peu de comptes avec un shell**, et peu dans `wheel` ou `sudo`.
- **Pas de `NOPASSWD`** dans les règles de sudo, ou seulement pour une commande exacte.
- Change les règles avec `sudo visudo`, qui refuse un fichier qui te fermerait la porte.
- `tracewarden audit` trouve un deuxième root, les comptes sans mot de passe et les fichiers que tout le monde peut changer.

**Ce que fait Tracewarden :** il dit qu'un fichier a changé, en moins de 10 secondes, ou au démarrage s'il était arrêté. Il garde des
empreintes, jamais le contenu : aucun mot de passe ne sort de `/etc/shadow`.

**Ce qu'il ne voit pas :** qui l'a fait, et quelle ligne. Les comptes qui viennent d'un annuaire (LDAP, Active Directory) ne sont pas dans
ces fichiers.

## Essayer chez soi

Sur ta propre machine :

1. `sudo useradd --system --shell /usr/sbin/nologin tw-test` : un compte où personne ne peut se connecter.
2. En moins de 10 secondes, `tracewarden watch` montre TW-IDN-003.
3. `sudo userdel tw-test`. C'est un autre changement, donc une autre alerte.
4. Pour sudo : `sudo touch /etc/sudoers.d/tw-test`, un fichier vide, puis `sudo rm /etc/sudoers.d/tw-test` un peu plus tard.

## Pour aller plus loin

- [MITRE ATT&CK T1136.001, compte local](https://attack.mitre.org/techniques/T1136/001/)
- [MITRE ATT&CK T1548.003, sudo et sa mémoire](https://attack.mitre.org/techniques/T1548/003/)
- `man 5 passwd`, `man 5 shadow`, `man sudoers`
