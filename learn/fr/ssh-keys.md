# Clés SSH

Pour les alertes TW-IDN-004 et TW-IDN-014.

## Ce qui s'est passé

| Alerte | Ce que Tracewarden a vu | Quoi en penser |
| --- | --- | --- |
| TW-IDN-004 | `~/.ssh/authorized_keys` d'un utilisateur a été créé ou changé, ou `~/.ssh/rc`, que `sshd` lance à chaque connexion | As-tu ajouté une clé, ou lancé `ssh-copy-id` vers cette machine ? Sinon, quelqu'un s'est ouvert une entrée |
| TW-IDN-014 | `~/.ssh`, ou le fichier des clés, est maintenant un lien vers ailleurs | Certains rangent leurs réglages dans un dossier et mettent des liens. Si ce n'est pas ton cas, quelqu'un cache les clés que `sshd` lit vraiment |

L'alerte nomme le fichier, pas celui qui l'a changé : Tracewarden compare le fichier avec ce qu'il était. Si tu ne reconnais pas le changement :

1. Lis le fichier : `sudo cat /home/NAME/.ssh/authorized_keys`. Une clé par ligne, avec à la fin un commentaire que chacun écrit comme il veut.
   `ssh-keygen -lf FILE` montre l'empreinte de chacune.
2. Enlève les lignes qui ne sont pas à toi, puis ferme les sessions ouvertes : une session survit à sa clé. `who`, puis
   `loginctl terminate-session ID`.
3. Trouve par où il est entré : `tracewarden status`, `last`, et `journalctl -t sshd -t sshd-session`. Celui qui a écrit ce fichier avait déjà les
   droits de cet utilisateur, ou root.
4. Cherche le reste. Une clé est rarement laissée seule : voir `tracewarden learn persistence`.

## Comment marche l'attaque

`sshd` laisse entrer celui qui a la moitié privée d'une clé listée dans `authorized_keys`. Une ligne suffit, elle ne demande aucun mot de passe,
et **changer le mot de passe ne l'enlève pas**
([T1098.004](https://attack.mitre.org/techniques/T1098/004/)).

C'est donc une des premières choses que fait un intrus, à la main ou non : le malware de TeamTNT, qui mine de la cryptomonnaie sur des serveurs,
ajoute sa propre clé pour garder la machine. Une faille qui permet seulement d'écrire un fichier suffit aussi : écrit là, il devient une entrée.

`~/.ssh/rc` est moins connu. `sshd` le lance à chaque connexion, avec les droits de l'utilisateur.

## Comment se défendre

- **Connais tes clés.** Peu nombreuses, chacune avec un commentaire qui dit de quelle machine elle vient.
- **Pas de clés pour les services** : un compte comme `www-data` n'a pas besoin de `.ssh`.
- **Limite ce qu'une clé peut faire**, au début de sa ligne : `from="192.168.1.0/24"`, `command="/usr/bin/backup"`, `restrict`.
- `PermitUserRC no` dans `/etc/ssh/sshd_config` si personne n'utilise `~/.ssh/rc`.
- `tracewarden audit` dit qui peut écrire dans ces fichiers.

**Ce que fait Tracewarden :** il regarde toutes les 10 secondes, même dans les dossiers personnels fermés aux autres, et dit au démarrage ce qui a
changé pendant qu'il était arrêté. Il n'enlève pas de clé.

**Ce qu'il ne voit pas :** les clés derrière un lien (c'est pour cela que TW-IDN-014 te signale le lien) ; celles qui sont gardées ailleurs, avec
`AuthorizedKeysFile` ou `AuthorizedKeysCommand` dans les réglages de `sshd` ; les dossiers personnels qui ne sont pas sur le disque de cette
machine quand il regarde.

## Essayer chez soi

Sur ta propre machine :

1. `mkdir -p ~/.ssh && chmod 700 ~/.ssh`
2. `echo "# test of Tracewarden" >> ~/.ssh/authorized_keys` : un commentaire, qui n'ouvre rien.
3. En moins de 10 secondes, `tracewarden watch` montre TW-IDN-004 avec le chemin du fichier.
4. Enlève la ligne avec un éditeur de texte. C'est un autre changement, donc une autre alerte.

## Pour aller plus loin

- [MITRE ATT&CK T1098.004, clés SSH autorisées](https://attack.mitre.org/techniques/T1098/004/)
- `man sshd`, les parties AUTHORIZED_KEYS FILE FORMAT et SSHRC
- `man ssh-keygen`
