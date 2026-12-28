# SSH : essais en force

Pour les alertes TW-IDN-001, TW-IDN-002 et TW-IDN-013.

## Ce qui s'est passé

| Alerte | Ce que Tracewarden a vu | Quoi en penser |
| --- | --- | --- |
| TW-IDN-001 | 5 mauvais mots de passe depuis une adresse en 2 minutes | Sur un serveur ouvert à internet, c'est du bruit de fond. Sur une machine chez toi, cela vient de ton propre réseau : trouve quel appareil |
| TW-IDN-002 | Un mot de passe accepté après 5 mauvais depuis la même adresse en 10 minutes | Quelqu'un l'a peut-être deviné. **Critique** quand le compte qui s'est ouvert est un de ceux qui échouaient |
| TW-IDN-013 | Un mot de passe accepté pour un compte qui a échoué 5 fois en 10 minutes, depuis n'importe quelle adresse | Son propriétaire s'est connecté pendant l'attaque, ou c'est l'attaquant. Regarde l'adresse |

Si la connexion n'était pas toi, considère que le compte est pris :

1. Coupe la machine du réseau si tu peux.
2. Regarde qui est connecté avec `who`, et ferme la session avec `loginctl terminate-session ID`.
3. Change le mot de passe depuis une autre machine, et partout où tu l'utilises.
4. Cherche ce qui a été laissé : `~/.ssh/authorized_keys`, `crontab -l`, `systemctl --user list-unit-files`, de nouveaux comptes dans
   `/etc/passwd`.
5. Si le compte pouvait utiliser `sudo`, réinstalle. Tu ne peux pas prouver qu'il ne reste rien.

## Comment marche l'attaque

Un serveur SSH qui accepte les mots de passe répond à quiconque demande. Un programme se connecte, essaie un nom et un mot de passe, et
recommence.

- **Deviner** ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)) : beaucoup de mots de passe sur un compte, souvent `root`, tirés
  d'une liste des plus courants.
- **Arroser** ([T1110.003](https://attack.mitre.org/techniques/T1110/003/)) : un mot de passe courant sur beaucoup de comptes, pour qu'aucun ne
  soit verrouillé. TW-IDN-001 compte par adresse, donc il voit les deux.
- **Répartir** : les essais viennent de beaucoup de machines, quelques-uns chacune. TW-IDN-001 et TW-IDN-002 ne le voient pas. TW-IDN-013 compte
  par compte, donc il voit celui qui marche.

Une fois entré, l'attaquant utilise un [compte valide](https://attack.mitre.org/techniques/T1078/) : plus rien de ce qu'il fait ne ressemble à une
attaque. C'est pour cela que la connexion qui suit les échecs compte plus que les échecs.

**En vrai :** FritzFrog, un réseau de machines infectées trouvé par Guardicore en 2020, se répand en devinant des mots de passe SSH dans une longue
liste. Chaque machine qu'il prend se met à deviner à son tour.

## Comment se défendre

Ce qui règle le problème : **pas de mots de passe, des clés seulement.** Personne ne devine une clé. Copie d'abord la tienne sur le serveur
(`ssh-copy-id`) et vérifie qu'elle marche dans un deuxième terminal. Ensuite, crée `/etc/ssh/sshd_config.d/10-keys-only.conf` :

```text
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
```

Vérifie-le avec `sudo sshd -t`, recharge (`sudo systemctl reload sshd`, ou `ssh` sur Debian et Ubuntu), et garde ta session ouverte tant qu'une
nouvelle ne marche pas. `sudo sshd -T | grep -i passwordauth` montre ce qui s'applique vraiment : la première valeur lue gagne, et un autre
fichier peut passer avant le tien.

Puis, du plus efficace au moins efficace :

- **Ne l'expose pas.** Rejoins la machine par un VPN comme WireGuard, ou n'autorise que tes adresses dans le pare-feu.
- **Dis qui peut se connecter** : `AllowUsers alice`.
- **Ralentis l'attaquant.** Depuis la version 9.8, OpenSSH fait attendre une adresse qui échoue sans arrêt (`PerSourcePenalties`, activé par
  défaut). `fail2ban` le fait pour les versions plus anciennes.
- Changer de port te cache des robots les plus paresseux, et rien de plus.

**Ce que fait Tracewarden :** il te prévient. Il ne bloque encore rien.

**Ce qu'il ne voit pas :** un essai toutes les quelques minutes, qui n'en fait jamais 5 en 2 minutes ; les échecs avec une clé, laissés de côté
parce que des clients honnêtes en causent ; les essais sur un autre service.

## Essayer chez soi

Seulement sur une machine à toi. Ceci utilise ton propre serveur SSH et un mauvais mot de passe tapé à la main :

1. Lance `tracewarden status` et note le nombre d'essais sur la ligne `logins`.
2. Lance ceci deux fois, avec un mauvais mot de passe à chaque question :

   ```sh
   ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password "$USER@localhost"
   ```

3. Relance `tracewarden status` : 6 essais de plus, et TW-IDN-001 avec `127.0.0.1` ou `::1`.
4. Relance-le une fois dans les 10 minutes, avec le bon mot de passe : TW-IDN-002, critique.

Si le serveur refuse de répondre à l'étape 2 ou 4, il pénalise ton adresse : attends une minute. S'il ne demande jamais de mot de passe, il
n'accepte que les clés, et il n'y a rien à deviner.

## Pour aller plus loin

- [MITRE ATT&CK T1110, essais en force](https://attack.mitre.org/techniques/T1110/)
- [sshd_config(5)](https://man.openbsd.org/sshd_config), toutes les options du serveur
- [Notes de version d'OpenSSH 9.8](https://www.openssh.com/txt/release-9.8), où arrive `PerSourcePenalties`
- [FritzFrog, par Guardicore](https://www.akamai.com/blog/security/fritzfrog-a-new-generation-of-peer-to-peer-botnets)
- [ADR 0014](../../docs/adr/0014-authentication-from-journald.md), comment Tracewarden lit ces connexions et pourquoi il ne se fie pas au texte
  d'un journal
