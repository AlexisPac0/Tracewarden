# Mots de passe et clés volés

Pour les alertes TW-FIL-004, TW-FIL-014 et TW-FIL-015.

## Ce qui s'est passé

Un programme qui n'a pas de raison de le faire a ouvert un fichier qui vaut la peine d'être volé. L'alerte nomme le programme et le fichier.

| Alerte | Ce qui a été lu | Ce que ça ouvre |
| --- | --- | --- |
| TW-FIL-004 | Les mots de passe ou les cookies d'un navigateur | Tes comptes. Avec un cookie, sans le mot de passe ni le deuxième facteur |
| TW-FIL-014 | Une clé SSH privée | Chaque machine et chaque compte Git où elle sert |
| TW-FIL-015 | Le trousseau du bureau, ou une clé GnuPG | Ce qu'ils contiennent, une fois leur mot de passe deviné |

Sais-tu pourquoi ? Les raisons honnêtes :

- tu as fait une sauvegarde, ou copié ton dossier personnel ;
- tu utilises un navigateur qui est dans ton dossier personnel, ou que Tracewarden ne connaît pas ;
- un outil qui parle SSH tout seul : un éditeur, un programme de transfert de fichiers, Ansible.

Dans ce cas, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme ou ce script pourra le faire, et rien d'autre, tant que son fichier ne change pas. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[secrets]
allow = ["/home/alice/firefox"]
```

**N'y mets jamais `python`, `node`, `bash`, `cat` ni `cp`** : un voleur les utilise aussi.

**Si tu ne sais pas, agis maintenant, depuis un autre appareil :**

1. Débranche cette machine du réseau, et ne la rebranche pas : certains voleurs effacent le dossier personnel quand ce qu'ils ont volé ne marche plus.
2. Dans chaque compte qui compte, la messagerie d'abord : **déconnecte tous les appareils**, puis change le mot de passe. Un cookie volé marche
   tant que la session n'est pas fermée, quel que soit le nouveau mot de passe.
3. Enlève la clé SSH de GitHub, de GitLab et de tes serveurs (`authorized_keys`), et crées-en une autre.
4. Qu'as-tu installé en dernier ? `npm ls -g`, `pip list`, `~/.bash_history`, les extensions de ton éditeur.

## Comment marche l'attaque

Un paquet, un programme piraté ou une commande copiée d'une page tourne une fois, à ton nom. Il n'en faut pas plus : ton navigateur et tes clés te
sont lisibles, donc à lui aussi. Il les copie, les envoie, et disparaît en quelques secondes.

- [T1555.003](https://attack.mitre.org/techniques/T1555/003/) : les mots de passe que garde le navigateur.
- [T1539](https://attack.mitre.org/techniques/T1539/) : ses cookies, pour ne pas en avoir besoin.
- [T1552.004](https://attack.mitre.org/techniques/T1552/004/) : les clés privées.

En 2025 et 2026, des vers se sont répandus ainsi par les paquets de npm : chaque développeur qui en installait un lui donnait les clés pour publier
le suivant.

## Comment se défendre

- **Donne une phrase de passe à tes clés SSH** : `ssh-keygen -p -f ~/.ssh/id_ed25519`. Mieux, garde-les sur une clé de sécurité :
  `ssh-keygen -t ed25519-sk`.
- **Donne un mot de passe principal à Firefox** (Paramètres, Vie privée et sécurité), ou garde tes mots de passe dans un gestionnaire.
- Installe les paquets sans les laisser lancer quoi que ce soit : `npm config set ignore-scripts true`.
- Essaie ce en quoi tu n'as pas confiance dans un conteneur ou une machine virtuelle, sans ton dossier personnel dedans.

**Ce que fait Tracewarden :** le noyau retient le programme un instant quand il ouvre un de ces fichiers, le temps de savoir qui il est. Puis il le
laisse continuer : rien n'est bloqué. Le même programme est signalé une fois toutes les dix minutes pour chaque fichier.
Sur Windows, il demande à Windows d'écrire qui les ouvre dans son journal d'événements, et l'y lit.

**Ce qu'il ne voit pas :** une mauvaise extension, ou une bibliothèque glissée dans le navigateur : c'est alors le navigateur qui lit. Un programme
qui demande un mot de passe au trousseau, au lieu de lire son fichier. Les jetons de npm, de GitHub et des clouds ont leur fiche à eux : `tracewarden learn developer-tokens`.

## Essayer chez soi

Sur ta propre machine, avec une clé faite pour ça et qui ne sert à rien :

1. `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, et attends 30 secondes, le temps qu'elle soit trouvée.
2. `cat ~/.ssh/id_tw_test > /dev/null` : TW-FIL-014 tout de suite dans `tracewarden watch`, avec `/usr/bin/cat`.
3. `ssh-keygen -y -f ~/.ssh/id_tw_test` : rien, car `ssh-keygen` est attendu.
4. `rm ~/.ssh/id_tw_test*`.

Sur Windows, pareil dans PowerShell : `Get-Content ~/.ssh/id_tw_test` à la place de `cat`.

## Pour aller plus loin

- [MITRE ATT&CK T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1539](https://attack.mitre.org/techniques/T1539/)
- [Unit 42 à propos des attaques par npm](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- [Un voleur dans des paquets npm, qui cherche les trousseaux, les navigateurs et les clés SSH](https://www.bleepingcomputer.com/news/security/malicious-npm-packages-fetch-infostealer-for-windows-linux-macos/)
- `docs/adr/0022-who-reads-secrets.md` : comment on connaît le lecteur, et ce que ça coûte
