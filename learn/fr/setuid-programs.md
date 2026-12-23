# Programmes avec plus de droits

Pour les alertes TW-EXE-010 et TW-EXE-018.

## Ce qui s'est passé

Un programme tourne maintenant avec des droits que celui qui le lance n'a pas, et ce n'était pas le cas avant. L'alerte nomme le fichier et dit
quels droits :

| `target.privilege` | Le programme |
| --- | --- |
| `setuid` | tourne comme son propriétaire, presque toujours root |
| `setgid` | tourne avec son groupe |
| `capabilities` | a une partie des droits de root |

| Alerte | Quoi en penser |
| --- | --- |
| TW-EXE-010 | Moyenne : viens-tu d'installer quelque chose ? `ping`, Wireshark, VirtualBox et les navigateurs en ont besoin |
| TW-EXE-018 | Haute : il est dans un dossier personnel, dans `/tmp` ou `/var`, ou c'est un shell ou un outil qui en donne un. Aucun paquet ne fait ça |

Les raisons honnêtes pour la deuxième :

- tu as lancé `sudo setcap cap_net_bind_service=+ep` sur `node` ou `python3`, pour utiliser le port 80. C'est alors vrai pour chaque utilisateur et
  chaque script ;
- un programme Electron t'a demandé `sudo chmod 4755 chrome-sandbox` ;
- tu suis un cours de sécurité.

Pour le regarder :

```sh
ls -l PATH; getcap PATH                # un « s » dans rws, c'est le bit
rpm -qf PATH                           # de quel paquet il vient (Debian : dpkg -S PATH)
sha256sum PATH /usr/bin/bash           # le même qu'un shell ?
```

**Si tu ne sais pas, ne le lance pas. Enlève-lui ses droits, et garde-le** : c'est la preuve.

```sh
sudo chmod u-s,g-s PATH; sudo setcap -r PATH
```

Seul root peut donner de tels droits à un programme de root. Donc **quelqu'un a été root** : regarde ce qui a changé d'autre ce jour-là avec
`tracewarden learn persistence` et `sudo tracewarden verify`, et change tes mots de passe depuis un autre appareil.

## Comment marche l'attaque

`sudo` doit tourner en root avant de savoir qui tu es, donc son fichier le dit : il appartient à root, avec le bit *setuid*. Un intrus qui est root
pendant une minute peut faire pareil avec une copie de `bash`, et partir. Depuis n'importe quel compte, même sans mot de passe, la lancer ouvre un
shell de root.

- [T1548.001](https://attack.mitre.org/techniques/T1548/001/) : cela marche aussi avec des outils auxquels personne ne pense. `find`, `vim` ou
  `tar` lancent un autre programme ou lisent n'importe quel fichier quand on le leur demande : avec le bit, ils le font en root.
- Une capacité est plus discrète : `cap_setuid` sur `python3` donne la même chose, et `ls -l` ne montre rien.

## Comment se défendre

- **Savoir ce qu'il y a aujourd'hui.** Tracewarden le tient pour normal. Il y en a une trentaine, tous dans `/usr`, et chacun vient d'un paquet :

  ```sh
  sudo find / -xdev -type f -perm /6000 -exec rpm -qf {} + | sort | uniq -c     # « not owned » mérite un regard
  sudo getcap -r / 2>/dev/null
  ```

- Pour le port 80 en développement, prends un port au-dessus de 1024, ou `sudo sysctl net.ipv4.ip_unprivileged_port_start=80`, plutôt que
  `setcap`.
- Enlève les programmes que tu n'utilises pas : chacun de ceux-là est une porte s'il a une faille.
- `/tmp` et les clés USB sont montés en `nosuid` sur Fedora : le bit n'y fait rien. Laisse-les ainsi.

**Ce que fait Tracewarden :** il regarde les dossiers habituels toutes les 30 secondes, et tout le disque toutes les 4 heures, avec des pauses. Ce
qui était là la première fois est tenu pour normal, et ses copies aussi.

**Ce qu'il ne voit pas :**

- un programme qui est là moins de 30 secondes, ou 4 heures dans un dossier où personne ne regarde ;
- une faille dans un programme qui a ces droits honnêtement, comme `sudo` en 2021 (CVE-2021-3156) : garde le système à jour ;
- un programme qui tourne à ton nom, ou à celui d'une autre personne de cette machine.

## Essayer chez soi

Sur ta propre machine, avec un programme qui ne fait rien :

1. `tracewarden watch` dans un terminal.
2. `sudo install -m 4755 /usr/bin/true /var/tmp/tw-test` dans un autre : TW-EXE-018 en moins de 30 secondes. `true` dit seulement oui, même en root.
3. `sudo rm /var/tmp/tw-test`.

**N'essaie pas avec `bash`** : tant que tu ne l'enlèves pas, tout le monde sur cette machine est root.

## Pour aller plus loin

- [MITRE ATT&CK T1548.001](https://attack.mitre.org/techniques/T1548/001/)
- [GTFOBins](https://gtfobins.github.io/) : ce que donne chaque outil ordinaire quand il tourne en root
- `man 7 capabilities`
- `docs/adr/0025-programs-with-more-rights.md` : comment le disque est parcouru, et où il ne l'est pas
