# Quelqu'un d'autre se sert de ton PC

Pour les alertes TW-NET-026, TW-NET-027 et TW-RSP-009.

## Ce qui s'est passé

Un programme tourne qui permet à quelqu'un, ailleurs, de voir ton écran et de se servir de ta souris et de ton clavier : AnyDesk, TeamViewer, RustDesk, Assistance rapide et les autres. L'alerte donne son nom.

**Quelqu'un au téléphone, ou un message à l'écran, te demande ça ? C'est une arnaque.** Ni Microsoft, ni ta banque, ni la police ne travaillent comme ça.

1. **Raccroche.** N'explique rien, n'attends pas qu'il ait fini.
2. Coupe le réseau de cette machine, avec le bouton de l'application ou `tracewarden internet off`. Celui qui est entré est dehors.
3. Appelle ta banque, au numéro écrit sur ta carte, si tu as ouvert son site ou donné un code pendant qu'il était là.
4. Désinstalle l'outil, et change tes mots de passe depuis un autre appareil : les mails d'abord, puis la banque.
5. `sudo tracewarden hunt` cherche ce qu'il a laissé. Vois aussi `tracewarden learn already-inside`.
6. Signale-le. En France, [17Cyber](https://17cyber.gouv.fr) dit quoi faire, et comment porter plainte.

**C'est toi ?** Tu aides quelqu'un, ou quelqu'un que tu as appelé toi-même t'aide. Dans ce cas, clique sur **Autoriser** dans l'application, ou :

```sh
sudo tracewarden approve --tool AnyDesk      # il peut, à partir de maintenant, où qu'il soit
tracewarden approve                          # ce qui peut, et l'ID pour le retirer
```

Retire l'autorisation quand c'est fini. Sur Windows, fais-le dans un terminal d'administrateur, sans `sudo`.

| Alerte | Ce qu'elle dit |
| --- | --- |
| TW-NET-026 | L'outil a démarré, et n'était pas sur cette machine avant Tracewarden |
| TW-NET-027 | Il était là avant. C'est dit une fois, et il n'est jamais arrêté. Si tu ne t'en sers pas, désinstalle-le : quelqu'un l'a peut-être laissé |
| TW-RSP-009 | Il a été arrêté, et attend ta réponse |

## Comment marche l'attaque

Une fenêtre dit que le PC est infecté, avec un numéro à appeler. Ou le téléphone sonne : c'est « Microsoft », ou « le service des fraudes » de ta banque. Une voix aimable te fait installer un outil, et lire le code qu'il affiche. À partir de là, elle est assise devant ton PC. Elle te montre des lignes ordinaires d'un journal comme si c'était des virus, ouvre le site de ta banque « pour vérifier », et cache l'écran pendant qu'elle s'envoie de l'argent. En 2025, ces faux supports ont coûté à leurs victimes [2,1 milliards de dollars](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/), rien que dans ce qui a été signalé au FBI.

L'outil est honnête, signé par celui qui l'a fait, donc aucun antivirus ne l'arrête. [T1219](https://attack.mitre.org/techniques/T1219/) est son numéro dans MITRE ATT&CK.

Les entreprises sont attaquées de la même façon, sans appel : un mail contient une « facture » ou une « invitation », qui est ScreenConnect ou un autre de ceux-là sous un faux nom. Il s'installe, et il attend.

## Comment se défendre

- **Personne qui t'appelle n'a besoin de voir ton PC.** Raccroche, puis rappelle avec un numéro que tu trouves toi-même.
- Ne lis jamais à voix haute un code qu'un programme ou un message t'affiche.
- Dis-le à ceux qui sont moins à l'aise avec un ordinateur autour de toi. C'est eux qu'on cherche en premier.
- Pour aider quelqu'un à distance, appelle-le toi-même, et fais-lui retirer l'autorisation une fois que c'est fini.

**Ce que fait Tracewarden.** Il connaît plus de cinquante de ces outils, par le nom de leur fichier et, sur Windows, par ce que leur auteur a écrit dedans : un autre nom ne les cache pas. Celui qui n'était pas là avant est arrêté dès qu'il démarre, dès le premier jour et sans simulation, jusqu'à ce que tu dises qu'il est à toi. **Le dire demande le mot de passe d'un administrateur**, et une question qui rappelle tout ça.

Sous Linux, il est mis en pause et ses connexions sont fermées. Sur Windows, il est fermé et interdit de réseau, y compris s'il est un service qui démarre avec le PC.

Pour être seulement prévenu, dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[control]
mode = "simulate"                            # ou "off"
allow = ["RustDesk"]                         # ceux qui peuvent, sans question
```

**Ce qu'il ne voit pas :**

- **Un outil qui n'est pas dans sa liste**, ou qui a été modifié pour ne pas être reconnu. TW-PHY-016 signale un programme qui enregistre l'écran, quel que soit son nom.
- Celui dont tu te sers déjà : qui te fait lire son code entre par là.
- Ce qui se passe dans le navigateur : un site peut partager ton écran, pas se servir de ta souris.
- Sur Windows, la première seconde ou deux : l'outil peut montrer sa fenêtre avant d'être fermé.
- Le Bureau à distance et SSH, qui font partie du système : `tracewarden audit` dit s'ils sont activés.

## Essayer chez soi

Dans une machine virtuelle, avec le vrai outil :

1. `tracewarden watch` dans un terminal.
2. Prends [RustDesk](https://rustdesk.com), et lance-le. TW-NET-026 arrive aussitôt, puis TW-RSP-009. Sous Linux, sa fenêtre ne répond plus ; sur Windows, elle a disparu.
3. `tracewarden pauses` dit ce qui a été fait.
4. `sudo tracewarden approve --tool RustDesk`, puis relance-le : il marche, et rien n'est signalé.
5. `tracewarden approve` donne son ID, et `sudo tracewarden approve --remove ID` le retire.

## Pour aller plus loin

- [LOLRMM](https://lolrmm.io), la liste publique de ces outils et de ce qu'ils laissent
- [Comment se passent ces arnaques](https://rustdesk.com/blog/avoid-remote-desktop-scams), racontées par ceux qui font l'un de ces outils
- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/)
- `docs/adr/0052-who-controls-this-machine.md` : comment on le sait, et pourquoi il est arrêté dès le premier jour
