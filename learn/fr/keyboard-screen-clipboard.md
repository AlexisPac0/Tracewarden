# Clavier, écran et presse-papiers

Pour les alertes TW-PHY-015, TW-PHY-016, TW-PHY-017 et TW-PHY-018.

## Ce qui s'est passé

Un programme écoute le clavier, enregistre l'écran, ou lit tout ce que tu copies, et il n'est pas de ceux qui sont faits pour ça. Il reçoit ce que tu tapes, vois ou copies, quelle que soit la fenêtre où tu es.

| Alerte | Ce que reçoit le programme | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-PHY-015 | Chaque touche que tu presses, mots de passe compris | Élevée : très peu de programmes ont une raison de le faire. Connais-tu celui-ci ? |
| TW-PHY-016 | Une image de l'écran, plusieurs fois par seconde | Moyenne : les programmes d'appel et d'enregistrement le font. Partageais-tu ton écran ? |
| TW-PHY-017 | Chaque chose que tu copies, aussitôt | Moyenne, sous Windows seulement : un historique des copies le fait, et ce qui vole des mots de passe ou change les adresses de paiement aussi |
| TW-PHY-018 | Les touches ou l'écran, pour un script | Élevée, sous Windows seulement : Python, Node ou PowerShell est honnête, ce qui tourne dedans ne l'est peut-être pas |

**Elle ne dit pas ce qui a été gardé ou envoyé** : Tracewarden ne voit ni les touches, ni l'écran, ni les copies.

Sais-tu pourquoi ? Les raisons honnêtes :

- un outil qui change ce que font les touches, ou qui écrit des mots pour toi ;
- les lumières et les macros d'un clavier de joueur, souvent un programme en Python ;
- tu gardes un historique de ce que tu copies, ou tu le partages entre deux machines ;
- tu as lancé `evtest` ou `libinput` toi-même ;
- tu partages ou enregistres ton écran avec un programme que Tracewarden ne connaît pas, ou qui est dans ton dossier personnel.

Dans ce cas, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme ou ce script pourra le faire, et rien d'autre, tant que son fichier ne change pas. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core`. `[input]` est pour le clavier et les copies, `[capture]` pour l'écran, la webcam et le micro :

```toml
[input]
allow = ["/usr/local/bin/my-keys"]

[capture]
allow = ["/home/alice/apps/obs"]
```

Sur Windows, c'est `C:\ProgramData\Tracewarden\config.toml`, et un chemin s'écrit entre guillemets simples. **N'y mets jamais `python`, `bash`, `powershell`, `ffmpeg` ni `evtest`** : un espion les utilise aussi.

**Si tu ne sais pas :**

1. **Ne tape plus aucun mot de passe sur cette machine**, pas même pour en changer un.
2. Débranche-la du réseau, puis regarde qui c'est :

   ```sh
   sudo fuser -v /dev/input/event*              # qui écoute le clavier maintenant
   tracewarden capture                          # qui enregistre l'écran maintenant, dans ta session et sans sudo
   ps -fp PID                                   # sa commande, avec le numéro de l'alerte
   tracewarden hunt                             # ce qui ne va pas d'autre sur cette machine
   ```

   Sous Windows, cherche le numéro de l'alerte dans le Gestionnaire des tâches, à l'onglet des détails, et regarde où est son fichier.

3. Depuis un autre appareil, change ce que tu as tapé ou affiché depuis qu'il est là : la messagerie d'abord, puis la banque, puis le reste. **Déconnecte tous les appareils** dans chaque compte.
4. Qu'as-tu installé en dernier ? Un jeu piraté, un paquet, une commande copiée d'une page.

Pour écouter le clavier sous Linux, un programme doit être root, ou dans le groupe `input`. S'il n'est ni à toi ni de ta distribution, celui qui l'a mis là est maître de la machine : sauvegarde tes fichiers, et
réinstalle-la. Pour enregistrer l'écran, il lui suffit de tourner à ton nom. Sous Windows, ça suffit pour tout le reste aussi.

## Comment marche l'attaque

- [T1056.001](https://attack.mitre.org/techniques/T1056/001/), l'enregistreur de frappe : un programme note chaque touche avec le nom de la fenêtre, et envoie le tout de temps en temps. Il obtient ce qui n'est dans aucun fichier : le mot de
  passe du disque ou du gestionnaire de mots de passe, un message avant qu'il soit chiffré, le numéro d'une carte.
- [T1113](https://attack.mitre.org/techniques/T1113/), la capture d'écran : une image de temps en temps, ou en continu pour celui qui contrôle la machine à distance. Elle montre ce qui n'est jamais tapé : le solde d'un compte, un document, les
  mots qui ouvrent un portefeuille.

- [T1115](https://attack.mitre.org/techniques/T1115/), le presse-papiers : ce qui vole des mots de passe lit chaque copie, puisqu'un gestionnaire de mots de passe les copie. Certains mettent une autre adresse de paiement à la place de celle que
  tu viens de copier.

Un proche est aussi probable qu'un inconnu : des programmes pour surveiller un conjoint ou un enfant se vendent comme des programmes honnêtes, et font la même chose.

## Comment se défendre

- **Laisse un gestionnaire de mots de passe remplir tes mots de passe**, plutôt que de les copier : ce qui n'est ni tapé ni copié n'est pas entendu.
- **Avant de payer, relis l'adresse** une fois collée : ses premiers et ses derniers caractères.
- **Un deuxième facteur**, de préférence une clé d'accès ou une clé de sécurité. Un mot de passe entendu n'ouvre alors rien tout seul.
- **Verrouille ta session** quand tu t'éloignes : installer ça prend une minute devant ton clavier.
- Ne t'ajoute jamais au groupe `input` parce qu'une page le dit : tout ce que tu lances pourrait alors écouter.
- Préfère Wayland à X11 : avec X11, n'importe quel programme entend les touches de tous les autres et voit leurs fenêtres, sans aucun droit.
- Quand un programme demande ton écran, donne-lui une fenêtre plutôt que tout l'écran, et arrête quand l'appel est fini. GNOME et KDE affichent une marque en haut ou dans la barre des tâches tant que ça dure.

**Ce que fait Tracewarden :** le noyau lui dit qui ouvre un clavier. Un programme qui le referme en moins d'une seconde a seulement regardé ce que c'est, et il est laissé de côté. Tracewarden n'ouvre jamais les claviers lui-même, et ne voit
jamais une touche. PipeWire, qui transporte l'écran sous Wayland, dit qui le reçoit. Sous Windows, le système lui dit qui demande les touches ou l'écran, et qui lit le presse-papiers : un programme qui lit cinq copies
dans la seconde qui suit chacune n'est pas en train de coller. Le même programme est signalé une fois en dix minutes.

**Ce qu'il ne voit pas :**

- Avec X11, les programmes qui demandent les touches ou l'écran à Xorg : pour le noyau, c'est Xorg qui a le clavier. C'est pareil pour ce que fait une extension de ton bureau.
- Qui enregistre l'écran, sauf si tu surveilles depuis ta session : `tracewarden watch`, les notifications du bureau et `tracewarden capture` le disent, comme pour une webcam derrière PipeWire. Ces alertes ne sont pas dans le journal.
- Une seule image de l'écran qu'un programme demande au bureau, plutôt qu'un film.
- **Le presse-papiers** : sous Linux, rien ne dit qui lit ce que tu copies. Wayland ne le donne qu'à la fenêtre dont tu te sers.
- Sous Windows, les programmes qui sont dans `Program Files`, sauf les scripts : un administrateur les y a mis. Ni ceux qui écoutaient avant que Tracewarden démarre.
- Sous Windows, les anciennes façons de prendre l'écran ou de demander les touches : Windows n'en dit rien.
- Ce qui passe par un script ou un programme que tu as autorisé : tout ce qui tourne sous ton compte peut lui faire faire autre chose. Autorise ce dont tu te sers, et retire le reste : `tracewarden approve` en donne la liste.
- Ce qui est dans le noyau, ou dans un petit boîtier entre le clavier et la machine. Regarde l'arrière d'une machine que d'autres peuvent atteindre.
- Ce que tu tapes dans une page ou un programme qui est lui-même un piège : il n'a besoin d'aucun droit pour lire ce que tu lui donnes.

## Essayer chez soi

Sur ta propre machine. Rien de ce que tu tapes n'est lu :

1. `tracewarden watch` dans un terminal.
2. `sudo sh -c 'sleep 3 < $(ls /dev/input/by-path/*-kbd | head -n 1)'` dans un autre garde le clavier ouvert trois secondes, et ne lit rien.
3. TW-PHY-015 arrive après une seconde, avec `sleep`.
4. Sous Windows, lance le clavier à l'écran (`osk`) : il écoute le vrai, et ne déclenche rien, puisqu'il est attendu.
5. La touche qui enregistre l'écran de GNOME (Ctrl+Alt+Maj+R) ne déclenche rien, puisqu'elle est attendue, et `tracewarden capture` la liste pendant qu'elle tourne.

## Pour aller plus loin

- [MITRE ATT&CK T1056.001](https://attack.mitre.org/techniques/T1056/001/), [T1113](https://attack.mitre.org/techniques/T1113/), [T1115](https://attack.mitre.org/techniques/T1115/)
- [Coalition Against Stalkerware](https://stopstalkerware.org/) : que faire quand un proche surveille, et qui appeler
- `tracewarden learn webcam-microphone` : la même question pour la webcam
- `docs/adr/0048-who-watches-you.md` : comment on le sait, et ce qu'on ne sait pas
