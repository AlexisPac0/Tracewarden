# Clavier, écran et presse-papiers

Pour l'alerte TW-PHY-015.

## Ce qui s'est passé

Un programme écoute le clavier : chaque touche que tu presses lui arrive aussi, quelle que soit la fenêtre où tu écris. Il n'est pas de ceux qui sont faits pour ça.

| Alerte | Ce que reçoit le programme | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-PHY-015 | Chaque touche que tu presses, mots de passe compris | Élevée : très peu de programmes ont une raison de le faire. Connais-tu celui-ci ? |

**Elle ne dit pas ce qui a été gardé ou envoyé** : Tracewarden ne voit jamais les touches non plus.

Sais-tu pourquoi ? Les raisons honnêtes :

- un outil qui change ce que font les touches, ou qui écrit des mots pour toi ;
- les lumières et les macros d'un clavier de joueur, souvent un programme en Python ;
- tu as lancé `evtest` ou `libinput` toi-même.

Dans ce cas, dis-le à Tracewarden, dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[input]
allow = ["/usr/local/bin/my-keys"]
```

**N'y mets jamais `python`, `bash` ni `evtest`** : un espion les utilise aussi.

**Si tu ne sais pas :**

1. **Ne tape plus aucun mot de passe sur cette machine**, pas même pour en changer un.
2. Débranche-la du réseau, puis regarde qui c'est :

   ```sh
   sudo fuser -v /dev/input/event*              # qui écoute maintenant
   ps -fp PID                                   # sa commande, avec le numéro de l'alerte
   tracewarden hunt                             # ce qui ne va pas d'autre sur cette machine
   ```

3. Depuis un autre appareil, change ce que tu as tapé depuis qu'il est là : la messagerie d'abord, puis la banque, puis le reste. **Déconnecte tous les appareils** dans chaque compte.
4. Qu'as-tu installé en dernier ? Un jeu piraté, un paquet, une commande copiée d'une page.

Pour écouter le clavier sous Linux, un programme doit être root, ou dans le groupe `input`. S'il n'est ni à toi ni de ta distribution, celui qui l'a mis là est maître de la machine : sauvegarde tes fichiers, et
réinstalle-la.

## Comment marche l'attaque

- [T1056.001](https://attack.mitre.org/techniques/T1056/001/), l'enregistreur de frappe : un programme note chaque touche avec le nom de la fenêtre, et envoie le tout de temps en temps. Il obtient ce qui n'est dans aucun fichier : le mot de
  passe du disque ou du gestionnaire de mots de passe, un message avant qu'il soit chiffré, le numéro d'une carte.

Un proche est aussi probable qu'un inconnu : des programmes pour surveiller un conjoint ou un enfant se vendent comme des programmes honnêtes, et font la même chose.

## Comment se défendre

- **Laisse un gestionnaire de mots de passe remplir tes mots de passe** : ce qui n'est pas tapé n'est pas entendu.
- **Un deuxième facteur**, de préférence une clé d'accès ou une clé de sécurité. Un mot de passe entendu n'ouvre alors rien tout seul.
- **Verrouille ta session** quand tu t'éloignes : installer ça prend une minute devant ton clavier.
- Ne t'ajoute jamais au groupe `input` parce qu'une page le dit : tout ce que tu lances pourrait alors écouter.
- Préfère Wayland à X11 : avec X11, n'importe quel programme entend les touches de tous les autres, sans aucun droit.

**Ce que fait Tracewarden :** le noyau lui dit qui ouvre un clavier. Un programme qui le referme en moins d'une seconde a seulement regardé ce que c'est, et il est laissé de côté. Tracewarden n'ouvre jamais les claviers lui-même, et ne voit
jamais une touche. Le même programme est signalé une fois en dix minutes.

**Ce qu'il ne voit pas :**

- Avec X11, les programmes qui demandent les touches à Xorg : pour le noyau, c'est Xorg qui a le clavier. C'est pareil pour ce que fait une extension de ton bureau.
- Ce qui est dans le noyau, ou dans un petit boîtier entre le clavier et la machine. Regarde l'arrière d'une machine que d'autres peuvent atteindre.
- Ce que tu tapes dans une page ou un programme qui est lui-même un piège : il n'a besoin d'aucun droit pour lire ce que tu lui donnes.

## Essayer chez soi

Sur ta propre machine. Rien de ce que tu tapes n'est lu :

1. `tracewarden watch` dans un terminal.
2. `sudo sh -c 'sleep 3 < $(ls /dev/input/by-path/*-kbd | head -n 1)'` dans un autre garde le clavier ouvert trois secondes, et ne lit rien.
3. TW-PHY-015 arrive après une seconde, avec `sleep`.

## Pour aller plus loin

- [MITRE ATT&CK T1056.001](https://attack.mitre.org/techniques/T1056/001/)
- [Coalition Against Stalkerware](https://stopstalkerware.org/) : que faire quand un proche surveille, et qui appeler
- `tracewarden learn webcam-microphone` : la même question pour la webcam
- `docs/adr/0048-who-watches-you.md` : comment on le sait, et ce qu'on ne sait pas
