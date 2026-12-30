# Un programme que tu as fait arrêter

Pour l'alerte TW-RSP-010, et pour `tracewarden stop`.

## Ce qui s'est passé

Quelqu'un a fait arrêter un programme depuis son alerte : avec **Arrêter ce programme** dans l'application, ou avec `tracewarden stop` et le numéro de l'alerte. Ce qu'il avait lancé a été arrêté avec lui.

- **Sur Linux, il est mis en pause.** Il ne fait plus rien, ses connexions sont fermées, et il ne perd rien : il peut reprendre où il en était.
- **Sur Windows, il est fermé**, car rien ne peut y être mis en pause. Son programme n'a plus le droit d'aller sur le réseau, sauf si c'est un morceau de Windows, s'il est dans `Program Files`, ou s'il exécute des scripts, comme Python.

**C'était une erreur ?** Dans l'application, sous **Ce qui a été arrêté** dans *Mon PC en ce moment*, laisse-le continuer. Sur Linux, dans un terminal, avec le numéro que donne `tracewarden pauses` :

```sh
tracewarden resume 4242
```

Sur Windows, relance-le. S'il est interdit de réseau, laisse-le passer au même endroit, avec le mot de passe d'un administrateur.

**Ce n'en était pas une ?** L'arrêter n'est que la première étape :

1. **Ferme-le pour de bon**, sur Linux : le bouton à côté de l'autre, ou `tracewarden stop 812 --end` avec le numéro de l'alerte.
2. **Cherche ce qui le relance** : `sudo tracewarden hunt` montre ce qui démarre tout seul, et ce qui y est bizarre. Enlève ça d'abord, puis le fichier.
3. **Regarde les alertes d'avant**, et leurs fiches. Si quelque chose a été lu, change-le depuis un autre appareil.

Ce n'est pas toi ? Demande à ceux qui utilisent cette machine. Si ce n'est personne, regarde les alertes d'avant.

## Comment marche l'attaque

Un programme qui n'a rien à faire là est rarement seul. Quelque chose le relance quand il s'arrête :

- [T1053.003](https://attack.mitre.org/techniques/T1053/003/) : une ligne de `crontab` le télécharge à nouveau chaque minute.
- [T1543.002](https://attack.mitre.org/techniques/T1543/002/) : un service de l'utilisateur ou du système redémarre chaque fois qu'il se termine.
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) : sur Windows, une tâche planifiée porte le nom d'une mise à jour.
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/) : une clé du registre attend la prochaine session.

**Dans la vraie vie :** Kinsing, un mineur de serveurs connu depuis 2020, fait télécharger et lancer son script chaque minute par `crontab`. Qui le ferme le voit revenir avant d'avoir fermé la fenêtre. Sa version pour Windows fait pareil avec une tâche appelée *Update service for Windows Service*.

C'est pour ça que Tracewarden le met en pause sur Linux : ce qui est en pause est toujours là, donc rien ne le relance pendant que tu cherches le reste.

## Comment se défendre

- **Arrête d'abord, regarde après.** Sur Linux, ça ne fait rien perdre : un doute suffit.
- **Ce qui a été lu est parti.** Arrêter un voleur de mots de passe une minute plus tard ne sauve rien : change-les.
- Si tu n'es pas sûr de ce que c'est, coupe aussi le réseau : `tracewarden learn network-cut`.

**Ce que fait Tracewarden :** il arrête d'abord le programme de l'alerte, puis ce qu'il a lancé, et ce que ceux-là ont lancé, jusqu'à ne plus rien trouver de nouveau. Chacun est regardé : le bureau, ce dont ta session a besoin et les services du système restent. Aucun mot de passe n'est demandé pour tes propres programmes, car chaque seconde compte.
Pour ceux de quelqu'un d'autre, celui d'un administrateur l'est.

**Ce qu'il ne fait pas :** arrêter ce qui est déjà fini. Une commande collée dure souvent une seconde, et ce qu'elle a laissé derrière elle n'a plus de lien avec elle : ça a ses propres alertes dès que ça fait quelque chose. Une ligne tapée dans une fenêtre de PowerShell n'a pas de bouton : ferme la fenêtre.

## Essayer chez soi

Sur ta propre machine. Ceci dort pendant dix minutes, avec une option que seuls les mineurs ont, et ne mine rien :

1. `python3 -c "import time; time.sleep(600)" --donate-level=1`, et TW-EXE-013 arrive tout de suite.
2. Clique sur **Arrêter ce programme** sous l'alerte, ou lance `tracewarden stop` avec son numéro, que `tracewarden watch` montre.
3. `tracewarden pauses` le montre, et dit comment le laisser continuer.

Sur Windows, pareil avec `python`.

## Pour aller plus loin

- [Kinsing, étape par étape, par Aqua](https://www.aquasec.com/blog/threat-alert-kinsing-malware-container-vulnerability/) (en anglais)
- [Kinsing sur Windows, par Akamai](https://www.akamai.com/blog/security/kinsing-evolves-adds-windows-to-attack-list) (en anglais)
- [MITRE ATT&CK, comment les programmes restent](https://attack.mitre.org/tactics/TA0003/) (en anglais)
- `docs/adr/0061-stopping-a-program-from-its-alert.md` : ce qui peut être arrêté, et qui peut le demander
