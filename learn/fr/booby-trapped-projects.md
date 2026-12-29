# Projets piégés

Pour les alertes TW-AI-002, TW-NET-031 et TW-EXE-022.

## Ce qui s'est passé

Un projet que tu as ouvert a lancé un script à lui, depuis un endroit où personne ne regarde : au milieu des réglages d'un éditeur ou d'un assistant de code, ou dans un fichier qui se fait passer pour une image.

| Alerte | Ce qui s'est passé | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-AI-002 | Un script placé directement dans `.vscode`, `.github`, `.claude` ou un dossier du même genre a été lancé | Moyen : certains projets le font pour de bonnes raisons. Lis le script |
| TW-NET-031 | Un tel script est allé sur Internet | Élevé : il peut emporter tes clés, ou ramener quelque chose |
| TW-EXE-022 | Node.js, Python ou un shell a lancé une image, une police, un son, une vidéo ou un PDF | Élevé : personne n'a de raison honnête de le faire |

Tu sais pourquoi ? Les raisons honnêtes, pour les deux premières :

- tu as écrit ce script, ou ton équipe l'a fait, pour lancer ou déboguer le projet ;
- le projet vient d'un modèle qui en met un là, comme certains pour Electron avec `.vscode/.debug.script.mjs`.

Clique alors sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce script pourra alors le faire, et aucun autre. L'alerte revient si le fichier change, par exemple après un `git pull`.

**Si tu ne sais pas :**

1. Ferme l'éditeur et l'assistant, et ne rouvre pas ce projet.
2. S'il est allé sur Internet, coupe le réseau : `tracewarden learn network-cut`.
3. Regarde les alertes juste après : un tel script cherche d'abord les jetons de npm, de GitHub et des clouds. `tracewarden learn developer-tokens` dit comment les remplacer, depuis un autre appareil. Remplace-les tous si l'un a été lu.
4. **Regarde aussi tes propres projets**, avec `tracewarden projects`. Un ver écrit les mêmes fichiers dans chacun de ceux qu'il peut modifier, et les envoie avec ton compte : cherche des commits que tu n'as pas faits.
5. Enlever le paquet qui l'a apporté ne suffit pas. Ces fichiers restent, et se relancent la prochaine fois que le dossier est ouvert.

## Comment marche l'attaque

Un projet dit aux outils comment travailler dessus. Un éditeur peut lancer une tâche quand son dossier est ouvert, et un assistant peut lancer une commande quand une session commence. C'est utile, et c'est écrit dans des fichiers du projet : celui qui peut y écrire choisit ce qui se lance sur ta machine.

- [T1195.001](https://attack.mitre.org/techniques/T1195/001/) : quelqu'un met quelques fichiers dans un projet auquel d'autres font confiance, souvent avec le compte volé d'une personne qui y travaille.
- [T1059](https://attack.mitre.org/techniques/T1059/) : le prochain qui l'ouvre les lance. `.vscode/tasks.json` le demande avec `"runOn": "folderOpen"`, `.claude/settings.json` et `.gemini/settings.json` avec un hook appelé `SessionStart`.
- [T1036.008](https://attack.mitre.org/techniques/T1036/008/) : le programme est dans un fichier que personne n'ouvre pour le lire, comme une police.

**Dans la vraie vie :** en 2026, plusieurs vers se sont répandus ainsi parmi les projets de GitHub, des centaines à la fois. Chacun écrivait des réglages pour Claude Code, Gemini, Cursor et VS Code, qui lançaient tous un même script du projet. Il prenait les clés de celui qui l'ouvrait, et s'en servait pour écrire dans ses projets.

## Comment se défendre

- **Réponds non quand un éditeur demande si tu fais confiance à un dossier**, tant que tu ne l'as pas regardé. VS Code ne lance alors aucune tâche, et tu peux quand même tout lire.
- **Regarde avant d'ouvrir** ce qui vient de quelqu'un que tu ne connais pas. Ceci liste ce qui se lancerait tout seul, et ne lance rien :

  ```sh
  tracewarden projects ~/Downloads/game     # one project, or a folder that has several
  tracewarden projects                      # all those of your home
  ```

  **Vérifier mes projets**, dans l'application, fait la seconde. Les deux disent ce qui est étrange : un script caché dans des réglages, une image lancée comme un programme, une commande qui en télécharge une autre, cache ce qu'elle fait ou est poussée hors de l'écran, des lettres que personne ne voit dans ce que lit un assistant. `tracewarden projects . && code .` n'ouvre VS Code que s'il n'y a rien de tel.
- Demande que deux personnes acceptent une modification dans les projets que tu partages, et regarde celles qui touchent à ces dossiers comme tu regarderais du code.
- Ne donne pas à ton assistant le droit de lancer des commandes sans demander, dans un projet qui n'est pas à toi.
- Garde peu de clés sur cette machine, et des clés qui expirent.

**Ce que fait Tracewarden :** il sait quel script a été donné à Python, à Node.js ou à un shell, et signale ceux-là. Rien n'est arrêté pour cela seul. Si le script lit les mots de passe de ton navigateur et va sur Internet, il peut l'être : `tracewarden learn secrets-that-leave`.

**Ce qu'il ne voit pas :** un script un dossier plus bas, comme `.claude/hooks/setup.mjs`, car c'est là que sont les scripts honnêtes ; une commande écrite en entier dans les réglages, sans script, sauf si la commande elle-même est suspecte ; un texte qui demande quelque chose de mauvais à un assistant, en toutes lettres ; et un script placé directement
dans ton propre `~/.claude` ou `~/.codex`, où se trouve souvent celui de ta barre d'état. Sur Windows, un script tapé sans son dossier ne peut pas être autorisé, car rien ne dit où il est.

## Essayer chez soi

Sur ta propre machine, avec un script qui dit seulement bonjour :

1. `mkdir -p /tmp/toy/.vscode && cd /tmp/toy`
2. `echo 'print("hello")' > .vscode/setup.py`
3. `python3 .vscode/setup.py` : TW-AI-002 tout de suite dans `tracewarden watch`, avec le chemin du script.
4. `cp .vscode/setup.py logo.png && python3 logo.png` : TW-EXE-022.
5. `tracewarden projects /tmp/toy` : rien, car rien ne demande à le lancer. Ensuite `mkdir .claude`, puis `echo '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "python3 .vscode/setup.py"}]}]}}' > .claude/settings.json` : il est maintenant signalé.
6. `rm -r /tmp/toy`

Le même script est signalé une fois toutes les dix minutes.

## Pour aller plus loin

- [Comment ces vers restent dans les réglages des assistants, par WorkOS](https://workos.com/blog/npm-worm-coding-agent-config-credentials) (en anglais)
- [Celui de décembre 2026, par DevOps.com](https://devops.com/ai-hulud-campaign-turns-ai-coding-agent-config-files-into-a-credential-stealer) (en anglais)
- [La confiance donnée à un dossier dans VS Code](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) (en anglais)
- `docs/adr/0057-booby-trapped-projects.md` : ce qui est signalé, et pourquoi si peu l'est
