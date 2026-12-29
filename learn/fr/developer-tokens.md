# Jetons de développeur

Pour les alertes TW-FIL-016, TW-FIL-017, TW-FIL-018, TW-FIL-019 et TW-FIL-020.

## Ce qui s'est passé

Un programme a ouvert un fichier dont tes outils de développeur se servent pour se connecter sans te demander. L'alerte nomme le programme et le
fichier.

| Alerte | Ce qui a été lu | Ce que ça ouvre |
| --- | --- | --- |
| TW-FIL-016 | Le jeton de npm, de PyPI ou de crates.io | Tes paquets : un voleur publie une nouvelle version en ton nom |
| TW-FIL-017 | Le jeton de Git, de GitHub ou de GitLab | Ton code, même privé, pour le lire et pour y écrire |
| TW-FIL-018 | Les clés d'AWS, de Google Cloud, d'Azure, de Kubernetes ou de Docker | Tes serveurs, et ce qu'ils coûtent |
| TW-FIL-020 | La connexion d'un assistant de code : Claude Code, Codex, Gemini, Copilot, Cursor, Windsurf, opencode | Ton assistant, en ton nom et sur ta facture |
| TW-FIL-019 | Trois sortes de secrets par un seul programme en une minute, mots de passe et clés SSH compris | Tout. **Pars du principe que c'est un vol, jusqu'à preuve du contraire** |

Sais-tu pourquoi ? Les raisons honnêtes :

- tu viens d'utiliser `aws`, `gcloud` ou un autre outil qui tourne en Python ;
- ton `node` vient de `nvm`, donc il est dans ton dossier personnel, où n'importe quel programme à toi peut le remplacer : Tracewarden ne lui fait pas confiance
  tout seul ;
- un programme que tu écris parle à un cloud ;
- un de tes outils regarde ce qu'il te reste de ton assistant de code, ou le lance pour toi ;
- tu as fait une sauvegarde, ou cherché dans tout ton dossier personnel avec `grep`.

Dans ce cas, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme ou ce script pourra le faire, et rien d'autre, tant que son fichier ne change pas. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[tokens]
allow = ["/home/alice/.nvm"]
```

Cette liste est pour les jetons seulement : si un tel programme ouvre tes mots de passe, tu es prévenu quand même. Pour une sauvegarde, utilise
`[secrets]`, qui vaut pour les deux.

**Si tu ne sais pas, l'ordre compte.** Depuis la fin de 2025, des vers de npm surveillent le jeton qu'ils ont volé, et **effacent ton dossier personnel
quand il ne marche plus**. Donc :

1. **Éteins cette machine.** Ne révoque rien avant.
2. Depuis un autre appareil, révoque les jetons : npm d'abord, pour qu'il arrête de se répandre, puis GitHub, puis chaque cloud, puis les assistants de code. Ferme aussi les
   sessions, et regarde ce qui a été fait avec : paquets publiés, dépôts créés, clés SSH ajoutées.
3. Copie tes fichiers depuis un système sur clé USB, sans démarrer celui-ci.
4. Réinstalle-la. Si tu ne peux pas, démarre-la sans réseau et cherche ce qui se lance tout seul :

   ```sh
   systemctl --user list-units --type=service        # un que tu ne connais pas, comme gh-token-monitor
   ls -la ~/.config/systemd/user ~/.config/autostart
   crontab -l
   ```

5. Dans tes projets, regarde les derniers paquets ajoutés : `git log -p package-lock.json`.

## Comment marche l'attaque

Tu installes un paquet, ou un des cent dont il dépend a été détourné il y a une heure. Il lance un script, à ton nom, sur ta machine :

- il lit ce qui est dans des fichiers ([T1552.001](https://attack.mitre.org/techniques/T1552/001/)) : ils sont au même endroit chez tout le monde ;
- il envoie tout ailleurs, souvent dans un dépôt public créé avec ton propre compte ;
- avec ton jeton npm, il s'ajoute à **tes** paquets ([T1195.002](https://attack.mitre.org/techniques/T1195/002/)), et ceux qui les installent sont
  les suivants.

**En vrai :** en octobre 2026, Symantec et Check Point ont trouvé un voleur qui cherche par leur nom les fichiers de Claude, de Codex et de Cursor, à côté des mots de passe et des portefeuilles. Shai-Hulud, en septembre 2025, a été le premier ver à se répandre ainsi sur npm. Il est revenu en novembre, avec de quoi effacer le dossier
personnel, puis en 2026 : le 11 mai, il a publié 84 versions des paquets TanStack en six minutes.

## Comment se défendre

- **Ne laisse rien se lancer à l'installation d'un paquet.** npm 12 le fait tout seul : `npm --version`. Avant, il faut
  `npm config set ignore-scripts true`.
- **Attends quelques jours avant une nouvelle version** : la plupart de ces vers sont trouvés en quelques heures. Avec npm 11.10 ou plus récent :
  `npm config set min-release-age 7`.
- **Ne laisse pas de jeton dans un fichier.** `gh auth status` dit où est celui de GitHub : `keyring` vaut mieux qu'un fichier. Pour Git, utilise
  `git-credential-libsecret` plutôt que `store`. Pour AWS, `aws sso login` donne des clés qui durent quelques heures.
- **Des jetons qui peuvent peu de choses**, pour quelques jours, chacun pour un seul usage. Pour npm, jamais l'option qui se passe du deuxième facteur.
- **Travaille dans un conteneur** (`toolbox`, un dev container) qui n'a pas ton dossier personnel dedans.

**Ce que fait Tracewarden :** le noyau retient le programme un instant quand il ouvre un de ces fichiers, le temps de savoir qui il est. Puis il le
laisse continuer : rien n'est bloqué. Le même programme est signalé une fois toutes les dix minutes pour chaque fichier.
Sur Windows, il demande à Windows d'écrire qui les ouvre dans son journal d'événements, et l'y lit.

**Ce qu'il ne voit pas :** un programme qui se met dans le dossier où Claude Code, Codex ou Cursor installe ses versions, dans ton dossier personnel. `node` qui lit le jeton de npm et rien d'autre, comme `npm` le fait à chaque commande. Ce qui est dans les variables de ton
terminal, ou dans le `.env` d'un projet. Les fichiers que tu as mis ailleurs, avec `KUBECONFIG` par exemple.

## Essayer chez soi

Sur ta propre machine, avec des fichiers qui n'ouvrent rien :

1. Si tu n'as pas de `~/.git-credentials`, fais-en un faux : `echo test > ~/.git-credentials`, et attends 30 secondes, le temps qu'il soit
   trouvé.
2. `cat ~/.git-credentials > /dev/null` : TW-FIL-017 tout de suite dans `tracewarden watch`, avec `/usr/bin/cat`.
3. Pour TW-FIL-019, trois sortes en une minute. Fais-en deux de plus : `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, et si tu n'as pas de
   `~/.pypirc`, `echo test > ~/.pypirc`. Attends 30 secondes, puis :

   ```sh
   tail -c 1 ~/.git-credentials ~/.ssh/id_tw_test ~/.pypirc > /dev/null
   ```

4. Enlève **seulement ce que tu as créé** : `rm ~/.ssh/id_tw_test*`, puis chaque faux fichier.

## Pour aller plus loin

- [Ne révoque pas encore ce jeton, par le SANS Internet Storm Center](https://isc.sans.edu/diary/Dont+Revoke+That+Token+Yet+Inside+the+keyvcacheable+npm+Worm/33218/)
- [GitLab à propos du ver qui efface les dossiers personnels](https://about.gitlab.com/blog/gitlab-discovers-widespread-npm-supply-chain-attack/)
- [À propos des jetons de npm](https://docs.npmjs.com/about-access-tokens)
- [Symantec sur le voleur qui cherche les assistants de code](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting)
- `docs/adr/0028-tokens-of-developers.md` : quels fichiers, et pourquoi `node` est un cas difficile
- `docs/adr/0055-what-thieves-take-today.md` : la même chose pour les assistants de code
