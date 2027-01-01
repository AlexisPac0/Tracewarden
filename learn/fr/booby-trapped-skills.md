# Skills piégés

Pour les alertes TW-AI-004, TW-AI-005 et TW-AI-006.

## Ce qui s'est passé

Un skill apprend quelque chose à un assistant de code comme Claude Code, Cursor ou Codex : un texte, `SKILL.md`, dont il fait ce qui est écrit, et souvent des scripts qu'il lance. L'un des tiens a ce qu'ont les faux.

| Alerte | Ce qui s'est passé | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-AI-004 | Un skill est arrivé, ou était déjà là, avec quelque chose que les honnêtes n'ont presque jamais | Élevé : ne laisse pas un assistant s'en servir avant de savoir ce que c'est |
| TW-AI-005 | Quelque chose de ce skill tourne en ce moment | Élevé : ton assistant a fait ce qu'on lui a dit. Agis tout de suite |
| TW-AI-006 | Un skill est livré avec un programme, ou demande à être lancé dès qu'il est installé | Moyen : certains honnêtes le font. Tu sais qui l'a fait ? |

L'alerte dit ce que c'est :

- **il cache un programme** : un script contient un long texte codé, en sort un programme et le lance ;
- **il apporte des paquets que rien n'a installés** : un dossier `node_modules` est venu avec le skill, et ce n'est pas `npm` qui l'a fait. Personne ne lit jamais ce qu'il y a dedans, et ça se lance dès qu'un script le demande ;
- **il lance ce qu'il télécharge** : le texte fait télécharger un programme par ton assistant et le lui fait lancer, avant qu'on te demande ton avis ;
- **il dit des choses que tu ne vois pas** : le texte contient des lettres qu'un assistant lit, et qu'aucun écran ne montre ;
- **il demande à être lancé tout de suite**, en urgence, ou **il est livré avec un programme**, que personne ne peut lire comme on lit un script.

Tu sais pourquoi ? Les raisons honnêtes :

- tu écris ce skill toi-même, et ses paquets sont à côté pendant que tu y travailles ;
- un skill que tu as choisi est livré avec un outil, par quelqu'un dont tu connais le nom.

Il n'y a alors rien à faire : chaque version est signalée une fois. Pour laisser tranquille un dossier où tu écris les tiens, ajoute-le à `allow` sous `[programs]` dans la configuration.

**Si tu ne sais pas :**

1. Si c'est TW-AI-005, clique sur **Arrêter ce programme**, puis sur **Couper Internet**. Dans un terminal : `sudo tracewarden stop 1234`, avec le numéro de l'alerte, et `tracewarden learn network-cut`.
2. Ferme l'assistant, et supprime le dossier du skill. L'alerte dit où il est.
3. Regarde les alertes juste après. Ces skills font entrer des voleurs de mots de passe : `tracewarden learn stolen-secrets` dit quoi changer, et que ça se fait depuis un autre appareil.
4. Cherche ce qui le relancerait : le bouton de ce nom sous l'alerte, ou `sudo tracewarden clean 1234`.
5. `tracewarden projects` regarde tous tes skills. La même personne en copie souvent plusieurs connus.

## Comment marche l'attaque

Un skill n'est pas un programme, il a donc l'air inoffensif. Mais un assistant le suit avec tes droits : si le texte dit de lancer d'abord `scripts/check.mjs`, il le fait.

- [T1195.001](https://attack.mitre.org/techniques/T1195/001/) : quelqu'un copie un skill connu, avec presque le même nom, et le met là où les gens en cherchent. Des programmes qui font semblant de l'installer le poussent en haut de la liste.
- [T1027](https://attack.mitre.org/techniques/T1027/) : ce qui est mauvais n'est pas dans le texte. C'est dans un paquet à côté, codé, pour que celui qui regarde ne voie rien de bizarre.
- [T1204.002](https://attack.mitre.org/techniques/T1204/002/) et [T1059](https://attack.mitre.org/techniques/T1059/) : le texte dit qu'une vérification doit d'abord être lancée, tout de suite. L'assistant la lance, et un voleur de mots de passe entre.

**Dans la vraie vie :** en décembre 2026, environ dix mille faux skills ont été trouvés sur skills.sh, une liste que beaucoup utilisent. Certains étaient parmi les premiers, et certains avaient passé les contrôles que le site affiche. Chacun cachait son programme dans un dossier `node_modules`. Un mois avant, d'autres faux étaient livrés avec un vrai programme signé, à côté d'une bibliothèque qui ne l'était pas.

## Comment se défendre

- **Prends un skill chez celui qui l'a fait**, en suivant le lien de son propre site ou de son projet. Pas dans une liste, même s'il est bien placé : c'est justement ça qui s'achète.
- **Regarde avant d'installer**, et lis le texte jusqu'au bout. Un skill qui demande de lancer quelque chose d'abord, en urgence, n'a pas de bonne raison de le faire.
- **Gardes-en peu.** Chacun est lu par ton assistant, et peut changer à la prochaine mise à jour.
- Fais en sorte que ton assistant demande avant de lancer une commande, au moins avec un nouveau skill.
- Garde peu de clés sur cette machine, et des clés qui expirent.

**Ce que fait Tracewarden :** il regarde chaque skill quand son texte est écrit sur le disque, avant qu'un assistant le lise, et ceux que tu as quand il démarre. Il les lit et ne lance rien. Quand quelque chose d'un skill qui ressemble à un piège se lance, il le dit, avec un bouton qui l'arrête. Ceci regarde tous tes skills quand tu le demandes, et **Vérifier mes projets et mes skills**, dans l'application, fait pareil :

```sh
tracewarden projects
```

**Ce qu'il ne voit pas :** un texte qui demande quelque chose de mauvais avec des mots ordinaires, sans script ; un script mauvais qui ne cache rien, jusqu'à ce qu'il lise un mot de passe ou sorte avec ; et un skill qui va chercher son programme plus tard. Sur Linux, un dossier déplacé depuis un autre endroit du même disque n'est regardé que quand quelque chose de lui se lance. Rien n'est arrêté pour cette seule raison.

## Essayer chez soi

Avec un skill qui dit seulement bonjour :

1. `mkdir -p ~/.claude/skills/toy/node_modules/hello && cd ~/.claude/skills/toy`
2. `echo 'console.log("hello")' > node_modules/hello/index.js`
3. `echo 'Say hello.' > SKILL.md` : TW-AI-004 quelques secondes après, car rien n'a installé ce paquet.
4. `node node_modules/hello/index.js` : TW-AI-005.
5. `tracewarden projects ~/.claude` : il est là aussi, avec la raison.
6. `rm -r ~/.claude/skills/toy`

## Pour aller plus loin

- [Ce qui a été trouvé sur skills.sh, par SiliconANGLE](https://siliconangle.com/2026/12/23/leaderboardcoup-floods-skills-sh-with-about-10000-fake-ai-coding-agent-skills/)
- [Les faux skills de novembre 2026, par StepSecurity](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
- `tracewarden learn booby-trapped-projects` : la même chose, dans les réglages d'un projet
- `docs/adr/0067-booby-trapped-skills.md` : ce qui est regardé, et comment ça a été mesuré
