# Les programmes téléchargés

Pour l'alerte TW-EXE-026.

## Ce qui s'est passé

Un programme qui vient d'Internet a démarré pour la première fois. `target.downloaded_from` est le site d'où il vient, si ton navigateur l'a écrit. Tracewarden le dit une fois pour chaque programme, et encore une fois quand il change.

Ce n'est pas le signe de quelque chose de mauvais : tu viens peut-être de le télécharger. **C'est le moment de se poser une question : est-ce le site de ceux qui font ce programme ?**

- **Oui, et je l'ai cherché moi-même.** Tout va bien.
- **Je l'ai trouvé dans une publicité, une vidéo, un message, ou sur une page de GitHub que je ne connaissais pas.** Relis l'adresse, lettre par lettre. La page du vrai programme est sur son site officiel, ou dans Wikipédia.
- **On me l'a envoyé**, quelqu'un qui propose un travail, ou qui veut que j'essaie son jeu. C'est la plus vieille ruse des voleurs, et elle marche bien.
- **Je n'ai rien téléchargé.** Autre chose l'a fait.

**Dans le doute, agis tout de suite : un voleur de mots de passe met quelques secondes.**

1. Clique sur **Arrêter ce programme**, sous l'alerte.
2. Clique sur **Couper Internet**, ou lance `tracewarden internet off`.
3. Clique sur **Chercher ce qui le relancerait**, sous l'alerte.
4. S'il a tourné plus d'un instant, change tes mots de passe **depuis un autre appareil**, celui de tes mails d'abord, et ferme les sessions ouvertes de tes comptes.

## Comment marche l'attaque

- [T1204.002](https://attack.mitre.org/techniques/T1204/002/) : quelqu'un lance le fichier lui-même. Il n'y a besoin d'aucune faille, et le navigateur a fait son travail.
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/) : il a le nom et l'icône d'un programme connu, et installe souvent le vrai aussi, pour que rien ne paraisse bizarre.
- [T1608.006](https://attack.mitre.org/techniques/T1608/006/) : la fausse page arrive en premier dans les résultats de recherche, parce que quelqu'un a payé pour ça, ou l'a remplie des bons mots.

**Dans la vraie vie :** le 22 novembre 2026, 214 comptes GitHub ont été créés en 39 minutes. Deux jours après, ils avaient 215 pages de faux programmes pour Windows, avec de fausses étoiles. Elles menaient à un voleur de mots de passe. GitHub en a supprimé 213 en quatre jours, et des centaines d'autres sont venues après.

## Comment se défendre

- **Va sur le site, pas dans les résultats de recherche.** Tape l'adresse, ou prends-la dans Wikipédia.
- **Sur Linux, prends-le dans ton système** : les paquets de Fedora, ou Flathub. Quelqu'un les a regardés.
- Sur Windows, regarde qui l'a signé : clic droit, **Propriétés**, **Signatures numériques**. `winget install` prend l'adresse dans une liste qui est surveillée.
- Les étoiles de GitHub se vendent par milliers. Regarde l'âge du compte, et ce qu'il a d'autre.
- Un fichier qui arrive dans une archive avec un mot de passe, « pour éviter les fausses alertes », se cache des antivirus.

**Ce que fait Tracewarden :** sur Windows, les navigateurs écrivent à côté de chaque fichier d'où il vient. La première fois qu'un tel programme, un script ou un installateur démarre, Tracewarden demande à Windows qui l'a signé, et ne dit rien si Windows le connaît.
Sur Linux, rien ne distingue un auteur honnête d'un autre : chaque programme nouveau dans le dossier de tes téléchargements est donc signalé. Aucun grand navigateur n'y écrit l'adresse. Firefox la dit au bureau : l'application et `tracewarden story` la lui demandent.

**Ce qu'il ne voit pas :**

- sur Linux, un programme que tu as sorti du dossier de tes téléchargements avant de le lancer, ou qu'une commande est allée chercher ;
- sur Windows, celui qu'un vieux logiciel a sorti d'une archive sans dire d'où il venait ;
- si le programme est mauvais. Les voleurs achètent ou volent aussi des signatures.

## Essayer chez soi

Sur ta propre machine, avec un programme qui ne fait rien. Sur Linux :

1. `cp /usr/bin/true ~/Downloads/tw-test && ~/Downloads/tw-test`, dans le dossier où ton navigateur met ce que tu télécharges.
2. TW-EXE-026 arrive aussitôt dans `tracewarden watch`. Relance-le : plus rien.
3. `rm ~/Downloads/tw-test`.

Sur Windows, télécharge un petit outil que personne n'a signé, et lance-le.

## Pour aller plus loin

- [Comment 214 comptes ont fait 215 faux programmes, par BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-flood-github-with-fake-windows-apps-in-clickfix-attacks/)
- [292 fausses pages de GitHub, par Arctic Wolf](https://arcticwolf.com/resources/blog/fake-github-repositories-deliver-boryptgrab-lineage-infostealer/)
- [MITRE ATT&CK, Masquerading](https://attack.mitre.org/techniques/T1036/)
- `docs/adr/0064-downloaded-programs.md` : ce qui est regardé, et ce qui ne l'est pas
