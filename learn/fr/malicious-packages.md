# Paquets piégés

Pour TW-SUP-001, TW-SUP-004 et `tracewarden packages`.

## Ce qui s'est passé

- **TW-SUP-001** : un paquet de npm ou de Python qui est sur la liste publique de ceux qui ont été faits pour nuire vient d'être installé. `tracewarden packages` trouve ceux qui étaient déjà là, et dit lequel, dans quelle version et dans quel dossier.
- **TW-SUP-004** : un paquet que la liste ne connaît peut-être pas encore cache ce qu'il lance quand on l'installe, ou chaque fois que Python démarre. Ou il télécharge un programme et le lance. Presque tous les paquets honnêtes disent en clair ce qu'ils lancent.

**Le mal est fait quand il est installé, pas quand il est utilisé.** L'enlever ne suffit donc pas : ce que cette machine pouvait lire à ce moment-là n'est plus secret.

1. **Coupe Internet** s'il a été installé aujourd'hui : **Couper Internet** dans l'application, ou `tracewarden internet off`.
2. **Ne lance plus rien dans ce projet**, et ferme l'éditeur où il est ouvert.
3. **Depuis un autre appareil**, reprends ce qu'il pouvait lire : les jetons de npm et de GitHub d'abord, parce que les vers s'en servent pour continuer ; puis les clés SSH et celles des clouds, et les mots de passe du navigateur. `tracewarden learn developer-tokens` dit où est chacun.
4. Cherche ce qui est resté : **Chercher ce qui le relancerait** sous chaque alerte de ce moment-là, puis `sudo tracewarden hunt`.
5. Enlève le paquet : supprime tout le `node_modules` ou tout l'environnement, mets une version honnête dans ton projet, et réinstalle.
6. Si tu publies des paquets, regarde ce qui a été publié en ton nom.

**Pour TW-SUP-004, regarde d'abord** : ouvre le fichier que l'alerte nomme, sans le lancer. Qui a fait ce paquet, depuis quand est-il connu, et pourquoi cacherait-il ça ? Pas de bonne réponse : fais les six étapes.

**Cette version seulement** veut dire que le paquet est honnête, et que quelqu'un d'autre a publié cette version. Les autres vont bien.

**La version est `0.0.1-security` ?** npm a mis un paquet vide à la place d'un mauvais : rien n'a été lancé. Mais quelque chose a demandé ce nom : cherche quoi, et enlève-le.

**Tu ne le connais pas ?** Il est presque toujours venu avec un autre : `npm ls NAME` ou `pip show NAME` dit lequel.

## Comment marche l'attaque

- [T1195.002](https://attack.mitre.org/techniques/T1195/002/) : un voleur prend le compte de ceux qui font un paquet connu, et publie une version avec un script dedans. Tous ceux qui installent dans les heures qui suivent le lancent.
- [T1195.001](https://attack.mitre.org/techniques/T1195/001/) : ou en publie un dont le nom est presque le bon, ou qu'un assistant de code invente.
- [T1059.007](https://attack.mitre.org/techniques/T1059/007/) : `npm install` lance les scripts de chaque paquet, et `pip install` aussi pour certains. Personne n'a besoin d'ouvrir quoi que ce soit. npm 12 demande d'abord ; les plus anciens, que la plupart des systèmes ont encore, non.
- [T1546.018](https://attack.mitre.org/techniques/T1546/018/) : un fichier `.pth` au milieu des paquets de Python a des lignes qui sont lancées chaque fois que Python démarre, même dans un autre projet.
- [T1027](https://attack.mitre.org/techniques/T1027/) : ce qui est lancé est brouillé, pour que celui qui l'ouvre ne voie rien.

**Dans la vraie vie :** le 18 décembre 2026, une seule personne a mis quatorze paquets sur PyPI en une demi-heure, avec quatre comptes, pour ceux qui écrivent des portefeuilles de cryptomonnaie. Ils prenaient les jetons, les clés et les portefeuilles dès qu'on s'en servait, et ils ont disparu deux heures après. La même année, un ver qui a pris le compte de ceux qui font `keyv` est entré dans plus d'un
millier de paquets de npm.

## Comment se défendre

- **Attends quelques jours avant de prendre une nouvelle version.** La plupart sont trouvées en quelques heures : `npm config set min-release-age 7`, ou `uv` avec `exclude-newer`.
- Coupe les scripts, et autorise-les pour ceux qui en ont besoin : `npm config set ignore-scripts true`.
- Garde le fichier qui dit les versions exactes (`package-lock.json`, `uv.lock`) et installe avec `npm ci`.
- Donne peu aux jetons : seulement lire, et pour quelques semaines.
- Installe dans un conteneur ce que tu veux juste essayer.

**Ce que fait Tracewarden :** il regarde chaque paquet dans la seconde où il arrive, quel que soit celui qui l'installe : toi, un éditeur ou un assistant de code.

- Il compare son nom et sa version avec la liste, si tu l'as téléchargée : `tracewarden packages --update`. Elle contient ceux que connaît l'[OpenSSF](https://github.com/ossf/malicious-packages), environ 250 000 noms. **`tracewarden packages --daily on`** la télécharge chaque jour quand ta session est ouverte, et te prévient si un de tes paquets y est ajouté : la plupart sont reconnus comme mauvais des heures après leur installation. Rien n'est téléchargé sans que tu le demandes. **Rien sur cette machine n'est envoyé**, pas même le nom de tes paquets.
- Il regarde ce que le paquet lance à l'installation, sans le lancer. Pas besoin de liste pour ça.

Au moment de l'attaque, ce sont d'autres alertes qui parlent : un programme qui lit tes jetons, un autre qui va ensuite sur Internet, un script qui se cache. Voir `tracewarden learn developer-tokens`.

**Ce qu'il ne voit pas :**

- un paquet que personne n'a encore signalé, et dont le script ne cache rien, ou qui attend qu'on s'en serve ;
- celui que `pnpm` ou `uv` reprend de ce qu'ils avaient déjà, au moment où il est installé. `tracewarden packages` et la liste de chaque jour le trouvent ;
- sous Windows, celui qui est installé dans un nouveau dossier placé directement dans ton dossier personnel, pendant la première demi-minute ;
- celui qui a déjà été enlevé ;
- ceux de Rust, Go, Ruby, Java et de l'AUR, et les extensions des éditeurs.

## Essayer chez soi

1. `tracewarden packages --update` télécharge la liste, puis dit combien de paquets ont été comparés.
2. Fais-en un qui a le nom d'un paquet de la liste, et qui ne fait rien :

   ```sh
   mkdir -p ~/tw-test/node_modules/x && cd ~/tw-test
   name=$(grep -m1 -A1 '^npm:' ~/.local/share/tracewarden/malicious-packages.txt | tail -1 | cut -d' ' -f1)
   echo "{\"name\":\"$name\",\"version\":\"1.0.0\"}" > node_modules/x/package.json
   tracewarden packages ~/tw-test
   ```

   TW-SUP-001 arrive en quelques secondes. Juste après le téléchargement, attends une minute : c'est le temps entre deux regards sur la liste.

3. `rm -r ~/tw-test`.

## Pour aller plus loin

- [Quatorze paquets, quatre comptes, par OX Security](https://www.ox.security/blog/one-actor-four-pypi-accounts-fourteen-wallet-themed-packages-steal-credentials-on-import/)
- [Le ver qui a pris keyv, par DevOps.com](https://devops.com/best-of-2026-fast-moving-shai-hulud-attack-infects-npm-packages-with-2-billion-monthly-downloads)
- [MITRE ATT&CK, Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/)
- `docs/adr/0065-malicious-packages.md` : d'où vient la liste, et `docs/adr/0070-packages-as-they-are-installed.md` : comment ils sont regardés
