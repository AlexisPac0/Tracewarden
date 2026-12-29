# Portefeuilles et sessions ouvertes

Pour les alertes TW-FIL-021 et TW-FIL-022.

## Ce qui s'est passé

Un programme qui n'a pas de raison de le faire a ouvert un fichier qui contient de l'argent, ou qui te garde connecté. L'alerte nomme le programme et le fichier.

| Alerte | Ce qui a été lu | Ce que ça ouvre |
| --- | --- | --- |
| TW-FIL-021 | Un portefeuille de cryptomonnaies : un programme comme Bitcoin Core, Electrum, Exodus ou Monero, ou une extension du navigateur comme MetaMask ou Phantom | Tes cryptomonnaies, une fois son mot de passe deviné, ou tout de suite s'il n'en a pas. Personne ne peut te les rendre |
| TW-FIL-022 | Ce qui te garde connecté à Discord, Telegram, Steam, Signal ou Slack | Ton compte, sans ton mot de passe ni ton deuxième facteur. Tes amis reçoivent alors des messages de toi |

Sais-tu pourquoi ? Les raisons honnêtes :

- tu utilises le programme lui-même, mais depuis ton dossier personnel ou une archive, où Tracewarden ne le connaît pas ;
- tu utilises un autre programme pour le même compte, ou un qui modifie Discord ;
- tu as fait une sauvegarde, ou copié ton dossier personnel.

Dans ce cas, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme pourra le faire, et rien d'autre, tant que son fichier ne change pas. Aucun script ne peut être approuvé pour ça. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[secrets]
allow = ["/home/alice/Applications/monero-gui"]
```

Sous Windows, c'est `C:\ProgramData\Tracewarden\config.toml`, et un chemin s'écrit entre apostrophes simples. **N'y mets jamais `python`, `node`, `bash` ou `powershell`** : un voleur s'en sert aussi.

**Si tu ne sais pas, agis maintenant, depuis un autre appareil :**

1. Coupe le réseau de cette machine, avec le bouton de l'application ou avec `tracewarden internet off` : `tracewarden learn network-cut`.
2. **Un portefeuille : déplace d'abord tes cryptomonnaies.** Crée un nouveau portefeuille sur un autre appareil, avec de nouveaux mots secrets, et envoies-y tout. Changer le mot de passe de l'ancien ne protège rien : le voleur en a une copie que
   l'ancien mot de passe ouvre.
3. **Discord, Slack** : change le mot de passe de Discord, ce qui ferme toutes les sessions ; dans Slack, déconnecte toutes les autres sessions.
4. **Telegram, Signal** : sur ton téléphone, dans les réglages, regarde les appareils, et retire-les tous sauf le téléphone.
5. **Steam** : dans ton compte, sur son site, déconnecte tous les appareils, puis change le mot de passe.
6. Dis à tes amis qu'un message de toi avec un lien ou un service à demander ne vient pas de toi.
7. Qu'as-tu installé en dernier ? Un jeu, un programme de triche, un outil trouvé dans une vidéo, un programme que quelqu'un t'a envoyé à essayer.

## Comment marche l'attaque

Les mêmes voleurs qui prennent les mots de passe du navigateur prennent ça au passage : les fichiers sont au même endroit chez tout le monde, et à toi de les lire, donc à eux aussi.

- [T1005](https://attack.mitre.org/techniques/T1005/) et [T1657](https://attack.mitre.org/techniques/T1657/) : le portefeuille est copié entier. Son mot de passe est ensuite deviné sur une machine faite pour, tranquillement, et l'argent part.
- [T1528](https://attack.mitre.org/techniques/T1528/) : un programme qui reste connecté garde un jeton dans un fichier. Copié ailleurs, on le prend pour toi. Ton mot de passe n'a jamais été demandé, donc ton deuxième facteur non plus.

**Dans la vraie vie :** un compte Discord volé envoie « un jeu à essayer » à tous ses amis, qui lui font confiance. C'est comme ça que les suivants se font avoir.

## Comment se défendre

- **Garde ce qui compte dans un portefeuille qui est un appareil à lui seul** (Ledger, Trezor) : ce qui signe n'en sort jamais, et un fichier volé sur le PC n'ouvre rien.
- **N'écris jamais les mots secrets d'un portefeuille sur le PC** : ni fichier texte, ni photo, ni note dans un cloud. Sur du papier.
- **Un long mot de passe sur le portefeuille**, qui ne sert nulle part ailleurs : c'est tout ce qui reste une fois le fichier volé.
- Dans Telegram, un code local verrouille ce fichier (Paramètres, Confidentialité et sécurité).
- Regarde de temps en temps les sessions ouvertes de ces comptes, et ferme celles que tu ne connais pas.

**Ce que fait Tracewarden :** le noyau retient le programme un instant quand il ouvre un de ces fichiers, le temps de savoir qui il est. Il le laisse continuer : rien n'est bloqué. Sous Windows, il demande à Windows d'écrire dans son journal qui les ouvre, et le lit là. Si
le programme va aussi sur Internet, c'est une autre alerte, critique : `tracewarden learn secrets-that-leave`. C'est aussi ce qui peut l'arrêter.

**Ce qu'il ne voit pas :** les portefeuilles qui sont des extensions de Firefox, dont les dossiers ont un nom différent sur chaque machine. Un portefeuille ou un programme dans un dossier que tu as choisi. Une mauvaise extension, ou un faux portefeuille : c'est ce que tu y tapes qui est volé.

## Essayer chez soi

Sur ta propre machine, avec un faux portefeuille qui ne contient rien :

1. Si tu n'utilises pas Bitcoin Core : `mkdir -p ~/.bitcoin && echo test > ~/.bitcoin/wallet.dat`, et attends 30 secondes, le temps qu'il soit trouvé.
2. `cat ~/.bitcoin/wallet.dat > /dev/null` : TW-FIL-021 tout de suite dans `tracewarden watch`, avec `/usr/bin/cat`.
3. Supprime-le : `rm ~/.bitcoin/wallet.dat && rmdir ~/.bitcoin`.

## Pour aller plus loin

- [Symantec sur un voleur qui prend les portefeuilles, les sessions et les clés des assistants de code](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting) (en anglais)
- [Check Point sur le même](https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/) (en anglais)
- `docs/adr/0055-what-thieves-take-today.md` : quels fichiers, et quels programmes sont laissés de côté
