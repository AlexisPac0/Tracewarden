# Mineurs de cryptomonnaie

Pour les alertes TW-EXE-013 et TW-EXE-023.

## Ce qui s'est passé

Un programme fait travailler ton processeur pour gagner de la cryptomonnaie, au profit de la personne qui l'a mis là. Les pièces sont pour elle ; le PC lent, le ventilateur qui ne s'arrête jamais et l'électricité sont pour toi.

| Alerte | Ce qui s'est passé | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-EXE-013 | Un programme mine : sa commande, son nom ou sa mémoire le dit | Élevée : si tu ne mines pas, quelqu'un d'autre le fait |
| TW-EXE-023 | Un programme placé dans un cache, des réglages ou un dossier temporaire a pris un quart du processeur pendant dix minutes, en étant connecté à Internet | Moyenne : un mineur qui se cache fait ça, un gros installateur aussi |

**Tu mines toi-même ?** Clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Pour tous les mineurs d'un dossier à toi, dans la configuration :

```toml
[mining]
allow = ["/home/alice/miners"]
```

**Si ce n'est pas toi :**

1. **Arrête-le** : **Arrêter ce programme** sous l'alerte, ou `tracewarden stop` avec son numéro. Sur Linux, il est seulement mis en pause, donc rien ne le relance pendant que tu cherches le reste : `tracewarden learn stopped-programs`.
2. **Cherche ce qui le relance.** Un mineur vient toujours avec quelque chose qui le fait : `sudo tracewarden hunt` montre ce qui démarre tout seul et ce qui y est étrange. Supprime ça d'abord, puis le fichier.
3. **Regarde les alertes juste avant.** Un mineur vient rarement seul : les mêmes personnes laissent un voleur de mots de passe à côté. Si une alerte dit qu'un mot de passe a été lu, `tracewarden learn stolen-secrets` dit quoi faire.
4. **Trouve par où il est entré.** Sur un PC : un jeu piraté, une fausse mise à jour, une commande copiée depuis une page. Sur un serveur : un service ouvert à tous, un mot de passe SSH faible, une faille qu'une mise à jour corrige.

## Comment marche l'attaque

- [T1496](https://attack.mitre.org/techniques/T1496/) : un PC rapporte quelques centimes par jour. Dix mille, que d'autres paient, font un salaire.
- Ils minent du **Monero**, la plupart du temps : ça se fait sans carte graphique, et personne ne peut suivre où vont les pièces.
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/) : le programme prend le nom d'un morceau du système, comme `kworker` ou `svchost.exe`, et vit là où personne ne regarde.
- Les plus prudents ne prennent qu'une partie du processeur, ou s'arrêtent dès que tu ouvres le gestionnaire des tâches.

**Dans la vraie vie :** en juillet 2026, Palo Alto a décrit une campagne qui donnait deux programmes à la fois à des particuliers et à de petites entreprises : Vidar, un voleur de mots de passe, et XMRig, un mineur. Le premier a fini en une minute ; le second reste.

**Pourquoi sa mémoire le trahit.** Monero a été fait pour que les PC ordinaires minent aussi bien que des machines spéciales : chaque étape lit quelque part dans une table de 2080 Mio. Sans cette table en mémoire, miner est jusqu'à huit fois plus lent, et ne rapporte rien. Un mineur peut cacher son nom et ses réglages, mais pas ça.

## Comment se défendre

- **Fais les mises à jour**, surtout sur un serveur : la plupart des mineurs y entrent par une faille corrigée depuis des semaines.
- **Installe depuis ta distribution, le Microsoft Store ou le site de l'éditeur.** Un jeu gratuit là où il ne devrait pas l'être se paie autrement.
- **Ne coupe pas l'antivirus** parce qu'une page le demande : Windows Defender connaît la plupart des mineurs.
- Un ventilateur qui ne s'arrête jamais alors que rien n'est ouvert mérite un coup d'œil, même sans alerte.

**Ce que fait Tracewarden :** il regarde la commande et le nom de chaque programme qui démarre et, chaque minute, qui prend le processeur. Sur Linux, il regarde aussi la forme de la mémoire de ceux qui en prennent beaucoup, jamais ce qu'il y a dedans. Sur Windows, il reconnaît un mineur dont le fichier a été renommé grâce à ce que son éditeur a écrit dedans. Rien n'est arrêté
tant que tu ne le demandes pas.

**Ce qu'il ne voit pas :** un mineur dans une page de ton navigateur, un mineur qui n'utilise que la carte graphique et n'en dit rien, et celui qui prend moins d'un quart du processeur depuis un endroit ordinaire, sur Windows.

## Essayer chez soi

Sur ta propre machine. Ceci ne mine rien :

`python3 -c pass --donate-level=1`, et TW-EXE-013 arrive aussitôt dans `tracewarden watch`. Seuls les mineurs ont cette option. Sur Windows, la même chose avec `python`.

## Pour aller plus loin

- [La campagne avec un voleur et un mineur, par Unit 42](https://unit42.paloaltonetworks.com/vidar-stealer-xmrig-miner-campaign-analysis/)
- [Ce que fait un mineur quand il entre, étape par étape](https://isc.sans.edu/diary/28520), par un membre du SANS Institute
- [Pourquoi Monero a besoin de toute cette mémoire](https://github.com/tevador/RandomX/blob/master/doc/design.md), par ceux qui l'ont voulu ainsi
- `docs/adr/0058-mining.md` : comment chaque mineur est reconnu, et ce qui a été laissé de côté
