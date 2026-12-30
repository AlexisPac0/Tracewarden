# Les commandes que les intrus donnent à Windows

Pour les alertes TW-WIN-009, TW-WIN-011, TW-WIN-012, TW-WIN-016 et TW-WIN-019.

## Ce qui s'est passé

On a demandé à un programme de Windows quelque chose que les programmes honnêtes demandent rarement. L'alerte montre la commande entière, qui l'a donnée,
et quel programme l'a lancée. **Lis d'abord la commande** : elle dit presque tout.

- **TW-WIN-012, les sauvegardes ont été effacées.** Si ce n'est pas toi, un rançongiciel va sans doute chiffrer tes fichiers. Garde le bouton
  d'alimentation appuyé jusqu'à l'extinction, puis débranche le disque de sauvegarde.
- **TW-WIN-011, quelqu'un a pris les mots de passe.** Coupe le réseau. Depuis un autre appareil, change le mot de passe de ce PC, puis ceux des comptes
  où tu étais connecté.
- **TW-WIN-009, téléchargé et lancé aussitôt.** Regarde l'adresse dans la commande. Si tu ne la connais pas, coupe le réseau.
- **TW-WIN-016, un document a ouvert une ligne de commande.** Ferme le document, ne l'ouvre plus, et garde-le : c'est la preuve.
- **TW-WIN-019, une commande cachée.** L'alerte la montre décodée. Si elle parle d'un programme que tu viens d'installer, tout va sans doute bien.

**C'était toi ?** Installer des outils de développeur, ou suivre un guide qui dit de coller une commande, donne la même chose.

## Comment marche l'attaque

Les outils sont déjà là : PowerShell, `mshta`, `certutil`, `vssadmin`. Ils sont signés par Microsoft, donc un antivirus les laisse tourner
([T1218](https://attack.mitre.org/techniques/T1218/)). C'est ce qu'on leur demande qui fait l'attaque.

Tout commence souvent par un document ([T1204.002](https://attack.mitre.org/techniques/T1204/002/)), ou par une page web qui dit « appuie sur Windows et R, puis colle
ceci » pour prouver que tu es humain. La commande télécharge un programme et le lance depuis la mémoire. La suivante copie la mémoire de LSASS, qui contient les
mots de passe de la session ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). La dernière efface les copies de sauvegarde, pour que rien ne puisse être
récupéré ([T1490](https://attack.mitre.org/techniques/T1490/)), puis les fichiers sont chiffrés.

**En vrai :** WannaCry, en 2017, lançait `vssadmin delete shadows` et désactivait la réparation de Windows avant de réclamer de l'argent.

## Comment se défendre

- Ne colle jamais une commande donnée par une page web dans la fenêtre Exécuter ou dans un terminal, sauf si tu sais ce que fait chaque mot.
- Laisse désactivées, comme elles le sont, les macros des documents reçus par mail.
- Garde une sauvegarde sur un disque qui n'est pas branché.
- Active la protection de LSASS : dans Sécurité Windows, Sécurité des appareils, Isolation du noyau. `tracewarden audit` dit si elle est active.

**Ce que fait Tracewarden :** Windows écrit chaque programme qui démarre dans son journal d'événements, avec sa commande, une fois que l'installation l'a demandé. Tracewarden
lit la commande, défait les déguisements habituels, et décode ce qu'on a donné à PowerShell en base 64.

**Ce qu'il ne voit pas :** une commande écrite d'une façon qu'il ne connaît pas. Ce qu'une page te fait coller, dans Win+R ou dans PowerShell, a ses propres alertes : `tracewarden learn pasted-commands`. Rien n'est arrêté : il prévient, c'est tout.

## Essayer chez soi

Sur ta propre machine, ces deux-là sont reconnues et ne font rien. La première demande d'effacer les sauvegardes d'un disque qui n'existe pas :

```powershell
cmd /c vssadmin delete shadows /for=Q: /quiet
powershell -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA
```

## Pour aller plus loin

- [LOLBAS](https://lolbas-project.github.io/) : les programmes de Windows dont se servent les intrus, et comment
- [No More Ransom](https://www.nomoreransom.org/) : des outils gratuits contre certains rançongiciels
