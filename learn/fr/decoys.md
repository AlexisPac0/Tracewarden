# Les pièges

Pour les alertes TW-DEC-002 et TW-NET-030.

## Ce qui s'est passé

Un programme a ouvert un faux secret, que Tracewarden a posé dans ton dossier personnel quand tu l'as demandé. Ce fichier n'ouvre rien, et rien n'a de raison de le lire : celui qui le fait est en train de fouiller tes fichiers.

| Alerte | Ce qui s'est passé | Quoi en penser |
| --- | --- | --- |
| TW-DEC-002 | Un programme a ouvert un piège | Élevé : est-ce que c'est toi ? Sinon, quelque chose cherche tes mots de passe |
| TW-NET-030 | Le même programme est aussi allé sur Internet | Critique : agis d'abord, cherche la raison après |

Sais-tu pourquoi ? Les raisons honnêtes :

- tu as ouvert le fichier toi-même, pour voir ;
- tu as cherché un mot dans tous tes documents, avec `grep` ou un éditeur, ou tu l'as demandé à un assistant de code ;
- une sauvegarde, un antivirus ou un outil qui copie tes documents dans un cloud, que Tracewarden ne connaît pas.

Pour ces derniers, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme pourra ouvrir les pièges, et rien d'autre d'important. Ce qui est autorisé dans `[secrets] allow`, dans la configuration, peut les ouvrir aussi.

**Si tu ne sais pas, agis maintenant, depuis un autre appareil :**

1. Coupe le réseau de cette machine, avec le bouton de l'application ou avec `tracewarden internet off` : `tracewarden learn network-cut`.
2. Regarde les alertes juste avant et juste après : ce qui fouille tes fichiers lit souvent aussi le navigateur. `tracewarden learn stolen-secrets` dit alors quoi faire.
3. **Tu gardes de vrais mots de passe dans un fichier ?** Ils sont lus aussi : change-les, ceux de ta messagerie et de ta banque d'abord.
4. Qu'as-tu installé en dernier ? Un jeu cracké, un paquet, une extension de ton éditeur, une commande copiée d'une page.

## Comment marche l'attaque

Un voleur de mots de passe sait où les navigateurs et les portefeuilles gardent les leurs. Pour le reste, il cherche : beaucoup de gens écrivent leurs mots de passe dans un fichier, et lui donnent un nom qui le dit.

- [T1083](https://attack.mitre.org/techniques/T1083/) : il fait la liste des fichiers du dossier personnel, et garde ceux dont le nom contient `pass`, `seed`, `wallet` ou `key`.
- [T1552.001](https://attack.mitre.org/techniques/T1552/001/) : il les ouvre, ou cherche dans chaque petit fichier ce qui a la forme d'une clé.
- [T1041](https://attack.mitre.org/techniques/T1041/) : il envoie tout, sans regarder. Quelqu'un trie plus tard.

**Dans la vraie vie :** en 2025, une version volée de Nx, un outil pour développeurs, demandait aux assistants de code de ses victimes de trouver ces fichiers pour elle.

Un piège retourne la situation. Le programme ne peut pas savoir quel fichier est faux avant de l'ouvrir, et c'est là qu'on le voit.

## Comment se défendre

- **Pose les pièges**, dans ta propre session et sans `sudo` :

  ```sh
  tracewarden decoys put
  ```

  Trois fichiers sont écrits : de faux mots de passe et une fausse clé de portefeuille dans tes documents, et les fausses clés d'un compte Amazon dans tes téléchargements. Un fichier à toi n'est jamais remplacé. `tracewarden decoys` en donne la liste, et `tracewarden decoys remove` les enlève.
- **N'écris jamais dedans.** Ce que tu y écris en fait un fichier à toi, et plus personne ne le surveille.
- **Garde tes vrais mots de passe dans un gestionnaire**, jamais dans un fichier : Bitwarden, KeePassXC, ou celui de ton navigateur avec un mot de passe principal.
- Dis à ceux qui partagent ce compte que ces fichiers sont faux.

**Ce que fait Tracewarden :** chaque piège finit par un mot qui porte une marque, calculée à partir du reste du mot. C'est ce qui distingue un piège d'un fichier à toi qui a le même nom, et qui n'est pas surveillé. La recherche de ton bureau, OneDrive et l'antivirus de Windows sont laissés de côté, car ils lisent tous les fichiers. Rien n'est
arrêté pour un piège seul.

**Ce qu'il ne voit pas :** un programme qui ne prend que ce qu'il connaît, et ne cherche jamais ; les autres alertes le disent. Un programme qui cherche autre chose, des photos ou des documents Word. Et un programme fait contre Tracewarden, qui peut lui demander où sont les pièges, comme toi.

## Essayer chez soi

Sur ta propre machine. Rien ici n'est un secret :

1. `tracewarden decoys put`, et attends 30 secondes, le temps qu'ils soient trouvés.
2. `cat ~/Documents/passwords.txt > /dev/null` : TW-DEC-002 tout de suite dans `tracewarden watch`, avec `/usr/bin/cat`. Le nom du fichier est dans la langue de ta session, et `tracewarden decoys` le donne : en français, « mots de passe.txt ».
3. Le même programme est signalé une fois en dix minutes pour chaque fichier : prends-en un autre pour être prévenu de nouveau tout de suite.

## Pour aller plus loin

- [Un voleur qui parcourt tout le disque à la recherche de ces fichiers](https://isc.sans.edu/diary/30262), par un analyste du SANS Institute (en anglais)
- [Le vol par Nx, par Socket](https://socket.dev/blog/nx-packages-compromised) (en anglais)
- `docs/adr/0056-false-secrets.md` : où sont les pièges, comment ils sont reconnus, et pourquoi aucun n'arrête un programme
