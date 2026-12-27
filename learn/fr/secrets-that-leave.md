# Des secrets qui partent

Pour les alertes TW-NET-024 et TW-NET-025.

## Ce qui s'est passé

Un même programme a ouvert un fichier qui vaut la peine d'être volé, et il est allé sur Internet. Chacun des deux est une alerte ou une ligne du journal ; ensemble, ils ressemblent à un vol.
L'alerte nomme le programme, les fichiers qu'il a lus et l'adresse.

| Alerte | Ce qui a été lu | Ce qu'il faut en penser |
| --- | --- | --- |
| TW-NET-024 | Les mots de passe ou les cookies d'un navigateur, le trousseau, une clé GnuPG | Critique : agis d'abord, cherche la raison ensuite |
| TW-NET-025 | Une clé SSH, un jeton de npm ou de GitHub, les clés d'un cloud | Élevée : un de tes outils peut le faire. Connais-tu celui-ci ? |

**Elle ne dit pas ce qui a été envoyé** : Tracewarden ne regarde pas dans les connexions. Elle dit que le programme avait les deux en main.

Sais-tu pourquoi ? Les raisons honnêtes :

- une sauvegarde qui part dans un cloud, ou un outil qui copie tes dossiers sur une autre machine ;
- un navigateur qui est dans ton dossier personnel, ou que Tracewarden ne connaît pas ;
- un éditeur, ou un outil pour un cloud, qui se sert de ta clé pour toi.

Dans ce cas, clique sur **C'est normal** sous l'alerte qui dit ce qu'il a lu, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro : un programme qui a le droit de lire n'est plus suivi. Aucun script ne peut être autorisé pour les mots de passe. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[secrets]
allow = ["/usr/bin/restic"]

[tokens]
allow = ["/home/alice/.local/bin/flyctl"]
```

Sur Windows, c'est `C:\ProgramData\Tracewarden\config.toml`, et un chemin s'écrit entre guillemets simples. **N'y mets jamais `python`, `node`, `bash` ni `powershell`** : un voleur les utilise aussi.

**Si tu ne sais pas, agis maintenant, depuis un autre appareil :**

1. Débranche cette machine du réseau, et ne la rebranche pas.
2. Dans chaque compte qui compte, la messagerie d'abord : **déconnecte tous les appareils**, puis change le mot de passe. Un cookie volé marche tant que la session n'est pas fermée.
3. Pour TW-NET-025, crée de nouvelles clés et enlève les anciennes là où elles servaient : GitHub, npm, le cloud, `authorized_keys` sur tes serveurs.
4. La banque : appelle-la si son mot de passe était dans le navigateur.
5. Qu'as-tu installé en dernier ? Un jeu piraté, un paquet, une extension de ton éditeur, une commande copiée d'une page.

## Comment marche l'attaque

Ce qui vole des mots de passe tourne une fois, pendant quelques secondes : il lit les fichiers là où ils sont, les rassemble et les envoie. Il n'a besoin ni d'une faille ni des droits
d'administrateur, puisque ces fichiers sont à toi, et le programme aussi.

- [T1555](https://attack.mitre.org/techniques/T1555/) et [T1552](https://attack.mitre.org/techniques/T1552/) : les mots de passe, les clés et les jetons sont lus.
- [T1041](https://attack.mitre.org/techniques/T1041/) : ils partent par la connexion que le programme a déjà avec son propriétaire.
- [T1567](https://attack.mitre.org/techniques/T1567/) : ou vers un site que tout le monde utilise, comme une messagerie ou un partage de fichiers, pour que rien ne paraisse étrange.

L'adresse dit peu de chose : c'est souvent celle d'un site honnête. Le programme en dit plus.

## Comment se défendre

- **Un deuxième facteur sur ta messagerie**, de préférence une clé d'accès ou une clé de sécurité. Un mot de passe seul n'ouvre alors plus rien.
- **Donne une phrase de passe à tes clés**, et à tes jetons une date de fin et seulement les droits qu'il leur faut.
- Déconnecte-toi de ce qui compte quand tu as fini : un cookie qui ne marche plus ne vaut rien.
- Essaie ce en quoi tu n'as pas confiance dans une machine virtuelle, sans ton dossier personnel dedans.

**Ce que fait Tracewarden :** il retient pendant une heure quel processus a ouvert un secret et lequel est allé sur Internet, dans n'importe quel ordre, ainsi que ce que ce processus a lancé. Les programmes qui
ont une raison de lire sont laissés de côté : le navigateur pour ses propres mots de passe, `git` pour son jeton. Rien n'est bloqué. Sur Windows, le pare-feu dit qui sort jusqu'à une demi-minute plus tard, et l'alerte aussi.

**Ce qu'il ne voit pas :** un programme qui en charge un autre, déjà ouvert, d'envoyer à sa place ; ce qui sort autrement qu'en TCP, ou vers ton propre réseau ; et un navigateur qu'une extension retourne contre toi.
Dans tous ces cas sauf le dernier, la lecture du fichier est déjà une alerte.

## Essayer chez soi

Sur ta propre machine, avec une clé faite pour ça et qui ne sert à rien. Rien n'en est envoyé :

1. `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, et attends 30 secondes, le temps qu'elle soit trouvée.
2. Un programme qui la lit, puis ouvre une page :

   ```sh
   python3 -c 'import pathlib, urllib.request as u; (pathlib.Path.home() / ".ssh/id_tw_test").read_bytes(); u.urlopen("https://example.com")'
   ```

3. Dans `tracewarden watch` : TW-FIL-014, puis TW-NET-025, avec le même programme.
4. `rm ~/.ssh/id_tw_test*`.

## Pour aller plus loin

- [MITRE ATT&CK, comment les données sortent](https://attack.mitre.org/tactics/TA0010/)
- `tracewarden learn stolen-secrets` et `tracewarden learn developer-tokens` : chaque sorte de secret, et ce qu'elle ouvre
- `tracewarden learn outgoing-connections` : les autres alertes sur les programmes qui sortent
- `docs/adr/0047-secrets-that-leave.md` : comment les deux sont rapprochés, et ce que ça coûte
