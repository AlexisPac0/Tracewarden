# Deviner le mot de passe de Windows

Pour les alertes TW-WIN-005, TW-WIN-015 et TW-WIN-018.

## Ce qui s'est passé

- **TW-WIN-005, depuis une autre machine.** Au moins 8 mots de passe ont été refusés en deux minutes, depuis la même adresse. Elle a essayé le Bureau à distance ou les fichiers partagés.
- **TW-WIN-015, et ensuite ça a marché.** Une session s'est ouverte depuis cette adresse après les refus. Si ce n'est pas toi, agis tout de suite.
- **TW-WIN-018, au clavier.** Au moins 5 mots de passe ont été refusés pour le même compte de ce PC, sur l'écran de connexion ou pour devenir administrateur.

**Est-ce un des tiens ?** Un téléphone, une télévision ou un autre PC qui a gardé un ancien mot de passe réessaie tout seul. Regarde l'adresse : `192.168.…` et `10.…`, c'est ton propre
réseau.

Si TW-WIN-015 n'est pas toi : débranche le réseau, change le mot de passe, puis cherche ce qui a été fait depuis dans Tracewarden.

```powershell
quser                                                          # les sessions ouvertes
logoff NUMBER                                                  # en fermer une
net user NAME *                                                # changer un mot de passe
```

## Comment marche l'attaque

Des programmes parcourent tout Internet à la recherche d'un Windows qui répond sur le port 3389, et essaient les mots de passe qui ont fuité ailleurs
([T1110](https://attack.mitre.org/techniques/T1110/)). Ils essaient d'abord `administrator`. Une fois entrés par le Bureau à distance
([T1021.001](https://attack.mitre.org/techniques/T1021/001/)), ils sont devant l'écran, comme toi.

**En vrai :** le réseau de machines GoldBrute, en 2019, avait une liste de 1,5 million de machines dont il essayait d'ouvrir le Bureau à distance.

## Comment se défendre

- **Désactive le Bureau à distance** si tu ne t'en sers pas : Paramètres, Système, Bureau à distance. Il n'existe pas sur Windows Famille, qu'on ne peut donc pas atteindre ainsi.
- N'ouvre jamais le port 3389 sur ta box. De l'extérieur, passe par un VPN comme WireGuard.
- Choisis un long mot de passe. Les versions récentes de Windows ferment un compte dix minutes après dix refus, ce qui ralentit beaucoup.

`tracewarden audit` dit si le Bureau à distance est actif, et s'il demande le mot de passe avant d'ouvrir une session.

**Ce que fait Tracewarden :** il lit chaque connexion, refusée ou non, dans le journal d'événements de Windows. Rien n'est encore bloqué sur Windows.

**Ce qu'il ne voit pas :** une attaque lente, un mot de passe de temps en temps, ou depuis beaucoup d'adresses.

## Essayer chez soi

Depuis une autre machine à toi, ou depuis celle-ci avec son adresse sur le réseau, donne huit fois un mauvais mot de passe :

```powershell
1..8 | ForEach-Object { net use \\ADDRESS\ipc$ /user:nobody wrong$_ }
```

## Pour aller plus loin

- [Passwords](https://haveibeenpwned.com/Passwords) : si le tien a fuité, sans l'envoyer
