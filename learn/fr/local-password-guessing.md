# Mots de passe devinés sur la machine

Pour l'alerte TW-IDN-012.

## Ce qui s'est passé

Trois échecs de `sudo`, de `su` ou d'une connexion en console en 5 minutes, par le même utilisateur. `sudo` ne signale qu'une fois une série
entière : trois échecs de `sudo` peuvent donc faire jusqu'à neuf mauvais mots de passe.

La plupart du temps, c'est toi avec la touche Verr. Maj. Sinon, **quelqu'un lance déjà des commandes sur cette machine** et veut plus de
droits. L'alerte montre :

- l'uid de l'utilisateur qui a lancé la commande (0 pour une connexion en console : personne n'est encore connecté) ;
- les comptes essayés. Pour `sudo`, c'est le compte de l'utilisateur lui-même, puisque `sudo` demande ton propre mot de passe. Pour `su`,
  c'est le compte visé.

`getent passwd UID` donne le nom. Si cet utilisateur est un service (`www-data`, `nginx`, `postgres`), ne cherche pas une faute de frappe : un
service ne tape jamais de mot de passe. Quelque chose est entré dedans.

## Comment marche l'attaque

Un attaquant qui entre est rarement root au départ. Il a la session d'un utilisateur, par un mot de passe volé ou un programme que cet
utilisateur a lancé, ou un service qui a une faille. Il lui faut ensuite root pour rester, se cacher ou tout lire.

Deviner est le plus simple ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)). `sudo` est la meilleure cible, parce qu'un seul mot
de passe donne à la fois le compte et root. Les scripts faits pour ça essaient en boucle une liste de mots de passe courants, quelques-uns à la
fois.

PAM fait attendre environ 2 secondes après chaque échec. Cela arrête des millions d'essais, pas une liste de 100.

Un attaquant qui a la session d'un utilisateur a mieux que deviner : un faux `sudo` placé plus tôt dans le `PATH`, ou un alias dans
`~/.bashrc`, qui garde ce que tu tapes. Cette alerte ne les voit pas.

## Comment se défendre

- **Un mot de passe qui n'est dans aucune liste.** Quatre ou cinq mots au hasard suffisent ici.
- **Peu d'utilisateurs dans `sudo`.** Sur Fedora, `getent group wheel` ; sur Debian et Ubuntu, `getent group sudo`.
- **Pas de mot de passe pour les services**, et pas de shell : `/usr/sbin/nologin` dans `/etc/passwd`.
- **Verrouiller après des échecs** avec `pam_faillock`. Sur Fedora : `sudo authselect enable-feature with-faillock`, puis les limites dans
  `/etc/security/faillock.conf`. Un attaquant peut alors te mettre dehors exprès : laisse `root` en dehors de ça, comme c'est par défaut.

**Ce que fait Tracewarden :** il te prévient. Il ne bloque encore rien.

**Ce qu'il ne voit pas :** deux échecs toutes les 5 minutes ; les connexions graphiques ; les programmes autres que `sudo`, `su` et `login`. Un
utilisateur peut aussi inventer des échecs de `sudo` et de `su` : il peut causer une fausse alerte, à son propre nom, mais pas en cacher une
vraie.

## Essayer chez soi

Sur ta propre machine, avec ton propre compte :

1. Lance `sudo -k`, pour que `sudo` redemande le mot de passe.
2. Lance `sudo true` avec trois mauvais mots de passe. Fais-le trois fois.
3. Lance `tracewarden status` : TW-IDN-012, avec ton uid et ton nom.

Si tu as activé `pam_faillock`, cela verrouille ton compte pour un moment (10 minutes par défaut). Garde une session root ouverte, ou passe
celui-ci.

## Pour aller plus loin

- [MITRE ATT&CK T1110.001, deviner un mot de passe](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&CK TA0004, prendre plus de droits](https://attack.mitre.org/tactics/TA0004/), les autres chemins vers le haut
- `man pam_faillock`, `man faillock.conf`, `man sudoers`
