# Bannir une adresse

Pour l'alerte TW-RSP-001, et pour `tracewarden bans`.

## Ce qui s'est passé

Une règle s'est déclenchée pour une adresse, et Tracewarden l'**aurait** bannie. **Rien n'a été bloqué** : cette version dit seulement ce
qu'elle ferait, pour que tu puisses en juger sur ta machine avant de la laisser agir.

`tracewarden bans` montre les adresses, avec deux nombres pour chacune :

| Nombre | Ce qu'il dit |
| --- | --- |
| les événements qui auraient été arrêtés | À quoi sert un bannissement : du bruit en moins, ou une attaque coupée |
| les connexions qui ont réussi | Ce qu'il aurait coûté. **C'est toi, et un vrai bannissement t'aurait laissé dehors. Ou c'est quelqu'un qui est entré** |

Au bout de deux semaines, demande-toi :

1. Une de mes adresses est-elle dans la liste ? Ajoute-la à `allow` (voir *Comment se défendre*).
2. Une connexion a-t-elle réussi depuis une adresse bannie, sans que ce soit moi ? Voir `tracewarden learn ssh-bruteforce`.
3. Y a-t-il une adresse qui n'a rien à faire là, comme un visiteur de mon site ? Regarde la règle qui s'est déclenchée.

## Comment marche l'attaque

Des programmes essaient toutes les machines d'internet, jour et nuit : des mots de passe en SSH, `/.env` sur les serveurs web. Chacun
revient souvent depuis la même adresse, donc on peut fermer la porte à celle qui insiste. C'est cela, un bannissement : le pare-feu jette ce
qui vient d'elle, pendant un temps.

Ce n'est pas un mur :

- **Celui qui a beaucoup d'adresses** en change. Les réseaux de machines infectées en ont des milliers.
- **Une adresse n'est pas une personne.** Une entreprise, une école ou un opérateur mobile met beaucoup de monde derrière une seule. C'est
  pour cela que le premier bannissement est court.
- **Un bannissement peut être retourné contre toi.** Si un attaquant peut faire écrire à un journal que *tu* attaques, c'est toi qui restes
  dehors. En SSH il ne peut pas : l'adresse est celle qui a vraiment répondu. Sur un serveur web **à qui on a dit de croire
  `X-Forwarded-For` venant de n'importe qui**, il peut : il écrit l'adresse qu'il veut.

## Comment se défendre

- **Les réglages**, dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

  ```toml
  [bans]
  allow = ["203.0.113.10", "198.51.100.0/24"]    # jamais bannies : chez toi, ton bureau
  first = "10m"                                  # puis six fois plus long à chaque fois
  longest = "7d"
  ```

- **Garde une deuxième entrée** avant d'activer de vrais bannissements : la console de ton hébergeur, ou un VPN.
- **Connecte-toi avec une clé.** Deviner ne mène alors à rien, banni ou non. L'adresse d'où tu utilises une clé est épargnée pendant une
  semaine.
- **Derrière un proxy**, dis au serveur web de croire ce proxy et personne d'autre : `set_real_ip_from 10.0.0.2;` dans nginx, jamais
  `0.0.0.0/0`.

**Ce que fait Tracewarden :** il ne bannit jamais cette machine, les adresses privées (ton réseau, les conteneurs, un VPN comme Tailscale),
ni ce qui est dans `allow`. `tracewarden bans` liste celles qu'il a épargnées, et pourquoi. Un premier bannissement dure 10 minutes, puis
1 heure, 6 heures, 36 heures, et 7 jours au plus. Une adresse qui reste calme 30 jours repart de zéro.

**Ce qu'il ne fait pas encore :** bloquer. Il le dit sur la première ligne de `tracewarden bans`.

## Essayer chez soi

Sur ta propre machine, avec un serveur web :

1. `for i in 1 2 3 4 5; do curl -s -o /dev/null "http://localhost/?id=1+union+select+$i"; done`
2. `tracewarden bans` liste `127.0.0.1` parmi celles qui ne sont jamais bannies : c'est cette machine.

Avec une deuxième machine à toi sur le même réseau, qui serait épargnée aussi :

1. Ajoute `ban_private = true` sous `[bans]`, et redémarre `tw-core`.
2. Depuis la deuxième machine, tape cinq mauvais mots de passe : `ssh -o PubkeyAuthentication=no nobody@YOUR-MACHINE`, deux fois.
3. `tracewarden bans` montre son adresse, pour 10 minutes. Tape un bon mot de passe : il est compté comme une connexion qui a réussi.
4. Enlève `ban_private`, et redémarre `tw-core`.

## Pour aller plus loin

- [fail2ban](https://github.com/fail2ban/fail2ban), qui fait cela depuis vingt ans
- [CrowdSec](https://www.crowdsec.net/), où les machines partagent les adresses qui les attaquent
- [ADR 0019](https://github.com/AlexisPac0/Tracewarden/blob/main/docs/adr/0019-bans-simulated-first.md), pourquoi Tracewarden commence ainsi
