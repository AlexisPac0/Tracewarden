# Mot de passe d'un site deviné

Pour l'alerte TW-SVC-011.

## Ce qui s'est passé

Une adresse a raté 10 connexions à un site web en 2 minutes. Tracewarden compte :

- les réponses `401`, de n'importe quelle page ;
- les réponses `403`, `422` et `429` à un formulaire envoyé à une page nommée `login`, `signin`, `auth` ou `session` ;
- pour WordPress, `wp-login.php` montré de nouveau après l'envoi du formulaire : c'est sa façon de dire non.

L'alerte liste les pages. Pour voir si le dernier essai a marché :

```sh
sudo grep 'ADDRESS' /var/log/nginx/access.log | grep -i login | tail
```

Pour WordPress, un `302` après beaucoup de `200` est une connexion qui a **réussi**. Pour les autres sites, regarde la liste des connexions qu'ils
gardent. Si l'une a réussi et que ce n'était pas toi :

1. Change le mot de passe, et ferme les sessions ouvertes : la plupart des sites ont un bouton pour ça.
2. Regarde les comptes, pour en trouver un que tu ne connais pas avec tous les droits.
3. Si le compte pouvait ajouter des extensions ou des fichiers, voir `tracewarden learn web-attacks` : un web shell est l'étape suivante.

**C'est peut-être aussi toi** : un téléphone ou un programme qui a encore un vieux mot de passe insiste aussi. L'adresse dit qui.

## Comment marche l'attaque

Un programme renvoie le formulaire encore et encore avec d'autres mots de passe.

- **Deviner** ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)) : les mots de passe les plus courants, sur `admin`.
- **Réutiliser** ([T1110.004](https://attack.mitre.org/techniques/T1110/004/)) : des noms et des mots de passe volés à un autre site. Cela marche
  chaque fois que quelqu'un utilise deux fois le même.

WordPress est une cible favorite : il est partout, sa page de connexion a la même adresse sur chaque site, et par défaut il laisse essayer autant
qu'on veut.

## Comment se défendre

- **Un deuxième facteur** pour chaque compte qui peut changer quelque chose. Il arrête les deux.
- **Un mot de passe utilisé nulle part ailleurs**, fait par un gestionnaire de mots de passe.
- **Une limite d'essais.** Dans nginx, un par seconde pour chaque adresse :

  ```nginx
  limit_req_zone $binary_remote_addr zone=login:10m rate=1r/s;    # dans http { }
  location = /wp-login.php { limit_req zone=login burst=5; … }    # avec ce que tu as déjà pour PHP
  ```

- **Ne la montre pas à tout le monde** : une page d'administration ouverte à ton seul réseau, ou derrière un VPN, ne reçoit aucun essai.

**Ce que fait Tracewarden :** il compte les échecs de chaque adresse, et de chaque réseau /64 en IPv6.

**Ce qu'il ne voit pas :** un site qui répond à un mauvais mot de passe par `200` et un message, WordPress mis à part ; des essais répartis sur
beaucoup d'adresses ; `xmlrpc.php` de WordPress, où une seule requête peut en contenir des centaines. Il ne connaît pas les noms essayés : ils sont
dans le corps de la requête.

## Essayer chez soi

Sur ton propre serveur seulement, avec nginx et une page derrière un mot de passe :

1. N'importe quelle page qui répond `401` convient. Par exemple, dans un `server { }` de nginx : `location = /tw-test { return 401; }`, puis
   `sudo systemctl reload nginx`.
2. `for i in $(seq 10); do curl -s -o /dev/null http://localhost/tw-test; done`
3. `tracewarden watch` montre TW-SVC-011. Ensuite, enlève la ligne et recharge nginx.

## Pour aller plus loin

- [OWASP, réutilisation de mots de passe volés](https://owasp.org/www-community/attacks/Credential_stuffing)
- [MITRE ATT&CK T1110, essais en force](https://attack.mitre.org/techniques/T1110/)
