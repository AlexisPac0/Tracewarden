# Attaques web

Pour les alertes TW-SVC-001, TW-SVC-002, TW-SVC-009 et TW-SVC-010.

## Ce qui s'est passé

| Alerte | Ce que Tracewarden a vu | Quoi en penser |
| --- | --- | --- |
| TW-SVC-001 | 5 requêtes qui ressemblent à des attaques depuis une adresse en 10 minutes | Sur internet, chaque site en reçoit tous les jours. Rien à faire si tes programmes sont à jour |
| TW-SVC-002 | 30 pages qui n'existent pas demandées par une adresse en une minute | Quelqu'un essaie les noms d'une liste. Ou une page à toi est cassée : regarde les chemins |
| TW-SVC-009 | `/.env`, `/.git/config`, un export de base… et le serveur l'a **donné** | **Considère-le comme volé.** Voir plus bas |
| TW-SVC-010 | Un chemin qui sort du dossier du site, ou une page connue comme web shell, avec une réponse 200 | **Quelqu'un a peut-être une entrée.** Voir plus bas |

Si le serveur n'est que sur ton propre réseau, même TW-SVC-001 n'est pas normal : l'adresse est une machine que tu connais.

**Un fichier secret a été donné (TW-SVC-009) :**

1. Demande-le toi-même : `curl -i http://localhost/.env`. Si tu reçois la page d'accueil, le site répond ainsi à tout : fausse alerte.
2. Sinon, bloque-le maintenant (voir *Comment se défendre*), puis **change chaque mot de passe et chaque clé qu'il contient**. Enlever le fichier ne
   suffit pas : il a été lu.
3. Regarde qui d'autre l'a lu : `sudo grep -h '/\.env' /var/log/nginx/access.log* | grep '" 200 '`.

**Une attaque semble avoir réussi (TW-SVC-010) :**

1. Regarde le fichier, sans le lancer : `sudo less /var/www/…/name.php`. Un web shell tient souvent en une ligne avec `eval`, `system` ou
   `base64_decode`.
2. Si c'en est un, débranche le serveur du réseau, et garde une copie des journaux.
3. Cherche ce qui a été laissé : `sudo find /var/www -name '*.php' -mtime -7`, puis `tracewarden learn persistence`.
4. Remets le site depuis une copie faite avant. Tu ne peux pas être sûr de le nettoyer à la main.

## Comment marche l'attaque

Des programmes parcourent toutes les adresses d'internet et envoient à chacune les mêmes requêtes. Ils ne connaissent pas ton site : ils cherchent une
seule erreur, partout ([T1595](https://attack.mitre.org/techniques/T1595/)). L'alerte dit à quoi ressemblent les requêtes :

| Signe | Exemple | Ce qu'il cherche |
| --- | --- | --- |
| `secret_file` | `/.env` | Les mots de passe de la base, les clés d'un compte cloud |
| `path_traversal` | `/cgi-bin/.%2e/.%2e/etc/passwd` | Des fichiers hors du site. Apache 2.4.49 laissait passer celle-ci (CVE-2021-41773) |
| `file_inclusion` | `/?page=../../etc/passwd` | La même chose, par une page qui ouvre le fichier qu'on lui dit |
| `sql_injection` | `/?id=1 union select …` | La base de données, par une page qui met ce qu'elle reçoit dans sa requête |
| `code_injection` | `${jndi:ldap://…}` | Lancer un programme sur le serveur. Celle-ci est Log4Shell (CVE-2021-44228) |
| `cross_site_scripting` | `/?q=<script>…` | La session d'un autre visiteur |
| `web_shell` | `/uploads/c99.php` | Une page qui lance des commandes, laissée par quelqu'un d'autre |
| `scanner` | l'agent `sqlmap` | Un outil qui dit son nom |

Quand l'une marche ([T1190](https://attack.mitre.org/techniques/T1190/)), la suite est souvent un **web shell**
([T1505.003](https://attack.mitre.org/techniques/T1505/003/)) : une page de quelques lignes qui lance ce qu'on lui envoie, pour revenir quand on veut.

## Comment se défendre

- **Mets à jour**, le site et ses extensions autant que le serveur. La plupart de ces requêtes visent des failles corrigées depuis longtemps.
- **Garde les secrets hors du dossier qui est servi.** Avec Laravel, Symfony ou Node, seul `public/` ou `dist/` devrait l'être.
- **Refuse les fichiers cachés.** Dans nginx :

  ```nginx
  location ~ /\.(?!well-known) { deny all; }
  ```

  Dans Apache : `RedirectMatch 404 "/\.(?!well-known)"`.
- **Ne lance rien dans le dossier des envois.** Dans nginx : `location ^~ /uploads/ { }`, qu'aucune règle pour PHP ne prend alors.
- **Dans ton code** : des requêtes avec des paramètres, jamais faites en collant des textes ; aucun fichier ouvert par un nom qui vient de la requête.

**Ce que fait Tracewarden :** il lit le journal des accès chaque seconde, défait les façons d'écrire une requête, et dit à quoi elle ressemble. Il
garde les requêtes qui comptent, avec leur adresse.

**Ce qu'il ne voit pas :** ce qui est envoyé dans le corps d'une requête, puisque le journal ne l'a pas ; une attaque écrite avec soin, qui ne
ressemble à rien de connu ; les programmes qui n'écrivent pas un tel journal. Il ne bloque encore rien.

## Essayer chez soi

Sur ton propre serveur seulement :

1. `for i in 1 2 3 4 5; do curl -s -o /dev/null "http://localhost/?id=1+union+select+$i"; done`
2. `tracewarden watch` montre TW-SVC-001 en quelques secondes.
3. Pour TW-SVC-009, avec un fichier qui ne contient rien : `echo test | sudo tee /var/www/html/.env`, puis `curl http://localhost/.env`.
   Supprime-le aussitôt : `sudo rm /var/www/html/.env`. Le dossier est `/usr/share/nginx/html` pour nginx sur Fedora.

## Pour aller plus loin

- [OWASP Top Ten](https://owasp.org/www-project-top-ten/), les failles derrière la plupart de ces attaques
- [PortSwigger Web Security Academy](https://portswigger.net/web-security), des exercices gratuits pour apprendre chacune
- [MITRE ATT&CK T1190, attaquer un programme exposé](https://attack.mitre.org/techniques/T1190/)
