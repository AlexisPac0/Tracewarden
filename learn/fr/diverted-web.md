# Le web détourné

Pour les alertes TW-NET-032, TW-NET-033, TW-NET-034 et TW-NET-035.

## Ce qui s'est passé

Quelque chose de nouveau se tient entre cette machine et les sites que tu visites. L'adresse dans ton navigateur est toujours la bonne, et le cadenas aussi.

| Alerte | Ce qui a changé | Ce que ça permet |
| --- | --- | --- |
| TW-NET-032 | Un certificat qui peut se porter garant de n'importe quel site | Se faire passer pour ta banque, avec le cadenas, et lire ce qui y va. Élevée |
| TW-NET-033 | Un proxy sur Internet, ou un fichier qui dit lequel | Voir où tu vas, et tout le reste avec le certificat ci-dessus. Élevée |
| TW-NET-034 | Le serveur qui dit où sont les sites (DNS) | Te mener à un faux site. Moyenne |
| TW-NET-035 | Une ligne du fichier `hosts` | La même chose pour un site, ou couper un antivirus de ses mises à jour. Moyenne |

Tu sais pourquoi ? Les raisons honnêtes :

- tu viens d'installer un antivirus, AdGuard, ou un outil de développeur comme mkcert, Fiddler ou mitmproxy : ils ajoutent un certificat, qui porte souvent leur nom ;
- cette machine appartient à une entreprise ou à une école ;
- tu as choisi un DNS ou un proxy toi-même, ou tu fais un site et tu as écrit son adresse dans `hosts`.

**Si tu ne sais pas pourquoi, ne te connecte nulle part tant que c'est là :**

1. **Enlève-le.**
   - *Un certificat* : sur Windows, `certlm.msc`, ou `certmgr.msc` si l'alerte nomme quelqu'un, puis *Autorités de certification racines de confiance*. Sur Fedora, supprime le fichier de l'alerte dans `/etc/pki/ca-trust/source/anchors`, puis `sudo update-ca-trust`. Sur Debian et Ubuntu, dans `/usr/local/share/ca-certificates`, puis `sudo update-ca-certificates --fresh`.
   - *Un proxy ou un DNS* : dans les réglages réseau du système, remets-le en automatique.
   - *Une ligne de `hosts`* : ouvre le fichier en administrateur, dans `/etc` ou dans `C:\Windows\System32\drivers\etc`, et supprime la ligne.
2. **Cherche ce qui l'a mis là.** L'alerte montre la commande quand elle a été vue. `sudo tracewarden hunt` montre ce qui démarre tout seul, et ce qui se tient d'autre devant le web.
3. **Change les mots de passe** tapés depuis, avec un autre appareil, celui de ta banque d'abord.

## Comment marche l'attaque

- [T1553.004](https://attack.mitre.org/techniques/T1553/004/) : ton navigateur croit un site quand quelqu'un en qui il a confiance s'en porte garant. Quelques dizaines d'organisations dans le monde le peuvent. Un programme qui a les droits d'administrateur peut en ajouter une.
- [T1557](https://attack.mitre.org/techniques/T1557/) : avec un proxy en plus, tout ce que tu fais passe par la machine du voleur. Elle ouvre chaque message, le lit, le referme avec son propre certificat, et l'envoie.
- [T1565.001](https://attack.mitre.org/techniques/T1565/001/) : un DNS ou une ligne de `hosts` t'envoie vers une copie du site. Sans le certificat, le navigateur prévient. Beaucoup de gens cliquent quand même.

**Dans la vraie vie :** en 2015, des portables neufs de Lenovo sont arrivés avec Superfish, un programme qui mettait de la publicité dans les pages. Il ajoutait son certificat à chaque PC, avec la même clé partout : quiconque l'avait pouvait se faire passer pour n'importe quelle banque. Avant ça, DNSChanger avait changé le DNS d'environ quatre millions de machines.

## Comment se défendre

- **N'installe rien qui demande les droits d'administrateur** sans une raison que tu comprends : tout ceci les demande, ou presque.
- **Un antivirus qui regarde à l'intérieur du web** ajoute son certificat. Cette option s'éteint dans la plupart d'entre eux : le navigateur vérifie déjà les sites.
- **Ne passe jamais outre quand le navigateur prévient** à propos d'un certificat, sur le site d'une banque ou de ta boîte mail.
- Utilise un gestionnaire de mots de passe ou une clé d'accès : aucun des deux ne donne un mot de passe à un faux site.

**Ce que fait Tracewarden :** toutes les dix secondes, il compare ces réglages avec ce qu'ils étaient, qui que ce soit qui les change et de quelque façon que ce soit. Il cherche ensuite la commande qui l'a fait. Ce qui est sur cette machine ou chez toi, comme le proxy d'un antivirus, est seulement dans le journal. Une cinquantaine de DNS connus ne déclenchent pas d'alerte, et les milliers de lignes d'un
bloqueur de publicité non plus.

**Ce qu'il ne voit pas :** un proxy qu'un navigateur règle pour lui-même, un certificat écrit directement dans les fichiers de Firefox, et le DNS qu'on a dit à ta box de donner. Il prévient, c'est tout : enlever le mauvais couperait une entreprise de son propre réseau.

## Essayer chez soi

Sur ta propre machine. L'adresse `203.0.113.7` n'est à personne, et chaque changement est annulé par la commande d'après :

1. Sur Linux, un site dans `hosts`. TW-NET-035 arrive en moins de dix secondes :

   ```sh
   echo "203.0.113.7 bank.example.org" | sudo tee -a /etc/hosts
   sudo sed -i "/bank.example.org/d" /etc/hosts
   ```

2. Avec GNOME, un proxy qui ne sert pas tant que son mode est éteint. TW-NET-033 arrive aussitôt :

   ```sh
   gsettings set org.gnome.system.proxy autoconfig-url http://203.0.113.7/a.pac
   gsettings reset org.gnome.system.proxy autoconfig-url
   ```

3. Sur Windows, dans PowerShell en administrateur, la même chose que la première. Ouvre ensuite le fichier et supprime la ligne :

   ```powershell
   Add-Content C:\Windows\System32\drivers\etc\hosts "203.0.113.7 bank.example.org"
   ```

## Pour aller plus loin

- [Superfish](https://en.wikipedia.org/wiki/Superfish), et [DNSChanger](https://en.wikipedia.org/wiki/DNSChanger), sur Wikipédia
- [Installer un certificat racine](https://attack.mitre.org/techniques/T1553/004/), dans la liste de MITRE, avec ceux qui le font
- `docs/adr/0060-the-web-diverted.md` : comment chacun est vu, et pourquoi un certificat est lu sans aucun droit
