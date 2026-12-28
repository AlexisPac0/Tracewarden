# Internet est coupé

Pour l'alerte TW-RSP-008, et pour `tracewarden internet`.

## Ce qui s'est passé

Quelqu'un a coupé le réseau de cette machine avec Tracewarden : avec le bouton de l'application, ou avec `tracewarden internet off`. Rien ne sort de cette machine et rien n'y entre : ni Internet, ni le réseau local, imprimante
comprise. Ses programmes continuent de tourner, et disent qu'il n'y a pas de connexion.

**Pour le remettre**, une fois que tu sais ce qui s'est passé : le bouton de l'application, ou

```sh
sudo tracewarden internet on
```

Sur Windows, `tracewarden internet on` dans un terminal d'administrateur. **Pas de mot de passe sous la main ? Redémarre la machine** : le réseau revient.

Ce n'est pas toi ? Demande à ceux qui utilisent cette machine. Si ce n'est personne, un programme l'a fait, et n'y a rien gagné : regarde les alertes d'avant.

**Tant qu'il est coupé, prends ton temps.** Ce qui était en train de partir est arrêté, et personne ne peut plus donner d'ordres à un programme d'ici :

1. Lis les alertes : quel programme, depuis quand, et ce qu'il a lu.
2. Ferme le programme : `tracewarden pauses` montre ceux qui ont été arrêtés. Puis cherche ce qui le fait revenir : `sudo tracewarden hunt`.
3. **Depuis un autre appareil**, comme ton téléphone avec sa propre connexion : déconnecte tous les appareils de ta messagerie, puis change les mots de passe qui ont été lus. Ce qui est parti avant la coupure est parti.
4. Copie ce qui compte sur un disque que tu débranches.
5. Remets le réseau une fois le programme parti. Si tu n'en es pas sûr, réinstalle la machine : c'est le seul moyen certain.

## Comment marche l'attaque

Presque tout ce que fait un intrus passe par le réseau :

- [T1041](https://attack.mitre.org/techniques/T1041/) : ce qui est volé part par là.
- [T1071](https://attack.mitre.org/techniques/T1071/) : le programme demande quoi faire ensuite, par des connexions qui ressemblent à celles d'un site.
- [T1219](https://attack.mitre.org/techniques/T1219/) : quelqu'un bouge ta souris, avec un outil ordinaire d'aide à distance.
- [T1105](https://attack.mitre.org/techniques/T1105/) : il va chercher le reste de lui-même.

**En vrai :** le premier programme n'est souvent là que pour en amener un autre. Emotet amenait TrickBot, qui amenait Ryuk, un rançongiciel, des jours ou des mois plus tard. Entre-temps, on pouvait couper le réseau.

**Ce que ça n'arrête pas :** un programme qui a déjà tout ce qu'il lui faut. Un rançongiciel continue de chiffrer sans réseau : là, le mettre en pause, ou éteindre la machine, passe avant.

## Comment se défendre

- **Coupe d'abord, réfléchis ensuite.** Une minute sans réseau ne coûte rien. Le bouton ne demande pas de mot de passe, pour cette raison.
- Quelqu'un au téléphone veut que tu remettes le réseau, ou que tu ne le coupes pas ? L'attaque, c'est cette personne.
- Un câble débranché fait la même chose. Éteindre le Wi-Fi en fait moins : un programme peut le rallumer.

**Ce que fait Tracewarden :** sous Linux, il ajoute une table à `nftables`, à côté de celles de ton pare-feu, auxquelles il ne touche pas. Sur Windows, deux règles du pare-feu, qui l'emportent sur les autres. Ce qui était ouvert est fermé, pour que rien n'attende de partir
au retour du réseau. Il faut le mot de passe d'un administrateur pour revenir en arrière, donc un programme qui tourne à ton nom ne le peut pas. Tracewarden ne coupe jamais le réseau tout seul.

**Ce que ça ne coupe pas :** une machine virtuelle qui a la carte réseau pour elle, ou qui y est branchée par un pont. Sur Windows, il faut le pare-feu de Windows : si un autre antivirus a pris sa place, le bouton dit qu'il ne peut pas.

Par SSH ou un bureau à distance, `tracewarden internet off` refuse, car il te couperait aussi : seul quelqu'un devant la machine pourrait le remettre.

## Essayer chez soi

C'est sans danger, sur n'importe quelle machine devant laquelle tu es. Enregistre d'abord ce que tu fais sur un site.

1. `tracewarden internet off`
2. Ouvre une page : rien. `tracewarden internet` dit pourquoi.
3. `sudo tracewarden internet on`, et la page est là.

Pour voir ce qui a été ajouté, sous Linux, avant la troisième étape :

```sh
sudo nft list table inet tracewarden_cut
```

## Pour aller plus loin

- [Que faire quand un ordinateur est infecté, par le service français qui aide les victimes](https://www.cybermalveillance.gouv.fr/tous-nos-contenus/fiches-reflexes/virus-informatiques)
- [MITRE ATT&CK, comment les programmes reçoivent des ordres](https://attack.mitre.org/tactics/TA0011/)
- `tracewarden learn secrets-that-leave` : des mots de passe ont été lus, et quoi changer
- `docs/adr/0051-cutting-the-network.md` : comment il est coupé, et pourquoi il est remis ainsi
