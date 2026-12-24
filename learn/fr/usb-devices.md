# Appareils branchés en USB

Pour les alertes TW-PHY-001, TW-PHY-013 et TW-PHY-014.

## Ce qui s'est passé

Quelque chose que cette machine n'avait jamais vu a été branché, ou quelque chose qu'elle connaissait peut maintenant faire plus.

| Alerte | Quoi | Quoi en penser |
| --- | --- | --- |
| TW-PHY-001 | N'importe quel nouvel appareil | Basse : tu viens sans doute de le brancher |
| TW-PHY-013 | Un nouvel appareil qui peut taper au clavier | Un nouveau clavier, le récepteur d'un clavier, une clé de sécurité comme une YubiKey. Rien d'autre n'a de raison de le faire |
| TW-PHY-014 | Un nouvel appareil qui contient des fichiers **et** tape au clavier | Haute : les outils d'attaque ressemblent à ça, et très peu d'appareils honnêtes |

**Si tu n'as pas branché de clavier, débranche ce que tu viens de brancher.** Ensuite, regarde ce qu'il a fait pendant qu'il était là :

```sh
tracewarden watch                       # ce qui s'est passé d'autre à ce moment-là
lsusb                                   # ce qui est branché maintenant
journalctl -k --since "10 minutes ago" | grep -i usb
crontab -l; ls -la ~/.config/autostart ~/.config/systemd/user
```

Sur Windows, la dernière montre ce qui a été tapé dans la fenêtre de `Windows + R`, où ces appareils aiment écrire :

```powershell
tracewarden devices
Get-PnpDevice -PresentOnly -InstanceId 'USB*'
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

Si une fenêtre s'est ouverte toute seule, ou si du texte s'est tapé, débranche la machine du réseau et considère que quelqu'un y est entré : change
tes mots de passe depuis une autre.

## Comment marche l'attaque

Une machine fait confiance aux claviers : il n'y a pas de mot de passe pour en être un. Alors un petit ordinateur en forme de clé USB dit qu'il est
un clavier, ouvre un terminal et tape une commande, plus vite que personne ne peut lire
([T1674](https://attack.mitre.org/techniques/T1674/)). La USB Rubber Ducky l'a rendu célèbre. Certains sont cachés dans un câble de charge.

Il faut quelqu'un pour le brancher : une clé laissée sur un parking, envoyée par la poste, prêtée par un inconnu. Le groupe FIN7 en a posté à des
entreprises américaines, avec une fausse carte-cadeau.

D'autres disent qu'ils sont une **carte réseau**, et répondent à la place du réseau ([T1200](https://attack.mitre.org/techniques/T1200/)). Et une clé
ordinaire peut contenir un fichier qui fait du mal une fois ouvert
([T1091](https://attack.mitre.org/techniques/T1091/)).

## Comment se défendre

- **Ne branche pas ce que tu as trouvé ou qu'on t'a envoyé.** Aucun logiciel ne remplace ça.
- **Verrouille la session quand tu t'éloignes** : un clavier tape alors dans l'écran de verrouillage.
- Charge un téléphone, et utilise un câble que tu ne connais pas, sur une prise au mur plutôt que sur l'ordinateur.
- Pour n'accepter que les appareils que tu as approuvés, il y a [USBGuard](https://usbguard.github.io/) : `sudo dnf install usbguard`. Autorise
  d'abord ton propre clavier, sinon tu restes dehors. Windows Pro a la même chose dans ses stratégies de groupe, sous Restrictions d'installation de périphériques.

**Ce que fait Tracewarden :** il regarde l'USB chaque seconde. Ce qu'un appareil peut faire est lu dans les pilotes que le noyau lui a donnés, pas
dans son nom ; sur Windows, dans la classe de ces pilotes. Chacun est signalé une fois : ensuite il est connu. Ce qui était branché au premier démarrage de Tracewarden est tenu pour connu.

**Ce qu'il ne voit pas :** un appareil qui copie les numéros de ton propre clavier. Beaucoup de claviers n'ont pas de numéro de série, donc le même
modèle suffit. Il ne bloque rien : l'alerte vient environ deux secondes après le branchement, et un appareil rapide a déjà tapé. Les claviers
Bluetooth ne sont pas des appareils USB.

## Essayer chez soi

Sur ta propre machine :

1. Branche une clé USB qui n'est jamais venue ici : TW-PHY-001 en quelques secondes dans `tracewarden watch`.
2. Débranche-la et rebranche-la : rien, elle est connue.
3. Branche un autre clavier, ou le récepteur d'un clavier sans fil : TW-PHY-013.

Pour repartir comme si rien n'avait jamais été branché : arrête `tw-core`, supprime `/var/lib/tracewarden/devices.json`, et démarre-le.
Sur Windows, le service est `TracewardenCore` et le fichier `C:\ProgramData\Tracewarden\state\devices.json`.

Les règles sont dans `rules/devices/`, avec les événements sur lesquels elles sont testées.

## Pour aller plus loin

- MITRE ATT&CK : [ajouts de matériel](https://attack.mitre.org/techniques/T1200/), [frappes injectées](https://attack.mitre.org/techniques/T1674/)
- [FBI : des appareils envoyés à des entreprises par FIN7](https://www.bleepingcomputer.com/news/security/fbi-hackers-target-us-defense-firms-with-malicious-usb-packages/)
- [USBGuard](https://usbguard.github.io/), pour n'accepter que ce que tu as approuvé
- `docs/adr/0020-usb-devices.md` : comment Tracewarden lit l'USB, et ce qu'il ne peut pas dire ; `docs/adr/0036-usb-devices-on-windows.md` pour Windows
