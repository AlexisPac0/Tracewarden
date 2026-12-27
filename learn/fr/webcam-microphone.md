# Webcam et micro

Pour l'alerte TW-PHY-006.

## Ce qui s'est passé

Un programme a ouvert la webcam ou le micro, et il n'est pas de ceux qui sont faits pour ça. L'alerte nomme le programme, et dit `camera` ou
`microphone`.

Sais-tu pourquoi ? Les raisons honnêtes :

- tu utilises un programme d'appel ou d'enregistrement que Tracewarden ne connaît pas, ou qui est dans ton dossier personnel ;
- tu as lancé `ffmpeg`, `arecord` ou un script toi-même ;
- la connexion par le visage (Howdy) te regarde à chaque déverrouillage.

Dans ce cas, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro. Ce programme ou ce script pourra le faire, et rien d'autre, tant que son fichier ne change pas. Pour tout un dossier, écris-le dans `/etc/tracewarden/config.toml`, puis `sudo systemctl restart tw-core` :

```toml
[capture]
allow = ["/home/alice/apps/obs"]
```

**N'y mets jamais `python`, `ffmpeg`, `bash` ni `gst-launch-1.0`** : un espion les utilise aussi.

**Si tu ne sais pas**, couvre la webcam, débranche la machine du réseau, puis regarde qui c'est :

```sh
tracewarden capture                          # qui s'en sert maintenant, dans ta session et sans sudo
sudo fuser -v /dev/video* /dev/snd/pcm*c     # qui les a ouverts, pour tous les utilisateurs
ps -fp PID                                   # sa commande, avec le numéro de l'alerte
tracewarden watch                            # ce qui s'est passé d'autre à ce moment-là
crontab -l; ls ~/.config/autostart ~/.config/systemd/user
```

Si c'est un programme que tu n'as pas installé, quelqu'un d'autre est entré. Il lit tes fichiers aussi facilement qu'il filme : change tes mots de
passe depuis un autre appareil, et vois `tracewarden learn stolen-secrets`.

## Comment marche l'attaque

Un programme qui tourne à ton nom peut te filmer : un bureau Linux ne demande la permission à personne. Ce qui tourne est la même chose que pour
n'importe quel vol : un paquet, un jeu piraté, une commande copiée d'une page.

- [T1125](https://attack.mitre.org/techniques/T1125/) : la webcam. Les outils de contrôle à distance ont un bouton pour ça. Ce qui est pris sert à
  menacer, ou à savoir qui travaille là et quand.
- [T1123](https://attack.mitre.org/techniques/T1123/) : le micro, qui n'a pas de voyant.

Le voyant d'une webcam vaut ce que vaut son fabricant. En 2013, deux chercheurs ont allumé la webcam d'anciens MacBook sans lui.

**Un mail qui dit « je t'ai filmé » avec un vieux mot de passe à toi est du bluff**, envoyé à des millions de gens. Le mot de passe vient de la fuite
d'un site. Change-le là où tu l'utilises encore, et ne paie pas.

## Comment se défendre

- **Couvre la webcam** quand tu ne t'en sers pas. Aucun programme ne traverse un morceau de ruban.
- Beaucoup de portables ont une touche ou un interrupteur qui coupe la webcam ou le micro.
- Installe les programmes d'appel depuis Flatpak, ou utilise-les dans le navigateur, qui te demande pour chaque site.
- Une webcam dont tu ne te sers jamais peut être coupée pour de bon :
  `echo "blacklist uvcvideo" | sudo tee /etc/modprobe.d/no-webcam.conf`, puis redémarre.

**Ce que fait Tracewarden :** le noyau lui dit qui ouvre ces appareils, et PipeWire pour qui il le fait. Il ne les ouvre jamais lui-même. Le même
programme est signalé une fois toutes les dix minutes.

**Ce qu'il ne voit pas :**

- **Les programmes qui passent par PipeWire, sauf si tu surveilles depuis ta session** : Firefox sur Fedora, et presque tous ceux qui enregistrent du
  son. Pour le noyau, c'est PipeWire qui a l'appareil. `tracewarden watch` et les notifications du bureau les nomment, et `tracewarden capture` quand
  tu demandes. Ces alertes ne sont pas dans le journal, donc `tracewarden status` ne les montre pas.
- Qui est derrière le côté PulseAudio de PipeWire, à coup sûr : il ne sait que ce que le programme dit de lui-même. `tracewarden capture` écrit
  « by its own word », et un espion peut donner le numéro de ton navigateur.
- Ce que fait un programme attendu : un site à qui tu as donné la webcam, c'est le navigateur.
- S'il filme, ou regarde seulement ce que la webcam sait faire : on sait qu'il l'a ouverte, rien de plus.
- Sur Windows, un programme qui le sait : Tracewarden y lit ce que Windows écrit pour ses propres réglages, dans ta session, et un programme qui tourne comme toi peut
  le changer.

## Essayer chez soi

Sur ta propre machine, avec une webcam :

1. `tracewarden watch` dans un terminal.
2. `python3 -c 'import time; f = open("/dev/video0"); time.sleep(1)'` dans un autre : TW-PHY-006 tout de suite, avec `python3` et `camera`. Cela
   ouvre la webcam et ne prend aucune image.
3. `arecord -d 1 -D hw:0 /dev/null` enregistre une seconde de son pour personne. S'il dit que l'appareil est occupé, c'est PipeWire qui l'a.
4. `timeout 5 parecord /dev/null` : TW-PHY-006 avec `/usr/bin/pacat`, par PipeWire. Pendant qu'il tourne, `tracewarden capture` le liste.
5. Un appel vidéo dans ton navigateur : aucune alerte, car les navigateurs sont attendus, et `tracewarden capture` le liste.

## Pour aller plus loin

- [MITRE ATT&CK T1125](https://attack.mitre.org/techniques/T1125/), [T1123](https://attack.mitre.org/techniques/T1123/)
- [iSeeYou : éteindre le voyant de la webcam d'un MacBook](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/brocker)
- `docs/adr/0023-webcams-and-microphones.md` : comment on le sait, et ce qu'on ne sait pas
