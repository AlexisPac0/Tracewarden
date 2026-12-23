# Programmes modifiés

Pour `tracewarden verify` (TW-FIL-002).

## Ce qui s'est passé

Un fichier n'est pas celui que son paquet a installé. Pour un réglage, c'est normal, et ils sont listés à part. Pour un programme ou une
bibliothèque, il y a une raison, ou c'est grave.

Les raisons honnêtes :

- `pip`, `npm` ou un installateur lancé avec `sudo` a écrit par-dessus des fichiers du système.
- Toi, ou un guide que tu as suivi, avez remplacé un fichier à la main.
- Le disque est en train de lâcher : d'autres fichiers sont abîmés aussi, et `journalctl -k` montre des erreurs.

| Ce qu'il dit | Quoi en penser |
| --- | --- |
| not what the package installed | Pour `ssh`, `sudo`, `ps`, `ls`, une bibliothèque ou un module de PAM : grave tant que ce n'est pas expliqué |
| something else is in its place | Où mène le lien ? `readlink -f` le dit |
| runs as its owner (setuid) | Un shell ou un interpréteur dans ce cas donne root à tout le monde. Aucune mise à jour ne fait ça |
| everyone can write it | N'importe quel compte de la machine peut y mettre son propre programme |
| missing | Rarement une attaque. La prochaine mise à jour le remettra peut-être |

Pour en savoir plus sur un fichier :

```sh
rpm -qf /usr/bin/ssh; rpm -V openssh-clients          # Fedora
dpkg -S /usr/bin/ssh; dpkg -V openssh-client          # Debian, Ubuntu
ls -l --time-style=full-iso /usr/bin/ssh              # quand a-t-il changé ?
strings /usr/bin/ssh | grep -E 'https?://|/tmp/'
```

Si tu ne peux pas l'expliquer, **garde une copie du fichier avant de réparer** : c'est la preuve. Ensuite, remets le paquet
(`sudo dnf reinstall openssh-clients`, `sudo apt install --reinstall openssh-client`) et cherche comment quelqu'un est devenu root. Si c'était
`ssh`, `sudo` ou PAM, tous les mots de passe tapés depuis sont connus.

## Comment marche l'attaque

Une fois root, un intrus veut pouvoir revenir et ne pas être vu
([T1554](https://attack.mitre.org/techniques/T1554/), un programme de la machine compromis).

- **Pour revenir** : un `sshd` qui accepte un mot de passe à lui. Le malware Ebury change une bibliothèque qu'OpenSSH charge, et vole les mots
  de passe et les clés au passage. ESET compte environ 400 000 serveurs touchés depuis 2009.
- **Pour ne pas être vu** : un `ps` ou un `ls` qui oublie ses programmes. Les premiers rootkits n'étaient que cela.

## Comment se défendre

- Ne lance pas `pip` ni `npm` avec `sudo` : `pipx`, un environnement virtuel ou ton dossier personnel sont faits pour ça. La liste reste alors
  courte, et une attaque se voit.
- Lance `sudo tracewarden verify` une fois maintenant, tant que tu fais confiance à la machine, pour savoir ce qui y est normal.
- Garde le système à jour : il faut d'abord devenir root.

**Ce que fait Tracewarden :** il compare chaque fichier avec l'empreinte que le gestionnaire de paquets a gardée, sans lancer aucun programme
de la machine. Sur Fedora il compare aussi les droits et les propriétaires. TW-FIL-001 surveille les réglages en permanence ; ceci tourne quand
tu le demandes.

**Ce qu'il ne voit pas :** un fichier qu'aucun paquet n'a installé, dans `/usr/local` ou dans un dossier personnel. Un intrus qui a aussi changé
la base des paquets, ou le noyau. Pour le noyau, démarre sur une clé USB, monte le disque, et compare depuis là :

```sh
sudo mount -o ro /dev/sda3 /mnt      # ta propre partition ; sur Fedora, ajoute ,subvol=root
sudo ./tracewarden verify --root /mnt
```

## Essayer chez soi

Sur une machine que tu peux te permettre de casser, ou dans un conteneur :

1. `sudo tracewarden verify` : note ce qui y est déjà.
2. `sudo cp /usr/bin/yes /root/yes; echo x | sudo tee -a /usr/bin/yes` : `yes` marche encore.
3. `sudo tracewarden verify` nomme `/usr/bin/yes`.
4. `sudo cp /root/yes /usr/bin/yes`, et il ne le nomme plus.

## Pour aller plus loin

- [MITRE ATT&CK T1554](https://attack.mitre.org/techniques/T1554/), et [T1014, rootkit](https://attack.mitre.org/techniques/T1014/)
- [ESET à propos d'Ebury](https://eset.com/blog/en/research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/)
- `man rpm`, à *Verify Options*, et `man debsums`
- `docs/adr/0021-files-and-their-packages.md` : comment la comparaison est faite
