# Les extensions du navigateur

Pour les alertes TW-EXE-019, TW-EXE-020 et TW-EXE-021.

## Ce qui s'est passé

Ton navigateur a une extension qu'il n'avait pas, ou une qui vient maintenant d'ailleurs.

| Alerte | Quoi | Quoi en penser |
| --- | --- | --- |
| TW-EXE-019 | Elle tourne depuis un dossier de cette machine | Haute : **si tu n'écris pas d'extensions toi-même, c'est un programme qui l'a mise là** |
| TW-EXE-020 | Elle ne vient pas du magasin : un fichier a été ouvert, ou une règle ou un autre programme l'a mise là | Moyenne : une entreprise, une école ou un antivirus le font. Les programmes qui changent tes recherches aussi |
| TW-EXE-021 | Elle vient du magasin | Basse : tu viens sans doute de cliquer dessus |

**Si ce n'est pas toi :**

1. Ferme le navigateur. Coupe Internet si tu étais sur le site de ta banque : `tracewarden internet off`.
2. Ouvre la page de ses extensions : `chrome://extensions`, `edge://extensions` ou `about:addons`. Supprime celle que l'alerte nomme. Désactive le *Mode développeur* s'il est activé.
3. Si elle revient ou ne peut pas être supprimée, c'est une règle qui la met là : `chrome://policy`, `edge://policy` ou `about:policies` la montre.
4. Pour TW-EXE-019, supprime le dossier que l'alerte nomme, puis lance `sudo tracewarden hunt` : ce qui l'a ajoutée démarre peut-être tout seul.
5. **Depuis un autre appareil**, change les mots de passe que tu as tapés depuis, et ferme les autres sessions de ta boîte mail et de ta banque.

Où sont les règles :

```sh
ls /etc/opt/chrome/policies/managed /etc/opt/edge/policies/managed /etc/chromium/policies/managed /etc/firefox/policies
```

Sous Windows :

```powershell
Get-ChildItem HKLM:\Software\Policies\Google\Chrome, HKLM:\Software\Policies\Microsoft\Edge, HKLM:\Software\Policies\Mozilla, HKCU:\Software\Policies -Recurse -ErrorAction SilentlyContinue
```

## Comment marche l'attaque

Une extension qui voit toutes les pages voit le mot de passe avant qu'il parte, le code de la banque, l'adresse où va l'argent, et peut changer tout ça à l'écran. Fermer le site ou changer le mot de passe n'y fait rien : elle est toujours là.

Les magasins regardent ce qu'ils publient, et le navigateur demande avant d'en ajouter une. Alors un voleur qui fait déjà tourner un programme sur la machine contourne les deux : il écrit l'extension dans le fichier où le navigateur garde sa liste, comme si quelqu'un l'avait chargée en *mode développeur*. Sous Windows, le navigateur signe ce fichier, pour voir si quelqu'un d'autre y a touché : le voleur trouve les clés sur la machine, et le signe à nouveau. [KREMLIN](https://www.bleepingcomputer.com/news/security/malware-bypasses-browser-checks-to-force-install-chrome-edge-extensions), découvert en 2026, le fait pour lire ce que les gens font sur le site de leur banque, et [un autre](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/crypto-clipper-wallet-swapping-browser-extension-malware/) changeait les adresses de ceux qui envoyaient des cryptomonnaies.

Il y a plus discret : une extension honnête est rachetée, et sa mise à jour suivante ne l'est plus. Rien sur cette machine ne le montre.

[T1176.001](https://attack.mitre.org/techniques/T1176/001/) est son numéro dans MITRE ATT&CK.

## Comment se défendre

- **Aie peu d'extensions.** Chacune de celles qui voient toutes les pages est un programme qui voit ta banque. Supprime celles dont tu ne te sers pas.
- Prends-les dans le magasin seulement, d'un nom que tu connais.
- Ne laisse pas le *Mode développeur* activé.
- Pour la banque, utilise un autre navigateur, ou un autre profil, sans aucune extension.

**Ce que fait Tracewarden.** Il regarde les fichiers où Chrome, Edge, Brave, Chromium, Vivaldi, Opera, Firefox, LibreWolf, Waterfox et Zen écrivent leurs extensions, et dit ce qui est nouveau une quinzaine de secondes plus tard. Il n'a pas besoin de la page du magasin pour ça : rien ne sort de ta machine.

Ici, il n'arrête rien. `sudo tracewarden hunt` montre celles qui étaient là avant.

**Ce qu'il ne voit pas :**

- **Une extension qui était honnête et ne l'est plus**, après une mise à jour.
- Ce qu'elle fait dans les pages.
- Qui l'a ajoutée. Un programme qui écrit dans les fichiers du navigateur peut aussi écrire que le magasin l'a donnée : l'alerte est alors TW-EXE-021, qui est basse. **Regarde chacune de celles que tu n'as pas ajoutées toi-même.**
- Une extension qui n'est là que tant que le navigateur tourne, lancée avec `--load-extension` : le navigateur ne l'écrit pas.
- Un navigateur dont le profil est ailleurs.
- Sous Linux, une extension qui prend exactement la place d'une autre est signalée jusqu'à dix minutes plus tard.

## Essayer chez soi

Sur une machine virtuelle, avec une extension qui ne fait rien :

```sh
mkdir -p ~/nothing && echo '{"manifest_version":3,"name":"Nothing","version":"1"}' > ~/nothing/manifest.json
tracewarden watch
```

Ouvre `chrome://extensions`, active le *Mode développeur*, clique sur *Charger l'extension non empaquetée* et choisis le dossier : TW-EXE-019 arrive une quinzaine de secondes plus tard. Ajoutes-en une depuis le magasin : TW-EXE-021. Puis supprime les deux, et désactive le *Mode développeur*.

## Pour aller plus loin

- [MITRE ATT&CK T1176.001](https://attack.mitre.org/techniques/T1176/001/)
- [Comment un voleur signe la liste à nouveau](https://zerolabs.rubrik.com/blog/inside-ghostchrome-x-chrome-extension-integrity-bypass)
- [Les règles de Chrome](https://chromeenterprise.google/policies/#ExtensionInstallForcelist), dont se servent les entreprises
- `docs/adr/0053-extensions-of-the-browser.md` : ce qui est lu, et par qui
