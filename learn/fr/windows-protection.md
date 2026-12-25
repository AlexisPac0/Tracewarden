# L'antivirus et les journaux de Windows

Pour les alertes TW-WIN-001, TW-WIN-004 et TW-WIN-017.

## Ce qui s'est passé

- **TW-WIN-001, l'antivirus a été éteint, ou on lui a dit de regarder ailleurs.** L'alerte montre la commande s'il y en a eu une, ou ce que
  Defender ne regarde plus. Une exclusion lui dit de ne jamais regarder un dossier, un programme ou un type de fichier.
- **TW-WIN-004, un journal a été vidé.** Windows enlève lui-même les lignes les plus anciennes, donc personne n'a besoin de le faire.
- **TW-WIN-017, l'antivirus a trouvé quelque chose.** Son nom et son fichier sont dans l'alerte. En général, Defender l'a déjà mis de côté.

**C'était toi ?** Tu as peut-être ajouté une exclusion pour un jeu ou un projet, ou vidé un journal en cherchant une panne. Dans ce cas, il n'y a rien à faire.

Sinon, rallume l'antivirus et cherche ce qui est arrivé juste avant dans Tracewarden : celui qui a fait ça avait déjà les droits
d'administrateur.

```powershell
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath     # les dossiers qui ne sont pas regardés
Set-MpPreference -DisableRealtimeMonitoring $false
Start-MpScan -ScanType FullScan
```

## Comment marche l'attaque

Un intrus veut travailler tranquille. Avec les droits d'administrateur, il éteint l'antivirus, ou ajoute une exclusion, ce qui est plus discret : tout reste
vert ([T1562.001](https://attack.mitre.org/techniques/T1562/001/)). À la fin il vide les journaux, pour que personne ne sache comment il est entré
([T1070.001](https://attack.mitre.org/techniques/T1070/001/)).

**En vrai :** NotPetya, en 2017, vidait quatre journaux de chaque machine avec `wevtutil` après l'avoir chiffrée.

## Comment se défendre

- Active la **protection contre les falsifications**, dans Sécurité Windows : aucun programme ne peut alors éteindre Defender, même en administrateur. `tracewarden audit` dit si elle est active.
- Sers-toi d'un compte ordinaire tous les jours, et d'un administrateur seulement pour installer.
- Regarde tes exclusions de temps en temps, avec la première commande ci-dessus.

**Ce que fait Tracewarden :** il lit ce que Defender et le journal lui-même écrivent dans le journal d'événements de Windows, et garde son propre journal, dont chaque ligne est enchaînée à la précédente. Vider
celui de Windows n'y touche pas.

**Ce qu'il ne voit pas :** un autre antivirus que Defender, qui a son propre journal.

## Essayer chez soi

Sur ta propre machine, vide un journal qui contient peu de choses :

```powershell
wevtutil cl "Windows PowerShell"
```

## Pour aller plus loin

- [EICAR](https://www.eicar.org/download-anti-malware-testfile/) : un fichier inoffensif que tout antivirus signale, pour tester le tien
- [La protection contre les falsifications](https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection), par Microsoft
