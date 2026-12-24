# Revenir après un redémarrage, sur Windows

Pour les alertes TW-WIN-002 et TW-WIN-003.

## Ce qui s'est passé

- **TW-WIN-003, quelque chose de suspect démarrera tout seul.** Un service, une tâche planifiée, ou quelque chose qui démarre avec ta session a été créé, et ce qu'il lance est étrange : une ligne de commande, un script, ou un programme dans
  un dossier où tout le monde écrit, comme `C:\Users\Public` ou les fichiers temporaires.
- **TW-WIN-002, un compte a été créé, ou est devenu administrateur.** L'alerte donne son nom et qui l'a fait. Windows ne donne que le numéro d'un compte qui devient
  administrateur : la première commande ci-dessous dit à qui il est.

**C'était toi ?** Tu as peut-être ajouté un compte pour quelqu'un, ou un script à toi qui tourne tous les jours. Dans ce cas, il n'y a rien à faire.

Sinon, regarde ce que c'est avant de l'enlever, et note son nom et son chemin :

```powershell
Get-LocalUser | Select-Object Name, SID, Enabled
Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskPath, TaskName
Get-CimInstance Win32_Service | Select-Object Name, PathName, StartMode
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location
```

Puis enlève-le, avec son vrai nom :

```powershell
Unregister-ScheduledTask -TaskName NAME
sc.exe delete NAME
Remove-LocalUser -Name NAME
```

## Comment marche l'attaque

Un programme lancé une fois meurt quand la machine redémarre. Le premier souci d'un intrus est donc d'être relancé : par un service, qui tourne avec tous les droits
([T1543.003](https://attack.mitre.org/techniques/T1543/003/)), ou par une tâche ([T1053.005](https://attack.mitre.org/techniques/T1053/005/)). Sans ces droits,
il prend ce qui démarre avec la session ([T1547.001](https://attack.mitre.org/techniques/T1547/001/)). Un nouveau compte fait encore mieux : il ouvre la porte d'entrée, avec un
mot de passe qu'il a choisi ([T1136.001](https://attack.mitre.org/techniques/T1136/001/)).

**En vrai :** Stuxnet, découvert en 2010, installait deux services qui ressemblaient aux pilotes d'une marque connue pour démarrer avec chaque machine.

## Comment se défendre

- Sers-toi d'un compte ordinaire tous les jours : créer un service ou un administrateur demande alors un mot de passe.
- Regarde ce qui démarre tout seul avec [Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), de Microsoft. Cache ce qui est signé par Microsoft, et lis le reste.

**Ce que fait Tracewarden :** il lit chaque nouveau service, tâche et compte dans le journal d'événements de Windows, et ce qui est ajouté aux clés `Run` et au dossier Démarrage. Ceux des programmes ordinaires sont gardés dans son journal, sans alerte.

**Ce qu'il ne voit pas :** les endroits plus rares où un programme peut attendre, qu'Autoruns liste. Un nom bien choisi dans `C:\Program Files` n'a pas l'air suspect non plus.

## Essayer chez soi

Sur ta propre machine, crée une tâche qui ne fait rien, puis enlève-la. Dans un terminal d'administrateur :

```powershell
schtasks /create /tn tw-test /tr "cmd /c exit" /sc once /st 23:59 /f
schtasks /delete /tn tw-test /f
```

## Pour aller plus loin

- [Persistence](https://attack.mitre.org/tactics/TA0003/), par MITRE : tous les moyens connus de revenir
