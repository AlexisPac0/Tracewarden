import type { Language } from "./text";

/** What an alert means, and when it is only you. */
export type Words = { what: string; you: string };

/** By feature. A test checks that each rule has its words in both languages. */
export const words: Record<string, Record<Language, Words>> = {
  "TW-EXE-002": {
    en: {
      what: "It did not go through sudo or anything that gives this right. A flaw of the system was very likely used. Unplug the network first.",
      you: "Almost never. Only if you are trying a flaw on purpose, for a course.",
    },
    fr: {
      what: "Il n’est pas passé par sudo ni par rien qui donne ce droit. Une faille du système a très probablement servi. Commence par couper le réseau.",
      you: "Presque jamais. Seulement si tu essaies une faille exprès, pour un cours.",
    },
  },
  "TW-EXE-003": {
    en: {
      what: "It has no need of one. A macro in a document, or a flaw in a server, does this to run commands.",
      you: "Possibly, if you wrote a macro, or a site that runs commands.",
    },
    fr: {
      what: "Il n’en a pas besoin. Une macro dans un document, ou une faille dans un serveur, fait cela pour lancer des commandes.",
      you: "Peut-être, si tu as écrit une macro, ou un site qui lance des commandes.",
    },
  },
  "TW-EXE-004": {
    en: {
      what: "What they type runs here, and they read the answers. Unplug the network first.",
      you: "Only if you opened it yourself, for a course or a test.",
    },
    fr: {
      what: "Ce qu’il tape s’exécute ici, et il lit les réponses. Commence par couper le réseau.",
      you: "Seulement si tu l’as ouvert toi-même, pour un cours ou un essai.",
    },
  },
  "TW-EXE-005": {
    en: {
      what: "Anyone can write in this folder, so this is where attackers drop their tools.",
      you: "Likely, if you just opened an AppImage, installed something with a script, or compiled a program.",
    },
    fr: {
      what: "Tout le monde peut écrire dans ce dossier : c’est là que les attaquants posent leurs outils.",
      you: "Probablement, si tu viens d’ouvrir une AppImage, d’installer quelque chose avec un script, ou de compiler un programme.",
    },
  },
  "TW-EXE-008": {
    en: {
      what: "Every program that starts now loads this library first. It can read what they do, and hide.",
      you: "Rarely. A few tools for measuring or for games ask for it, and then you wrote it there yourself.",
    },
    fr: {
      what: "Chaque programme qui démarre charge d’abord cette bibliothèque. Elle peut lire ce qu’ils font, et se cacher.",
      you: "C’est rare. Quelques outils de mesure ou de jeu le demandent, et tu l’as alors écrit toi-même.",
    },
  },
  "TW-EXE-009": {
    en: {
      what: "Something will start by itself: with the machine, with your session, or at a given hour.",
      you: "Likely, if you just installed or updated a program.",
    },
    fr: {
      what: "Quelque chose va démarrer tout seul : avec la machine, avec ta session, ou à une heure donnée.",
      you: "Probablement, si tu viens d’installer un programme ou de le mettre à jour.",
    },
  },
  "TW-EXE-010": {
    en: {
      what: "Whoever starts this program gets rights they do not have, often those of root.",
      you: "Likely, if you just installed something: ping, Wireshark, VirtualBox and browsers need it.",
    },
    fr: {
      what: "Celui qui lance ce programme reçoit des droits qu’il n’a pas, souvent ceux de root.",
      you: "Probablement, si tu viens d’installer quelque chose : ping, Wireshark, VirtualBox et les navigateurs en ont besoin.",
    },
  },
  "TW-EXE-011": {
    en: {
      what: "There is nothing to find on the disk, and that is usually the reason to do it.",
      you: "Rarely: a few tools for containers do it.",
    },
    fr: {
      what: "Il n’y a rien à trouver sur le disque, et c’est en général la raison de le faire.",
      you: "C’est rare : quelques outils pour conteneurs le font.",
    },
  },
  "TW-EXE-018": {
    en: {
      what: "This program gives the rights of root to whoever starts it. No package puts one in this place.",
      you: "Only if you follow a course on security, or set it yourself with sudo.",
    },
    fr: {
      what: "Ce programme donne les droits de root à celui qui le lance. Aucun paquet n’en met un à cet endroit.",
      you: "Seulement si tu suis un cours de sécurité, ou si tu l’as fait toi-même avec sudo.",
    },
  },
  "TW-FIL-001": {
    en: {
      what: "A file that decides how the system works is not the same as before.",
      you: "Likely: updates and settings panels change them.",
    },
    fr: {
      what: "Un fichier qui décide du fonctionnement du système n’est plus le même.",
      you: "Probablement : les mises à jour et les panneaux de réglages les changent.",
    },
  },
  "TW-FIL-004": {
    en: {
      what: "Only a browser reads this file. With it, a thief opens your accounts, often without any password.",
      you: "Yes, if you import your passwords into another browser, or save your files with a tool we do not know.",
    },
    fr: {
      what: "Seul un navigateur lit ce fichier. Avec lui, un voleur ouvre tes comptes, souvent sans mot de passe.",
      you: "Oui, si tu importes tes mots de passe dans un autre navigateur, ou si tu sauvegardes tes fichiers avec un outil que nous ne connaissons pas.",
    },
  },
  "TW-FIL-007": {
    en: {
      what: "Photos or documents just turned to noise, as ransomware does. If it is not you, hold the power button until the machine is off: each second saves files.",
      you: "Only if you were encrypting a folder, with GnuPG for example.",
    },
    fr: {
      what: "Des photos ou des documents viennent de devenir du bruit, comme avec un rançongiciel. Si ce n’est pas toi, garde le bouton d’alimentation appuyé jusqu’à l’extinction : chaque seconde sauve des fichiers.",
      you: "Seulement si tu étais en train de chiffrer un dossier, avec GnuPG par exemple.",
    },
  },
  "TW-FIL-014": {
    en: {
      what: "This key opens the servers and the code you use. SSH and Git read it, few others do.",
      you: "Yes, if you just opened the file, or use another program that connects by SSH.",
    },
    fr: {
      what: "Cette clé ouvre les serveurs et le code que tu utilises. SSH et Git la lisent, peu d’autres.",
      you: "Oui, si tu viens d’ouvrir le fichier, ou si tu utilises un autre programme qui se connecte en SSH.",
    },
  },
  "TW-FIL-015": {
    en: {
      what: "The keyring holds the passwords of your programs, and a GnuPG key signs in your name.",
      you: "Yes, if you save your files with a tool we do not know.",
    },
    fr: {
      what: "Le trousseau garde les mots de passe de tes programmes, et une clé GnuPG signe en ton nom.",
      you: "Oui, si tu sauvegardes tes fichiers avec un outil que nous ne connaissons pas.",
    },
  },
  "TW-FIL-016": {
    en: {
      what: "With this token, someone publishes packages in your name on npm, PyPI or crates.io.",
      you: "Yes, if you just published something, or if your Node.js is in your home, as with nvm.",
    },
    fr: {
      what: "Avec ce jeton, quelqu’un publie des paquets en ton nom sur npm, PyPI ou crates.io.",
      you: "Oui, si tu viens de publier quelque chose, ou si ton Node.js est dans ton dossier personnel, comme avec nvm.",
    },
  },
  "TW-FIL-017": {
    en: {
      what: "This token opens your code on GitHub or GitLab, private too. Git reads it, few others do.",
      you: "Yes, if you just used a tool that speaks to GitHub by itself.",
    },
    fr: {
      what: "Ce jeton ouvre ton code sur GitHub ou GitLab, même privé. Git le lit, peu d’autres.",
      you: "Oui, si tu viens d’utiliser un outil qui parle tout seul à GitHub.",
    },
  },
  "TW-FIL-018": {
    en: {
      what: "These keys command servers, and what they do is on your bill.",
      you: "Yes, if you just used the tools of AWS or of Google Cloud, or a program of yours that speaks to them.",
    },
    fr: {
      what: "Ces clés commandent des serveurs, et ce qu’ils font est sur ta facture.",
      you: "Oui, si tu viens d’utiliser les outils d’AWS ou de Google Cloud, ou un programme à toi qui leur parle.",
    },
  },
  "TW-FIL-019": {
    en: {
      what: "A tool reads its own secret. This program read three kinds within a minute, as a thief does. Turn this machine off before you revoke anything.",
      you: "Only if you were saving or searching your whole home.",
    },
    fr: {
      what: "Un outil lit son propre secret. Ce programme en a lu trois sortes en une minute, comme un voleur. Éteins cette machine avant de révoquer quoi que ce soit.",
      you: "Seulement si tu étais en train de sauvegarder ou de fouiller tout ton dossier personnel.",
    },
  },
  "TW-RSP-005": {
    en: {
      what: "This program was encrypting files. On Linux it is paused: it does no more harm and loses nothing. On Windows it is closed, and what it had not saved is lost. In a simulation, it was only named.",
      you: "If so, let it go on: “tracewarden pauses”, in a terminal, gives the command; on Windows, start it again. If not, on Linux, it gives the one to end it.",
    },
    fr: {
      what: "Ce programme chiffrait des fichiers. Sous Linux, il est mis en pause : il ne fait plus de mal et ne perd rien. Sous Windows, il est fermé, et ce qu’il n’avait pas enregistré est perdu. En simulation, il a seulement été nommé.",
      you: "Si oui, laisse-le continuer : « tracewarden pauses », dans un terminal, donne la commande ; sous Windows, relance-le. Sinon, sous Linux, il donne celle pour y mettre fin.",
    },
  },
  "TW-IDN-001": {
    en: {
      what: "A machine tries passwords one after the other. It did not get in.",
      you: "Only if it is your own machine and you forgot the password.",
    },
    fr: {
      what: "Une machine essaie des mots de passe les uns après les autres. Elle n’est pas entrée.",
      you: "Seulement si c’est ta propre machine et que tu as oublié le mot de passe.",
    },
  },
  "TW-IDN-002": {
    en: {
      what: "After many wrong passwords, this address got in. It may have found the right one.",
      you: "Yes, if it was you who hesitated between several passwords.",
    },
    fr: {
      what: "Après beaucoup de mots de passe faux, cette adresse est entrée. Elle a peut-être trouvé le bon.",
      you: "Oui, si c’est toi qui as hésité entre plusieurs mots de passe.",
    },
  },
  "TW-IDN-003": {
    en: {
      what: "An account was added, removed or changed. A hidden account is a way to come back.",
      you: "Likely, if you just installed a service: many come with their own account.",
    },
    fr: {
      what: "Un compte a été ajouté, enlevé ou changé. Un compte caché est un moyen de revenir.",
      you: "Probablement, si tu viens d’installer un service : beaucoup viennent avec leur compte.",
    },
  },
  "TW-IDN-004": {
    en: {
      what: "Whoever has a key of this list connects as this user, without a password.",
      you: "Yes, if you just added a key, for example with ssh-copy-id.",
    },
    fr: {
      what: "Celui qui a une clé de cette liste se connecte comme cet utilisateur, sans mot de passe.",
      you: "Oui, si tu viens d’ajouter une clé, par exemple avec ssh-copy-id.",
    },
  },
  "TW-IDN-009": {
    en: {
      what: "These files decide who may log in. Changed, they can accept any password, or copy yours.",
      you: "Likely after an update, or if you just set up a fingerprint reader.",
    },
    fr: {
      what: "Ces fichiers décident qui peut se connecter. Changés, ils peuvent accepter n’importe quel mot de passe, ou copier le tien.",
      you: "Probablement après une mise à jour, ou si tu viens de régler un lecteur d’empreintes.",
    },
  },
  "TW-IDN-012": {
    en: {
      what: "Someone on this machine, or a program, gives wrong passwords.",
      you: "Likely, if you mistyped yours several times.",
    },
    fr: {
      what: "Quelqu’un sur cette machine, ou un programme, donne de mauvais mots de passe.",
      you: "Probablement, si tu as mal tapé le tien plusieurs fois.",
    },
  },
  "TW-IDN-013": {
    en: {
      what: "Someone was guessing the password of this account, maybe from several addresses, and someone just got in.",
      you: "Yes, if you just connected to this machine.",
    },
    fr: {
      what: "Quelqu’un cherchait le mot de passe de ce compte, peut-être depuis plusieurs adresses, et quelqu’un vient d’entrer.",
      you: "Oui, si tu viens de te connecter à cette machine.",
    },
  },
  "TW-IDN-014": {
    en: {
      what: "The list of keys is somewhere else, where we do not see it change.",
      you: "Yes, if you keep your settings in a folder of your own, with links.",
    },
    fr: {
      what: "La liste des clés est ailleurs, là où nous ne la voyons pas changer.",
      you: "Oui, si tu ranges tes réglages dans un dossier à toi, avec des liens.",
    },
  },
  "TW-IDN-015": {
    en: {
      what: "These rules decide who may become root. A single line gives everything, without a password.",
      you: "Yes, if you just edited them, or installed a tool that needs it.",
    },
    fr: {
      what: "Ces règles décident qui peut devenir root. Une seule ligne donne tout, sans mot de passe.",
      you: "Oui, si tu viens de les modifier, ou d’installer un outil qui en a besoin.",
    },
  },
  "TW-NET-002": {
    en: {
      what: "The other machines of the network can connect to yours through this program.",
      you: "Likely, if you just started a small server, a game or a tool that shares files.",
    },
    fr: {
      what: "Les autres machines du réseau peuvent se connecter à la tienne par ce programme.",
      you: "Probablement, si tu viens de lancer un petit serveur, un jeu ou un outil de partage.",
    },
  },
  "TW-NET-017": {
    en: {
      what: "It waits for someone to connect, from a place or with a tool that attackers use to come back. On Windows, PowerShell is one.",
      you: "Only if you started it yourself, for a course or to send a file.",
    },
    fr: {
      what: "Il attend que quelqu’un se connecte, depuis un endroit ou avec un outil que les attaquants utilisent pour revenir. Sous Windows, PowerShell en est un.",
      you: "Seulement si tu l’as lancé toi-même, pour un cours ou pour envoyer un fichier.",
    },
  },
  "TW-NET-004": {
    en: {
      what: "A shell never needs to. Someone may be typing in it from elsewhere. Unplug the network first.",
      you: "Only if a script of yours tests a site with /dev/tcp.",
    },
    fr: {
      what: "Un shell n’en a jamais besoin. Quelqu’un y tape peut-être depuis ailleurs. Débranche d’abord le réseau.",
      you: "Seulement si un script à toi teste un site avec /dev/tcp.",
    },
  },
  "TW-NET-018": {
    en: {
      what: "It is in a cache, in settings or among temporary files, where thieves of passwords hide. It is told once.",
      you: "Likely, if you just started an installer, an AppImage or a tool that fetches others, such as uvx or puppeteer.",
    },
    fr: {
      what: "Il est dans un cache, dans des réglages ou parmi des fichiers temporaires, là où se cachent les voleurs de mots de passe. Il est signalé une fois.",
      you: "Probablement, si tu viens de lancer un installateur, une AppImage ou un outil qui en télécharge d’autres, comme uvx ou puppeteer.",
    },
  },
  "TW-NET-019": {
    en: {
      what: "It was installed in your own folder, so nobody else vouches for it. It is told once, to be found here if something else is wrong.",
      you: "Very likely: Steam, Discord, an editor or a tool that you installed.",
    },
    fr: {
      what: "Il a été installé dans ton dossier personnel, donc personne d’autre ne s’en porte garant. Il est signalé une fois, pour le retrouver ici si autre chose ne va pas.",
      you: "Très probablement : Steam, Discord, un éditeur ou un outil que tu as installé.",
    },
  },
  "TW-NET-020": {
    en: {
      what: "This tool carries anything from one machine to another, or runs a script. Attackers use it to send files out or to get orders.",
      you: "Yes, if you know this tool and just used it.",
    },
    fr: {
      what: "Cet outil transporte n’importe quoi d’une machine à une autre, ou lance un script. Les attaquants s’en servent pour sortir des fichiers ou recevoir des ordres.",
      you: "Oui, si tu connais cet outil et que tu viens de l’utiliser.",
    },
  },
  "TW-NET-021": {
    en: {
      what: "This program has nothing to do on the Internet. Thieves of passwords start one, empty it, and hide in it. Unplug the network first.",
      you: "Very unlikely.",
    },
    fr: {
      what: "Ce programme n’a rien à faire sur Internet. Les voleurs de mots de passe en lancent un, le vident et se cachent dedans. Débranche d’abord le réseau.",
      you: "Très peu probable.",
    },
  },
  "TW-NET-022": {
    en: {
      what: "PowerShell often goes to web sites, and rarely elsewhere. Someone may be typing in it from another machine.",
      you: "Yes, if a script of yours sends mail, asks a database or tests a port.",
    },
    fr: {
      what: "PowerShell va souvent sur des sites web, et rarement ailleurs. Quelqu’un y tape peut-être depuis une autre machine.",
      you: "Oui, si un script à toi envoie un mail, interroge une base de données ou teste un port.",
    },
  },
  "TW-PHY-001": {
    en: {
      what: "It had never been seen on this machine. It is known from now on.",
      you: "Very likely, if you just plugged it in.",
    },
    fr: {
      what: "Il n’avait jamais été vu sur cette machine. Il est connu maintenant.",
      you: "Très probablement, si tu viens de le brancher.",
    },
  },
  "TW-PHY-006": {
    en: {
      what: "This program is not one of those made to film or to record.",
      you: "Yes, if you were recording your screen or your voice with it.",
    },
    fr: {
      what: "Ce programme n’est pas de ceux qui sont faits pour filmer ou enregistrer.",
      you: "Oui, si tu enregistrais ton écran ou ta voix avec lui.",
    },
  },
  "TW-PHY-013": {
    en: {
      what: "The machine obeys it as it obeys you. A trapped cable or adapter does this, and types very fast.",
      you: "Yes, if it is your new keyboard, or something with buttons such as a headset.",
    },
    fr: {
      what: "La machine lui obéit comme à toi. Un câble ou un adaptateur piégé fait cela, et tape très vite.",
      you: "Oui, si c’est ton nouveau clavier, ou un objet avec des boutons comme un casque.",
    },
  },
  "TW-PHY-014": {
    en: {
      what: "A USB stick has no reason to type. This is how trapped sticks take over a machine.",
      you: "Rarely: only a few tools for developers do both.",
    },
    fr: {
      what: "Une clé USB n’a aucune raison de taper au clavier. C’est ainsi que les clés piégées prennent une machine.",
      you: "C’est rare : seuls quelques outils pour développeurs font les deux.",
    },
  },
  "TW-SELF-011": {
    en: {
      what: "The rules or the configuration of Tracewarden are not the same: it may see less than before.",
      you: "Yes, if you just changed them, or updated Tracewarden.",
    },
    fr: {
      what: "Les règles ou la configuration de Tracewarden ne sont plus les mêmes : il voit peut-être moins qu’avant.",
      you: "Oui, si tu viens de les changer, ou de mettre Tracewarden à jour.",
    },
  },
  "TW-SVC-001": {
    en: {
      what: "This address tries known attacks against your web server. Most sites get them every day.",
      you: "Only if you are testing your own site.",
    },
    fr: {
      what: "Cette adresse essaie des attaques connues contre ton serveur web. La plupart des sites en reçoivent chaque jour.",
      you: "Seulement si tu testes ton propre site.",
    },
  },
  "TW-SVC-002": {
    en: {
      what: "It looks for forgotten pages and files on your web server.",
      you: "Possibly, if a page of your site has many broken links.",
    },
    fr: {
      what: "Elle cherche des pages et des fichiers oubliés sur ton serveur web.",
      you: "Peut-être, si une page de ton site a beaucoup de liens cassés.",
    },
  },
  "TW-SVC-009": {
    en: {
      what: "The file was sent to whoever asked. Take what it holds as known by all.",
      you: "Only if you asked for it yourself to test.",
    },
    fr: {
      what: "Le fichier a été envoyé à celui qui l’a demandé. Considère que tout le monde connaît ce qu’il contient.",
      you: "Seulement si tu l’as demandé toi-même pour tester.",
    },
  },
  "TW-SVC-010": {
    en: {
      what: "The web server answered an attack as if all was well. Whoever sent it may have read files, or run commands.",
      you: "Only if you are testing your own site.",
    },
    fr: {
      what: "Le serveur web a répondu à une attaque comme si tout allait bien. Son auteur a peut-être lu des fichiers, ou lancé des commandes.",
      you: "Seulement si tu testes ton propre site.",
    },
  },
  "TW-SVC-011": {
    en: {
      what: "This address tries passwords on a login page.",
      you: "Yes, if you forgot the password of your own site.",
    },
    fr: {
      what: "Cette adresse essaie des mots de passe sur une page de connexion.",
      you: "Oui, si tu as oublié le mot de passe de ton propre site.",
    },
  },
  "TW-WIN-001": {
    en: {
      what: "This is the first thing an intruder does once inside. Turn it on again, then look at what came just before.",
      you: "Possibly, if you or an installer added an exclusion for a game or a project.",
    },
    fr: {
      what: "C’est la première chose que fait un intrus une fois entré. Rallume-le, puis regarde ce qui est arrivé juste avant.",
      you: "Peut-être, si toi ou un installateur avez ajouté une exclusion pour un jeu ou un projet.",
    },
  },
  "TW-WIN-002": {
    en: {
      what: "An intruder comes back this way, with a password of their own.",
      you: "Yes, if you just added an account for someone.",
    },
    fr: {
      what: "Un intrus revient par là, avec un mot de passe à lui.",
      you: "Oui, si tu viens d’ajouter un compte pour quelqu’un.",
    },
  },
  "TW-WIN-003": {
    en: {
      what: "A service, a task, or something that starts with your session will run a command line, a script, or a program from a folder where anyone writes.",
      you: "Possibly, if you made a task for a script of your own.",
    },
    fr: {
      what: "Un service, une tâche, ou quelque chose qui démarre avec ta session lancera une ligne de commande, un script, ou un programme d’un dossier où tout le monde écrit.",
      you: "Peut-être, si tu as créé une tâche pour un script à toi.",
    },
  },
  "TW-WIN-004": {
    en: {
      what: "Nobody needs to do it. An intruder does, to hide what came before.",
      you: "Yes, if you emptied it yourself in the Event Viewer.",
    },
    fr: {
      what: "Personne n’a besoin de le faire. Un intrus le fait pour cacher ce qui est arrivé avant.",
      you: "Oui, si tu l’as vidé toi-même dans l’Observateur d’événements.",
    },
  },
  "TW-WIN-005": {
    en: {
      what: "A machine tries passwords one after the other. It did not get in.",
      you: "Often, if it is a device of yours that kept an old password.",
    },
    fr: {
      what: "Une machine essaie des mots de passe les uns après les autres. Elle n’est pas entrée.",
      you: "Souvent, si c’est un de tes appareils qui a gardé un ancien mot de passe.",
    },
  },
  "TW-WIN-009": {
    en: {
      what: "The tools of Windows were used to bring in something else. Look at the address in the command.",
      you: "Possibly, if you just installed a tool for developers.",
    },
    fr: {
      what: "Les outils de Windows ont servi à faire entrer autre chose. Regarde l’adresse dans la commande.",
      you: "Peut-être, si tu viens d’installer un outil de développeur.",
    },
  },
  "TW-WIN-011": {
    en: {
      what: "It can now log in as you, here and elsewhere. Unplug the network, then change your passwords from another device.",
      you: "Almost never. Only if you did it on purpose, for a course.",
    },
    fr: {
      what: "Il peut maintenant se connecter à ta place, ici et ailleurs. Coupe le réseau, puis change tes mots de passe depuis un autre appareil.",
      you: "Presque jamais. Seulement si tu l’as fait exprès, pour un cours.",
    },
  },
  "TW-WIN-012": {
    en: {
      what: "A ransomware does this just before it encrypts the files. If it is not you, turn the machine off now.",
      you: "Only if you were freeing space on the disk, with this command.",
    },
    fr: {
      what: "Un rançongiciel fait cela juste avant de chiffrer les fichiers. Si ce n’est pas toi, éteins la machine tout de suite.",
      you: "Seulement si tu libérais de la place sur le disque, avec cette commande.",
    },
  },
  "TW-WIN-015": {
    en: {
      what: "After many wrong passwords, this address got in. It may have found the right one.",
      you: "Yes, if it was you who hesitated between several passwords.",
    },
    fr: {
      what: "Après beaucoup de mots de passe faux, cette adresse est entrée. Elle a peut-être trouvé le bon.",
      you: "Oui, si c’est toi qui as hésité entre plusieurs mots de passe.",
    },
  },
  "TW-WIN-016": {
    en: {
      what: "Word or a PDF reader has no need of one. A booby-trapped document does. Close it, and do not open it again.",
      you: "Possibly, if you wrote a macro that does it.",
    },
    fr: {
      what: "Word ou un lecteur de PDF n’en a pas besoin. Un document piégé, si. Ferme-le, et ne l’ouvre plus.",
      you: "Peut-être, si tu as écrit une macro qui le fait.",
    },
  },
  "TW-WIN-017": {
    en: {
      what: "Defender has usually put it aside already. Look at where the file came from.",
      you: "Possibly, if it is a cracked program or a tool for a course.",
    },
    fr: {
      what: "Defender l’a en général déjà mis de côté. Regarde d’où venait le fichier.",
      you: "Peut-être, si c’est un programme piraté ou un outil pour un cours.",
    },
  },
  "TW-WIN-018": {
    en: {
      what: "Someone in front of this PC, or a program on it, tries passwords for this account.",
      you: "Likely, if you forgot it or if Caps Lock was on.",
    },
    fr: {
      what: "Quelqu’un devant ce PC, ou un programme dessus, essaie des mots de passe pour ce compte.",
      you: "Probablement, si tu l’avais oublié ou si les majuscules étaient bloquées.",
    },
  },
  "TW-WIN-019": {
    en: {
      what: "It was written so that nobody could read it. It is shown here decoded.",
      you: "Possibly: some honest programs do it, to avoid trouble with quotes.",
    },
    fr: {
      what: "Elle était écrite pour que personne ne puisse la lire. Elle est montrée ici décodée.",
      you: "Peut-être : des programmes honnêtes le font, pour éviter des ennuis de guillemets.",
    },
  },
};
