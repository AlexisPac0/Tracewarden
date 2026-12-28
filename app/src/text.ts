import { createContext, useContext } from "react";
import type { Lane, ProfileName, Severity } from "./api";
import { checks as frenchChecks } from "./checks.fr";
import { onWindows } from "./system";
import { titleIn } from "./words";

/** The words of the page, in one language. */
export type Text = typeof en;

const some = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const word = (n: number, words: readonly string[]) => words[n] ?? String(n);

const NUMBERS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];
/** What `tw-act` says that it did, or why it did not: the words of `crates/tw-schema/src/act.rs`. */
const OUTCOMES: Record<string, string> = {
  paused: "Mis en pause",
  "would have been paused": "Aurait été mis en pause (simulation)",
  ended: "Fermé",
  "would have been ended": "Aurait été fermé (simulation)",
  "already gone": "Déjà terminé",
  "already gone, and its number given to another process": "Déjà terminé",
  "spared: a service of the system": "Épargné : un service du système",
  "spared: the session or Tracewarden lives by it": "Épargné : ta session ou Tracewarden en dépend",
  "spared: it is part of the desktop": "Épargné : il fait partie du bureau",
  "spared: too many in the last minute": "Épargné : trop en une minute",
  "the system refused": "Le système a refusé",
  "tw-act is not there": "Rien : tw-act ne répond pas",
};

const NOMBRES = ["Aucune", "Une", "Deux", "Trois", "Quatre", "Cinq", "Six", "Sept", "Huit", "Neuf", "Dix"];

const en = {
  screens: "Screens",
  home: "Home",
  language: "Language",
  loading: "Asking tw-core…",
  copy: "Copy",
  copied: "Copied",

  watched: {
    pc: "Your PC is watched.",
    server: "Your server is watched.",
    lab: "Your lab is watched.",
  } as Record<ProfileName, string>,
  notWatched: "Your PC is not watched.",
  toLookAt: (n: number) =>
    n === 0 ? "Nothing to look at." : `${word(n, NUMBERS)} ${n === 1 ? "thing" : "things"} to look at.`,
  since: (time: string) => `Without a break for ${time}.`,
  days: (n: number) => some(n, "day", "days"),
  hours: (n: number) => some(n, "hour", "hours"),
  minutes: (n: number) => some(n, "minute", "minutes"),
  noSensor: "tw-core runs, but its sensor does not answer: nothing new is seen. To start it:",
  notRunning: "tw-core does not run, so nothing is seen. To start it, now and with the machine:",
  cannotSee: "You cannot see the alerts yet.",
  notAllowed: "Only the group tracewarden can. Join it with this, then log out and in again:",
  noAnswer: "tw-core did not answer as it should.",

  alertsToLookAt: "Alerts to look at",
  more: (n: number) => `and ${n} more`,
  severity: { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" } as Record<
    Severity,
    string
  >,
  title: (_feature: string, title: string) => title,
  port: (n: string) => `port ${n}`,

  day: "Your last 24 hours",
  dayLegend: "Each mark is ten minutes where something happened. Alerts are in red.",
  lanes: {
    logins: "Logins",
    programs: "Programs",
    files: "Files",
    network: "Network",
    devices: "Devices",
  } as Record<Lane, string>,
  laneSummary: (busy: number, alerts: number) =>
    `${some(busy, "time", "times")} with activity, ${some(alerts, "alert", "alerts")}`,
  events: (n: number) => some(n, "event", "events"),

  now: "Now",
  watching: (screen: boolean): string => (screen ? "Webcam, microphone, screen" : "Webcam and microphone"),
  camera: "webcam",
  microphone: "microphone",
  screen: "screen",
  nobody: "Nobody uses them",
  openPorts: "Open to the network",
  programs: (n: number) => (n === 0 ? "No program" : some(n, "program", "programs")),
  usb: "Plugged into USB",
  usbDevices: (n: number, fresh: number) =>
    (n === 0 ? "Nothing" : some(n, "device", "devices")) + (fresh > 0 ? `, ${fresh} new` : ""),
  usbOff: "Not watched",
  score: "Security score",
  outOf: (value: number) => `${value} out of 100`,
  notKnown: "Not known",

  alerts: "Alerts",
  filter: "Filter",
  filters: { all: "All", waiting: "To look at", high: "High" },
  seen: "seen",
  noAlerts: "Nothing here.",
  olderAlerts: (n: number) => `${some(n, "older alert", "older alerts")} in the journal`,
  wasItYou: "Was it you?",
  whatToDo: "To look into it",
  isNormal: "It is normal",
  isNormalFor: (who: string) => `${who}: it is normal`,
  doNotTell: "Not to be told again",
  onlyIt:
    "Only it: other scripts and programs still raise the alert. If its file changes, the alert comes back.",
  asksPassword: "Your desktop asks for the password of an administrator.",
  itIsMine: "Yes, it is mine",
  cancel: "Cancel",
  waitsForPassword: "Waiting for the password…",
  declined: "Nothing changed: the password was not given.",
  didNotWork: "It did not work:",
  inTerminal: "In a terminal:",
  saidNormal: (when: string) => `You said that this is normal, ${when}. To take it back: My PC now.`,
  changedSince:
    "You had said that this is normal, but the file is not the same any more. If you did not change it, look into it.",
  refusals: {
    interpreter:
      "This program runs scripts, and which one is not known. To approve it would be to approve them all.",
    tool: "Everyone has this tool, and thieves use it too: it cannot be said to be normal in one click.",
    script: "No script can be approved for this: a thief could go through it.",
    place: "Where this program is is not known, so it could not be told from another one.",
    follows: "This follows another alert, about what the program read first. That is the one to look at.",
  } as Record<string, string>,
  /** The first section of a sheet, as it is written there. */
  sheetStart: "What happened",
  markSeen: "Mark as seen",
  markNotSeen: "Look at it again",
  markAllSeen: "Mark all as seen",
  readSheet: "Read the whole sheet",
  again: "again",
  times: (n: number) => `${n} times`,
  sameTime: "And at the same time",
  absent: "none",
  fields: {
    "target.path": "File",
    action: "What",
    "actor.exe": "Program",
    "target.uri": "Page asked for",
    "target.vendor": "Maker",
    "target.product": "Model",
    "target.vendor_id": "Maker number",
    "target.product_id": "Model number",
    "target.user": "Name given",
    "target.source_ip": "Address",
    "target.privilege": "Right",
    "target.port_number": "Port",
    "target.sign": "Looks like",
    "target.service": "Through",
    "target.secret": "What it holds",
    "target.exe": "Program",
    "target.remote_ip": "The other machine",
    "target.remote_port": "Port there",
    "target.program": "Program or script",
    "actor.uid": "User number",
    "target.what": "What",
    "target.script": "Script",
    "target.name": "Name, or started by",
    "target.command": "Command",
  } as Record<string, string>,
  values: {
    create: "created",
    modify: "changed",
    delete: "deleted",
    attributes: "owner or rights changed",
    antivirus_off: "the antivirus was turned off",
    antivirus_weakened: "the antivirus was told to look away",
    account_created: "an account was made",
    administrator_added: "an account became an administrator",
    service_installed: "a service was installed",
    task_created: "a scheduled task was made",
    starts_at_login: "something was added to what starts with the session",
  } as Record<string, string>,
  startedBy: "Started by",
  count: "How many",
  note: "Detail",

  machine: "My PC now",
  webcam: "Webcam",
  mic: "Microphone",
  display: "Screen",
  uses: {
    camera: (who: string) => `${who} is filming`,
    microphone: (who: string) => `${who} is listening`,
    screen: (who: string) => `${who} is recording`,
  },
  idle: { camera: "Nobody is filming", microphone: "Nobody is listening", screen: "Nobody is recording" },
  expected: "expected",
  unexpected: "not expected: who is it?",
  noPipewire: "PipeWire did not answer, and most programs go through it.",
  waitingPrograms: "Programs that wait for connections",
  program: "Program",
  portNumber: "Port",
  whoCanCome: "Who can come",
  everyone: "The whole network",
  onlyThisPc: "This PC only",
  hiddenProgram: "Of another account",
  hiddenPrograms: "Only root sees the programs of other accounts:",
  noPorts: "No program waits for connections.",
  firewallNote: "A firewall may still keep the network out.",
  device: "Device",
  canDo: "What it can do",
  known: "Known",
  isKnown: "Yes",
  isNew: (since: string) => `New, ${since}`,
  kinds: {
    keyboard: "type",
    pointer: "move the pointer",
    storage: "hold files",
    network: "connect to a network",
    audio: "play or record sound",
    video: "film",
    hub: "hold other devices",
  } as Record<string, string>,
  otherKind: "something else",
  noDevices: "Nothing is plugged in.",
  approvals: "What you said is normal",
  approvalsNote: "It raises no alert any more. Everything is still written in the journal.",
  noApprovals: "Nothing yet. The button is under each alert about something that may be yours.",
  approvalsTrouble: (why: string) => `The list cannot be read, so nothing in it counts: ${why}`,

  cutNetwork: "Cut the network",
  cutMeans: "Nothing will leave this PC, and nothing will come in, your local network included.",
  cutNow: "Cut it now",
  cutting: "Cutting…",
  networkIsCut: "The network is cut on this PC",
  cutSince: (when: string) => `Since ${when}.`,
  nothingLeaves:
    "Nothing leaves, and nothing comes in. The password of an administrator gives it back, or a restart.",
  whatNow: "What to do now",
  giveNetworkBack: "Give it back",

  stopped: "What was stopped",
  stoppedNote: "The programs that encrypted files, or read passwords and went to the Internet.",
  whatItDid: "What it did",
  whatWasDone: "What was done",
  alreadyGone: "Already gone",
  roles: {
    writer: "Encrypted your files",
    parent: "Started what encrypted your files",
    sender: "Went to the Internet after passwords were read",
    reader: "Read your passwords",
  } as Record<string, string>,
  /** What `tw-act` said, which is in English. */
  outcomes: (outcome: string): string => outcome.charAt(0).toUpperCase() + outcome.slice(1),
  closedConnections: (n: number) => some(n, "connection closed", "connections closed"),
  letItGoOn: "Let it go on",
  endIt: "End the program",
  or: "or",
  isKeptOut: "Kept out of the network",
  letItIn: "Let it in again",

  may: "What it may do",
  sinceWhen: "Since",
  takeBack: "Take back",
  profile: "What this machine is",
  profileNote: "It says how serious each alert is. No protection is turned off.",
  profiles: {
    pc: { name: "A PC", about: "Someone works, plays and browses on it." },
    server: { name: "A server", about: "Others connect to it, and nobody sits in front of it." },
    lab: { name: "A lab", about: "You attack it, or from it, to learn. What you do by hand does not ring." },
  } as Record<ProfileName, { name: string; about: string }>,
  chosen: "This machine",
  choose: "To choose it",
  asWritten: "Each alert is as serious as its rule says.",
  changed: (n: number) => `${some(n, "alert is", "alerts are")} more or less serious here`,
  alert: "Alert",
  usually: "Usually",
  here: "Here",
  youChose: "you chose it",
  outOf100: "out of 100",
  checks: (good: number, toFix: number) => `${some(good, "check is", "checks are")} good, ${toFix} to fix.`,
  unknownChecks: (n: number) => `${some(n, "check needs", "checks need")} root:`,
  notTrueYet: "Not true yet",
  allTrue: "Nothing to fix.",
  foundNow: "Now",
  howTo: "To fix it",
  goal: (_check: string, goal: string) => goal,
  why: (_check: string, why: string) => `${why}.`,

  learn: "Sheets to learn",

  today: "today",
  yesterday: "yesterday",
};

const fr: Text = {
  screens: "Écrans",
  home: "Accueil",
  language: "Langue",
  loading: "Je demande à tw-core…",
  copy: "Copier",
  copied: "Copié",

  watched: {
    pc: "Ton PC est surveillé.",
    server: "Ton serveur est surveillé.",
    lab: "Ton labo est surveillé.",
  },
  notWatched: "Ton PC n’est pas surveillé.",
  toLookAt: (n) =>
    n === 0 ? "Rien à regarder." : `${word(n, NOMBRES)} ${n === 1 ? "chose" : "choses"} à regarder.`,
  since: (time) => `Sans interruption depuis ${time}.`,
  days: (n) => some(n, "jour", "jours"),
  hours: (n) => some(n, "heure", "heures"),
  minutes: (n) => some(n, "minute", "minutes"),
  noSensor: "tw-core tourne, mais son capteur ne répond pas : rien de nouveau n’est vu. Pour le démarrer :",
  notRunning: "tw-core ne tourne pas, donc rien n’est vu. Pour le démarrer, maintenant et avec la machine :",
  cannotSee: "Tu ne peux pas encore voir les alertes.",
  notAllowed: "Seul le groupe tracewarden le peut. Entres-y avec ceci, puis ferme et rouvre ta session :",
  noAnswer: "tw-core n’a pas répondu comme il faut.",

  alertsToLookAt: "Alertes à regarder",
  more: (n) => `et ${n} de plus`,
  severity: { info: "Info", low: "Basse", medium: "Moyenne", high: "Haute", critical: "Critique" },
  title: (feature, title) => titleIn("fr", feature, title),
  port: (n) => `port ${n}`,

  day: "Tes dernières 24 heures",
  dayLegend: "Chaque trait, c’est dix minutes où il s’est passé quelque chose. Les alertes sont en rouge.",
  lanes: {
    logins: "Connexions",
    programs: "Programmes",
    files: "Fichiers",
    network: "Réseau",
    devices: "Appareils",
  },
  laneSummary: (busy, alerts) =>
    `${some(busy, "moment", "moments")} d’activité, ${alerts} ${alerts > 1 ? "alertes" : "alerte"}`,
  events: (n) => some(n, "événement", "événements"),

  now: "En ce moment",
  watching: (screen) => (screen ? "Webcam, micro, écran" : "Webcam et micro"),
  camera: "webcam",
  microphone: "micro",
  screen: "écran",
  nobody: "Personne ne s’en sert",
  openPorts: "Ouverts au réseau",
  programs: (n) => (n === 0 ? "Aucun programme" : some(n, "programme", "programmes")),
  usb: "Branché en USB",
  usbDevices: (n, fresh) =>
    (n === 0 ? "Rien" : some(n, "appareil", "appareils")) +
    (fresh > 0 ? `, dont ${fresh} ${fresh === 1 ? "nouveau" : "nouveaux"}` : ""),
  usbOff: "Pas surveillé",
  score: "Score de sécurité",
  outOf: (value) => `${value} sur 100`,
  notKnown: "Inconnu",

  alerts: "Alertes",
  filter: "Filtrer",
  filters: { all: "Toutes", waiting: "À regarder", high: "Hautes" },
  seen: "vue",
  noAlerts: "Rien ici.",
  olderAlerts: (n) => `${some(n, "alerte plus ancienne", "alertes plus anciennes")} dans le journal`,
  wasItYou: "C’était toi ?",
  whatToDo: "Pour y regarder de plus près",
  isNormal: "C’est normal",
  isNormalFor: (who) => `${who} : c’est normal`,
  doNotTell: "Ne plus être prévenu",
  onlyIt:
    "Lui seul : les autres scripts et programmes lèvent toujours l’alerte. Si son fichier change, l’alerte revient.",
  asksPassword: "Ton bureau va demander le mot de passe d’un administrateur.",
  itIsMine: "Oui, c’est à moi",
  cancel: "Annuler",
  waitsForPassword: "J’attends le mot de passe…",
  declined: "Rien n’a changé : le mot de passe n’a pas été donné.",
  didNotWork: "Ça n’a pas marché :",
  inTerminal: "Dans un terminal :",
  saidNormal: (when) => `Tu as dit que c’est normal, ${when}. Pour revenir dessus : Mon PC en ce moment.`,
  changedSince:
    "Tu avais dit que c’est normal, mais le fichier n’est plus le même. Si ce n’est pas toi qui l’as changé, regarde de plus près.",
  refusals: {
    interpreter:
      "Ce programme lance des scripts, et on ne sait pas lequel. L’autoriser, ce serait les autoriser tous.",
    tool: "Tout le monde a cet outil, et les voleurs s’en servent aussi : on ne peut pas le dire normal d’un clic.",
    script: "Aucun script ne peut être autorisé à faire ça : un voleur pourrait passer par lui.",
    place: "On ne sait pas où est ce programme, donc on ne pourrait pas le distinguer d’un autre.",
    follows:
      "C’est la suite d’une autre alerte, sur ce que le programme a lu d’abord. C’est celle-là qu’il faut regarder.",
  },
  sheetStart: "Ce qui s'est passé",
  markSeen: "Marquer comme vue",
  markNotSeen: "Remettre à regarder",
  markAllSeen: "Tout marquer comme vu",
  readSheet: "Lire la fiche entière",
  again: "encore",
  times: (n) => `${n} fois`,
  sameTime: "Et au même moment",
  absent: "aucun",
  fields: {
    "target.path": "Fichier",
    action: "Quoi",
    "actor.exe": "Programme",
    "target.uri": "Page demandée",
    "target.vendor": "Marque",
    "target.product": "Modèle",
    "target.vendor_id": "Numéro de marque",
    "target.product_id": "Numéro de modèle",
    "target.user": "Nom donné",
    "target.source_ip": "Adresse",
    "target.privilege": "Droit",
    "target.port_number": "Port",
    "target.sign": "Ressemble à",
    "target.service": "Par",
    "target.secret": "Ce qu’il contient",
    "target.exe": "Programme",
    "target.remote_ip": "L’autre machine",
    "target.remote_port": "Port là-bas",
    "target.program": "Programme ou script",
    "actor.uid": "Numéro d’utilisateur",
    "target.what": "Quoi",
    "target.script": "Script",
    "target.name": "Nom, ou lancé par",
    "target.command": "Commande",
  },
  values: {
    create: "créé",
    modify: "modifié",
    delete: "supprimé",
    attributes: "droits ou propriétaire changés",
    antivirus_off: "l’antivirus a été éteint",
    antivirus_weakened: "on a dit à l’antivirus de regarder ailleurs",
    account_created: "un compte a été créé",
    administrator_added: "un compte est devenu administrateur",
    service_installed: "un service a été installé",
    task_created: "une tâche planifiée a été créée",
    starts_at_login: "quelque chose a été ajouté à ce qui démarre avec la session",
  },
  startedBy: "Lancé par",
  count: "Combien",
  note: "Détail",

  machine: "Mon PC en ce moment",
  webcam: "Webcam",
  mic: "Micro",
  display: "Écran",
  uses: {
    camera: (who) => `${who} filme`,
    microphone: (who) => `${who} écoute`,
    screen: (who) => `${who} enregistre`,
  },
  idle: { camera: "Personne ne filme", microphone: "Personne n’écoute", screen: "Personne n’enregistre" },
  expected: "attendu",
  unexpected: "pas attendu : qui est-ce ?",
  noPipewire: "PipeWire n’a pas répondu, et la plupart des programmes passent par lui.",
  waitingPrograms: "Programmes qui attendent des connexions",
  program: "Programme",
  portNumber: "Port",
  whoCanCome: "Qui peut venir",
  everyone: "Tout le réseau",
  onlyThisPc: "Ce PC seulement",
  hiddenProgram: "D’un autre compte",
  hiddenPrograms: "Seul root voit les programmes des autres comptes :",
  noPorts: "Aucun programme n’attend de connexions.",
  firewallNote: "Un pare-feu peut quand même fermer la porte au réseau.",
  device: "Appareil",
  canDo: "Ce qu’il peut faire",
  known: "Connu",
  isKnown: "Oui",
  isNew: (since) => `Nouveau, ${since}`,
  kinds: {
    keyboard: "taper au clavier",
    pointer: "bouger le pointeur",
    storage: "stocker des fichiers",
    network: "se connecter à un réseau",
    audio: "jouer ou enregistrer du son",
    video: "filmer",
    hub: "porter d’autres appareils",
  },
  otherKind: "autre chose",
  noDevices: "Rien n’est branché.",
  approvals: "Ce que tu as déclaré normal",
  approvalsNote: "Ça ne lève plus d’alerte. Tout reste écrit dans le journal.",
  noApprovals: "Rien pour l’instant. Le bouton est sous chaque alerte sur quelque chose qui peut être à toi.",
  approvalsTrouble: (why) => `La liste ne peut pas être lue, donc rien n’y compte : ${why}`,

  cutNetwork: "Couper Internet",
  cutMeans: "Rien ne sortira plus de ce PC, et rien n’y entrera, réseau local compris.",
  cutNow: "Couper maintenant",
  cutting: "Coupure…",
  networkIsCut: "Internet est coupé sur ce PC",
  cutSince: (when) => `Depuis ${when}.`,
  nothingLeaves:
    "Rien n’en sort, et rien n’y entre. Le mot de passe d’un administrateur le remet, ou un redémarrage.",
  whatNow: "Que faire maintenant",
  giveNetworkBack: "Remettre Internet",

  stopped: "Ce qui a été arrêté",
  stoppedNote:
    "Les programmes qui ont chiffré des fichiers, ou lu des mots de passe puis sont allés sur Internet.",
  whatItDid: "Ce qu’il a fait",
  whatWasDone: "Ce qui a été fait",
  alreadyGone: "Déjà terminé",
  roles: {
    writer: "A chiffré tes fichiers",
    parent: "A lancé ce qui chiffrait tes fichiers",
    sender: "Est allé sur Internet après une lecture de mots de passe",
    reader: "A lu tes mots de passe",
  },
  outcomes: (outcome) => OUTCOMES[outcome] ?? outcome,
  closedConnections: (n) => some(n, "connexion fermée", "connexions fermées"),
  letItGoOn: "Laisser continuer",
  endIt: "Fermer le programme",
  or: "ou",
  isKeptOut: "Interdit d’Internet",
  letItIn: "Laisser passer",

  may: "Ce qu’il peut faire",
  sinceWhen: "Depuis",
  takeBack: "Retirer",
  profile: "Ce qu’est cette machine",
  profileNote: "Cela dit si une alerte est grave ou non. Aucune protection n’est éteinte.",
  profiles: {
    pc: { name: "Un PC", about: "Quelqu’un y travaille, y joue et navigue." },
    server: { name: "Un serveur", about: "D’autres s’y connectent, et personne n’est devant." },
    lab: {
      name: "Un labo",
      about:
        "Tu l’attaques, ou tu attaques depuis lui, pour apprendre. Ce que tu fais à la main ne sonne pas.",
    },
  },
  chosen: "C’est cette machine",
  choose: "Pour le choisir",
  asWritten: "Chaque alerte est aussi grave que le dit sa règle.",
  changed: (n) =>
    `${some(n, "alerte est", "alertes sont")} plus ou moins ${n === 1 ? "grave" : "graves"} ici`,
  alert: "Alerte",
  usually: "D’habitude",
  here: "Ici",
  youChose: "tu l’as choisi",
  outOf100: "sur 100",
  checks: (good, toFix) => `${some(good, "contrôle bon", "contrôles bons")}, ${toFix} à corriger.`,
  unknownChecks: (n) => `${some(n, "contrôle demande", "contrôles demandent")} root :`,
  notTrueYet: "Pas encore vrai",
  allTrue: "Rien à corriger.",
  foundNow: "Maintenant",
  howTo: "Pour corriger",
  goal: (check, goal) => frenchChecks[check]?.goal ?? goal,
  why: (check, why) => frenchChecks[check]?.why ?? `${why}.`,

  learn: "Fiches pour apprendre",

  today: "aujourd’hui",
  yesterday: "hier",
};

/** What is said another way on Windows. */
const WINDOWS: Record<"en" | "fr", Partial<Text>> = {
  en: {
    noSensor:
      "The core runs, but its sensor does not answer: nothing new is seen. To start it, in a terminal of an administrator:",
    notRunning:
      "Tracewarden does not run, so nothing is seen. To start it, in a terminal of an administrator:",
    notAllowed:
      "The installation chooses who can. Choose yourself, in a terminal of an administrator, in the folder of the sources:",
    hiddenPrograms: "Only an administrator sees the programs of other accounts:",
    unknownChecks: (n) => `${some(n, "check needs", "checks need")} an administrator:`,
    asksPassword:
      "Windows asks for the agreement of an administrator, then Tracewarden shows once more what is approved.",
    waitsForPassword: "Waiting for the administrator…",
    declined: "Nothing changed: the administrator did not agree.",
    inTerminal: "In a terminal of an administrator:",
  },
  fr: {
    noSensor:
      "Le cœur tourne, mais son capteur ne répond pas : rien de nouveau n’est vu. Pour le démarrer, dans un terminal d’administrateur :",
    notRunning:
      "Tracewarden ne tourne pas, donc rien n’est vu. Pour le démarrer, dans un terminal d’administrateur :",
    notAllowed:
      "C’est l’installation qui choisit qui le peut. Choisis-toi, dans un terminal d’administrateur, dans le dossier des sources :",
    hiddenPrograms: "Seul un administrateur voit les programmes des autres comptes :",
    unknownChecks: (n) => `${some(n, "contrôle demande", "contrôles demandent")} un administrateur :`,
    asksPassword:
      "Windows va demander l’accord d’un administrateur, puis Tracewarden montre encore une fois ce qui est autorisé.",
    waitsForPassword: "J’attends l’administrateur…",
    declined: "Rien n’a changé : l’administrateur n’a pas donné son accord.",
    inTerminal: "Dans un terminal d’administrateur :",
  },
};

export const LANGUAGES = { en: "English", fr: "Français" } as const;
export type Language = keyof typeof LANGUAGES;

const TEXTS: Record<Language, Text> = { en, fr };

/** The language of the session if we have it, English otherwise. */
export function languageOf(tags: readonly string[]): Language {
  return tags[0]?.toLowerCase().startsWith("fr") ? "fr" : "en";
}

export const LanguageContext = createContext<Language>("en");

export function useText(): Text & { lang: Language } {
  const lang = useContext(LanguageContext);
  return { ...TEXTS[lang], ...(onWindows() ? WINDOWS[lang] : {}), lang };
}
