/** The checks of the audit in French, by feature and name. A test checks that each one is here. */
export const checks: Record<string, { goal: string; why: string }> = {
  "TW-AUD-002 confinement": {
    goal: "SELinux ou AppArmor enferme les services",
    why: "Sans lui, une faille dans un service ouvre tout ce que son utilisateur peut atteindre.",
  },
  "TW-AUD-003 running_kernel": {
    goal: "Le noyau le plus récent est celui qui tourne",
    why: "Les failles corrigées par la mise à jour restent ouvertes jusqu’au redémarrage.",
  },
  "TW-AUD-003 supported_system": {
    goal: "Le système reçoit encore des mises à jour de sécurité",
    why: "Chaque faille trouvée depuis est publique, et reste ouverte ici.",
  },
  "TW-AUD-004 disk_encryption": {
    goal: "Le disque est chiffré",
    why: "Celui qui prend la machine ou son disque lit tout, avec ou sans mot de passe.",
  },
  "TW-BOOT-001 secure_boot": {
    goal: "Secure Boot est activé",
    why: "Un intrus peut placer un programme avant le système, là où rien ne le voit.",
  },
  "TW-FIL-003 program_folders": {
    goal: "Seul root peut ajouter des programmes pour tout le monde",
    why: "Quelqu’un peut remplacer un programme que root lance.",
  },
  "TW-FIL-003 secret_files": {
    goal: "Seul root peut lire les mots de passe et les clés de la machine",
    why: "N’importe quel utilisateur peut chercher les mots de passe à loisir, ou se faire passer pour cette machine.",
  },
  "TW-FIL-003 temporary_folders": {
    goal: "Dans les dossiers partagés, personne ne peut enlever les fichiers des autres",
    why: "Un utilisateur peut échanger un fichier qu’un programme de root va utiliser.",
  },
  "TW-FIL-003 trusted_files": {
    goal: "Seul root peut changer les fichiers qui décident qui est root",
    why: "Celui qui peut écrire dans l’un d’eux devient root quand il veut.",
  },
  "TW-FIL-003 user_keys": {
    goal: "Les clés SSH des utilisateurs ne sont qu’à eux",
    why: "Un autre utilisateur de cette machine peut copier la clé et entrer partout où elle ouvre, ou ajouter la sienne.",
  },
  "TW-IDN-003 uid_zero": {
    goal: "root est le seul compte qui a les droits de root",
    why: "Un deuxième est le plus vieux moyen de revenir après une intrusion, et personne ne le regarde.",
  },
  "TW-IDN-005 empty_passwords": {
    goal: "Chaque compte a un mot de passe ou est verrouillé",
    why: "N’importe qui au clavier, ou n’importe quel programme avec `su`, devient cet utilisateur.",
  },
  "TW-IDN-005 service_shells": {
    goal: "Les comptes des services ne peuvent pas ouvrir de session",
    why: "Un attaquant qui entre dans le service y trouve un endroit confortable pour travailler.",
  },
  "TW-IDN-005 weak_hashes": {
    goal: "Les mots de passe sont gardés avec un hachage moderne",
    why: "Si /etc/shadow fuit, un vieux hachage rend la plupart des mots de passe en quelques minutes.",
  },
  "TW-KRN-001 fs.protected_fifos": {
    goal: "Un tube posé dans /tmp ne peut pas servir à un programme d’un autre utilisateur",
    why: "Un attaquant qui devine le nom d’un fichier temporaire peut lire ce qui y est écrit.",
  },
  "TW-KRN-001 fs.protected_hardlinks": {
    goal: "Les utilisateurs ne peuvent pas faire de liens durs vers les fichiers des autres",
    why: "Un utilisateur peut garder une vieille copie, avec ses failles, d’un programme qui tourne en root.",
  },
  "TW-KRN-001 fs.protected_regular": {
    goal: "Un fichier posé dans /tmp ne peut pas servir à un programme d’un autre utilisateur",
    why: "Un attaquant qui devine le nom d’un fichier temporaire peut choisir ce qu’il contient.",
  },
  "TW-KRN-001 fs.protected_symlinks": {
    goal: "Un lien posé dans /tmp ne peut pas tromper un programme d’un autre utilisateur",
    why: "Un programme de root qui écrit dans /tmp peut être amené à écraser n’importe quel fichier.",
  },
  "TW-KRN-001 kernel.dmesg_restrict": {
    goal: "Les utilisateurs ne peuvent pas lire les messages du noyau",
    why: "Ils renseignent un attaquant sur le matériel, les adresses et les essais ratés.",
  },
  "TW-KRN-001 kernel.kptr_restrict": {
    goal: "Les utilisateurs ne peuvent pas lire les adresses du noyau",
    why: "Une attaque du noyau commence par trouver où il est en mémoire.",
  },
  "TW-KRN-001 kernel.randomize_va_space": {
    goal: "Les programmes sont chargés à des adresses tirées au hasard",
    why: "À des adresses fixes, un seul bug de mémoire suffit pour prendre un programme.",
  },
  "TW-KRN-001 kernel.unprivileged_bpf_disabled": {
    goal: "Seul root peut charger des programmes eBPF",
    why: "Plusieurs moyens de devenir root passaient par des programmes eBPF chargés par un simple utilisateur.",
  },
  "TW-KRN-001 kernel.yama.ptrace_scope": {
    goal: "Un programme ne peut pas lire la mémoire des autres programmes de l’utilisateur",
    why: "N’importe quel programme que tu lances peut prendre les mots de passe et les clés de ton navigateur ou de ton agent SSH.",
  },
  "TW-KRN-001 net.ipv4.tcp_syncookies": {
    goal: "Un flot de connexions à moitié ouvertes ne bloque pas les nouvelles",
    why: "Une seule machine peut rendre tes services inaccessibles.",
  },
  "TW-NET-001 clear_text": {
    goal: "Aucun service ne demande de mot de passe en clair",
    why: "N’importe qui sur le même réseau peut lire le mot de passe au passage.",
  },
  "TW-NET-001 docker_api": {
    goal: "Docker ne prend pas d’ordres du réseau",
    why: "Celui qui atteint ce port est root sur la machine, sans mot de passe.",
  },
  "TW-NET-003 firewall": {
    goal: "Un pare-feu démarre avec la machine",
    why: "Tout programme qui ouvre un port, même par erreur, est ouvert à tout le réseau.",
  },
  "TW-SVC-003 algorithms": {
    goal: "SSH refuse le chiffrement cassé",
    why: "Quelqu’un sur le chemin peut lire ou changer ce qui passe.",
  },
  "TW-SVC-003 empty_passwords": {
    goal: "SSH refuse les comptes sans mot de passe",
    why: "Celui qui connaît le nom d’un tel compte peut entrer.",
  },
  "TW-SVC-003 passwords": {
    goal: "SSH n’accepte que les clés, pas les mots de passe",
    why: "Un mot de passe se devine, et tout internet essaie ; une clé, non.",
  },
  "TW-SVC-003 root_password": {
    goal: "Personne ne peut se connecter en root par SSH avec un mot de passe",
    why: "root existe partout : c’est le compte que tous les attaquants essaient en premier.",
  },
  "TW-SVC-003 x11_forwarding": {
    goal: "SSH ne transmet pas les programmes graphiques",
    why: "Si le serveur est pris, il peut atteindre l’écran et le clavier de ceux qui se connectent avec -X.",
  },
  "TW-SVC-004 databases": {
    goal: "Les bases de données ne répondent qu’à cette machine",
    why: "On les cherche toute la journée, et plusieurs laissent entrer n’importe qui telles qu’elles sont installées.",
  },
  // Those that only Windows has.
  "TW-WIN-001 antivirus": {
    goal: "Un antivirus surveille les fichiers",
    why: "Il arrête la plupart de ce qui est connu, et rien d’autre ne le fait sur Windows.",
  },
  "TW-WIN-001 tamper_protection": {
    goal: "Les programmes ne peuvent pas éteindre Defender",
    why: "Éteindre l’antivirus est la première chose que fait un rançongiciel.",
  },
  "TW-WIN-001 account_control": {
    goal: "Windows demande avant qu’un programme obtienne les droits d’administrateur",
    why: "Sinon, n’importe quel programme que tu ouvres peut changer toute la machine, sans rien dire.",
  },
  "TW-WIN-011 lsa_protection": {
    goal: "Le processus qui garde les mots de passe est protégé",
    why: "Un outil comme Mimikatz lit les mots de passe de la session dans sa mémoire.",
  },
  "TW-WIN-011 clear_text_in_memory": {
    goal: "Windows ne garde pas les mots de passe en clair",
    why: "Seul un intrus active cela, pour lire le prochain mot de passe tapé.",
  },
  "TW-WIN-011 autologon_password": {
    goal: "Aucun mot de passe n’est écrit dans le registre",
    why: "N’importe quel programme peut l’y lire : Windows s’en sert pour ouvrir la session tout seul.",
  },
  "TW-KRN-001 memory_integrity": {
    goal: "L’intégrité de la mémoire protège le noyau",
    why: "Sans elle, un pilote défectueux suffit pour lancer du code dans le noyau, là où rien ne le voit.",
  },
  "TW-AUD-003 waiting_update": {
    goal: "Aucune mise à jour n’attend un redémarrage",
    why: "Les failles corrigées par la mise à jour restent ouvertes jusqu’au redémarrage.",
  },
  "TW-WIN-001 smartscreen": {
    goal: "Windows vérifie les programmes qui viennent d’Internet",
    why: "C’est lui qui prévient avant le premier lancement d’un programme que personne ne connaît.",
  },
  "TW-NET-001 smb1": {
    goal: "La première version du partage de fichiers a disparu",
    why: "WannaCry est passé par elle, d’une machine à l’autre, sans que personne n’ouvre rien.",
  },
  "TW-WIN-005 remote_desktop": {
    goal: "Le Bureau à distance est éteint",
    why: "On essaie de deviner son mot de passe toute la journée, et c’est la porte habituelle des rançongiciels.",
  },
  "TW-WIN-005 remote_desktop_login_first": {
    goal: "Le Bureau à distance demande qui c’est avant d’ouvrir une session",
    why: "Sans cela, celui qui atteint le port parle à Windows avant tout mot de passe : BlueKeep n’avait besoin de rien d’autre.",
  },
  "TW-FIL-007 controlled_folders": {
    goal: "Les programmes inconnus ne peuvent pas changer tes documents",
    why: "C’est ce qui arrête un rançongiciel sur Windows, et c’est éteint tant que tu ne l’actives pas.",
  },
};
