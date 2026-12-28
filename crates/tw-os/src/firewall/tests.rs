use super::*;

fn seen(command: &str) -> Option<(Trace, &'static str)> {
    let words: Vec<&str> = command.split(' ').collect();
    change(&words)
}

#[test]
fn what_turns_a_firewall_off_is_seen() {
    for (command, name) in [
        ("systemctl stop firewalld", "firewalld"),
        (
            "/usr/bin/systemctl --now disable firewalld.service",
            "firewalld",
        ),
        ("systemctl mask --now ufw", "ufw"),
        ("systemctl stop cups nftables", "nftables"),
        ("service iptables stop", "iptables"),
        ("/bin/sh /usr/sbin/service ufw stop", "ufw"),
        ("/usr/bin/python3 /usr/sbin/ufw disable", "ufw"),
        ("ufw --force reset", "ufw"),
        ("nft flush ruleset", "nftables"),
        ("iptables -F", "iptables"),
        ("iptables -w -F INPUT", "iptables"),
        ("iptables -t filter --flush", "iptables"),
        ("ip6tables-nft -P INPUT ACCEPT", "ip6tables"),
    ] {
        assert_eq!(seen(command), Some((Trace::FirewallOff, name)), "{command}");
    }
}

#[test]
fn what_lets_everyone_in_is_seen() {
    for (command, name) in [
        (
            "/usr/bin/python3 -sP /usr/bin/firewall-cmd --set-default-zone=trusted",
            "firewalld",
        ),
        (
            "firewall-cmd --permanent --zone=public --set-target=ACCEPT",
            "firewalld",
        ),
        ("python3 /usr/sbin/ufw default allow incoming", "ufw"),
        ("ufw default allow", "ufw"),
    ] {
        let expected = Some((Trace::FirewallWeakened, name));
        assert_eq!(seen(command), expected, "{command}");
    }
}

#[test]
fn what_is_done_every_day_is_not() {
    for command in [
        "systemctl",
        "systemctl restart firewalld",
        "systemctl reload nftables",
        "systemctl stop cups",
        "systemctl status firewalld",
        // The name of another unit, and a word that is not the one asked for.
        "systemctl stop myfirewalld",
        "systemctl show -p ActiveState stop",
        "service ufw status",
        "ufw enable",
        "ufw allow 22/tcp",
        "ufw default deny incoming",
        "ufw default allow outgoing",
        "firewall-cmd --add-service=http",
        "firewall-cmd --set-default-zone=public",
        "nft -f /etc/nftables.conf",
        "nft flush ruleset; include \"/etc/sysconfig/nftables.conf\";",
        "nft flush table inet mullvad",
        "iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
        // What fail2ban, Docker and VPNs do.
        "iptables -F f2b-sshd",
        "iptables -w -t nat -F DOCKER",
        "iptables -t mangle -F",
        "iptables -P FORWARD ACCEPT",
        "iptables -P INPUT DROP",
        "iptables",
        "vim /etc/ufw/ufw.conf",
        "echo iptables -F",
        "python3",
        "",
    ] {
        assert_eq!(seen(command), None, "{command}");
    }
}
