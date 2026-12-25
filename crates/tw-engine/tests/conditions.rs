//! Conditions are checked against the event schema when a rule is loaded: a typo, a wrong type
//! or a value no event can hold is an error, never a rule that silently never fires.

use std::path::Path;

use tw_engine::{Rule, RuleError};

/// A rule of `category` with one `[[match]]` block made of `condition`.
fn rule(category: &str, condition: &str) -> Result<Rule, RuleError> {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"{category}\"\n\
         \n[[match]]\n{condition}\n"
    );
    Rule::from_toml(Path::new("TW-IDN-901.toml"), text.as_bytes())
}

fn accepted(category: &str, condition: &str) {
    if let Err(error) = rule(category, condition) {
        panic!("refused `{condition}`: {error}");
    }
}

fn refused(category: &str, condition: &str, expected: &[&str]) {
    let message = match rule(category, condition) {
        Ok(_) => panic!("accepted `{condition}`"),
        Err(error) => error.to_string(),
    };
    for part in expected {
        assert!(message.contains(part), "`{part}` not in: {message}");
    }
}

const AUTH: &str = "authentication";

#[test]
fn every_field_of_each_category_is_accepted() {
    for field in ["source", "action", "host"] {
        for category in ["process", "file", AUTH] {
            accepted(category, &format!("field = \"{field}\"\nequals = \"a\""));
        }
    }
    accepted("file", "field = \"container.id\"\nequals = \"c1\"");
    accepted("process", "field = \"actor.pid\"\nequals = 1");
    accepted("process", "field = \"actor.ppid\"\nequals = 1");
    accepted("file", "field = \"actor.uid\"\nin = [0, 1000]");
    accepted(AUTH, "field = \"actor.exe\"\nequals = \"/usr/sbin/sshd\"");
    accepted("process", "field = \"target.exe\"\nprefix = \"/tmp/\"");
    accepted("file", "field = \"target.path\"\nequals = \"/etc/shadow\"");
    accepted(
        AUTH,
        "field = \"target.service\"\nin = [\"sshd\", \"sudo\", \"login\"]",
    );
    accepted(
        AUTH,
        "field = \"target.method\"\nequals = \"keyboard-interactive/pam\"",
    );
    accepted(AUTH, "field = \"target.outcome\"\nequals = \"success\"");
    accepted(AUTH, "field = \"target.user\"\nprefix = \"adm\"");
    accepted(
        AUTH,
        "field = \"target.source_ip\"\ncidr = [\"0.0.0.0/0\", \"::/0\"]",
    );
    accepted(
        AUTH,
        "field = \"target.source_ip\"\nin = [\"203.0.113.7\", \"2001:db8::1\"]",
    );
    accepted(AUTH, "field = \"target.source_port\"\nequals = 22");
}

#[test]
fn an_unknown_field_is_an_error_listing_the_real_ones() {
    refused(
        AUTH,
        "field = \"target.usr\"\nequals = \"root\"",
        &[
            "match #1",
            "\"target.usr\"",
            "does not exist",
            "target.user",
            "target.source_ip",
        ],
    );
    refused(
        AUTH,
        "field = \"target\"\nequals = \"x\"",
        &["does not exist"],
    );
    refused(
        AUTH,
        "field = \"target.record\"\nequals = \"x\"",
        &["does not exist"],
    );
}

#[test]
fn a_field_of_another_category_is_an_error() {
    refused(
        AUTH,
        "field = \"target.path\"\nequals = \"/etc/shadow\"",
        &["\"target.path\"", "authentication", "target.user"],
    );
    refused(
        "process",
        "field = \"target.user\"\nequals = \"root\"",
        &["process"],
    );
    refused(
        "file",
        "field = \"target.exe\"\nequals = \"/bin/sh\"",
        &["file"],
    );
}

#[test]
fn each_operator_fits_only_some_fields() {
    refused(
        AUTH,
        "field = \"target.user\"\ncidr = [\"10.0.0.0/8\"]",
        &["`cidr`", "IP"],
    );
    refused(
        AUTH,
        "field = \"actor.uid\"\ncidr = [\"10.0.0.0/8\"]",
        &["`cidr`"],
    );
    refused(
        AUTH,
        "field = \"target.source_ip\"\nprefix = \"10.\"",
        &["`prefix`", "cidr"],
    );
    refused(
        AUTH,
        "field = \"target.service\"\nprefix = \"ss\"",
        &["`prefix`"],
    );
    refused(AUTH, "field = \"actor.uid\"\nprefix = \"1\"", &["`prefix`"]);
    refused(
        AUTH,
        "field = \"target.user\"\npresent = true",
        &["`present`", "every"],
    );
    refused(
        AUTH,
        "field = \"actor.exe\"\npresent = false",
        &["`present`"],
    );
    accepted(AUTH, "field = \"target.method\"\npresent = false");
}

#[test]
fn values_have_the_type_of_their_field() {
    refused(
        AUTH,
        "field = \"target.user\"\nequals = 0",
        &["string", "integer"],
    );
    refused(
        AUTH,
        "field = \"actor.uid\"\nequals = \"0\"",
        &["integer", "string"],
    );
    refused(AUTH, "field = \"actor.uid\"\nin = [0, \"1\"]", &["integer"]);
    refused(
        AUTH,
        "field = \"target.user\"\nequals = true",
        &["string or an integer"],
    );
    refused(
        AUTH,
        "field = \"target.method\"\npresent = \"yes\"",
        &["bool"],
    );
}

#[test]
fn a_value_no_event_can_hold_is_an_error() {
    let never = "can never match";
    refused(
        AUTH,
        "field = \"target.service\"\nequals = \"SSHD\"",
        &[never, "\"SSHD\""],
    );
    refused(
        AUTH,
        "field = \"target.outcome\"\nequals = \"failed\"",
        &[never, "failure"],
    );
    let long = "a".repeat(1025);
    refused(
        AUTH,
        &format!("field = \"target.user\"\nequals = \"{long}\""),
        &[never, "1024"],
    );
    accepted(
        AUTH,
        &format!("field = \"target.user\"\nequals = \"{}\"", &long[1..]),
    );
    refused(
        AUTH,
        "field = \"target.source_port\"\nequals = 65536",
        &[never, "65535"],
    );
    refused(AUTH, "field = \"actor.uid\"\nequals = -1", &[never]);
    refused(AUTH, "field = \"actor.uid\"\nequals = 4294967296", &[never]);
    accepted(AUTH, "field = \"actor.uid\"\nequals = 4294967295");
    refused(AUTH, "field = \"action\"\nequals = \"Login\"", &[never]);
    refused(
        AUTH,
        "field = \"target.source_ip\"\nequals = \"10.0.0\"",
        &["IP address"],
    );
    refused(
        AUTH,
        "field = \"target.source_ip\"\nequals = \"::ffff:10.0.0.1\"",
        &["IPv4-mapped", "10.0.0.1"],
    );
}

#[test]
fn a_privilege_is_one_of_three() {
    accepted(
        "file_change",
        "field = \"target.privilege\"\npresent = true",
    );
    accepted(
        "file_change",
        "field = \"target.privilege\"\nequals = \"setuid\"",
    );
    refused(
        "file_change",
        "field = \"target.privilege\"\nequals = \"suid\"",
        &["can never match", "setgid"],
    );
    refused(
        "file",
        "field = \"target.privilege\"\nequals = \"setuid\"",
        &["target.privilege"],
    );
}

#[test]
fn a_port_is_tested_by_protocol_address_and_number() {
    accepted("port", "field = \"target.protocol\"\nequals = \"tcp\"");
    accepted(
        "port",
        "field = \"target.address\"\ncidr = [\"127.0.0.0/8\", \"::1/128\"]",
    );
    accepted("port", "field = \"target.port_number\"\nin = [22, 65535]");
    accepted("port", "field = \"target.new\"\npresent = true");
    let never = "can never match";
    refused(
        "port",
        "field = \"target.protocol\"\nequals = \"TCP\"",
        &[never, "tcp or udp"],
    );
    refused(
        "port",
        "field = \"target.port_number\"\nequals = 65536",
        &[never, "65535"],
    );
    refused(
        "file",
        "field = \"target.address\"\nequals = \"127.0.0.1\"",
        &["target.address"],
    );
}

#[test]
fn a_connection_is_tested_by_program_and_where_it_goes() {
    accepted(
        "connection",
        "field = \"target.program\"\nunder = \"/home/*/.config\"",
    );
    accepted(
        "connection",
        "field = \"target.protocol\"\nequals = \"tcp\"",
    );
    accepted(
        "connection",
        "field = \"target.remote_ip\"\ncidr = [\"10.0.0.0/8\"]",
    );
    accepted(
        "connection",
        "field = \"target.remote_port\"\nequals = 4444",
    );
    accepted("connection", "field = \"target.new\"\npresent = true");
    refused(
        "connection",
        "field = \"target.address\"\nequals = \"::\"",
        &["connection events do not have this field", "target.program"],
    );
    refused(
        "process",
        "field = \"target.remote_port\"\nequals = 1",
        &["process events do not have this field"],
    );
}

#[test]
fn heartbeats_cannot_be_matched_on_purpose() {
    for condition in [
        "field = \"source\"\nequals = \"tw-sensor.heartbeat\"",
        "field = \"source\"\nin = [\"ebpf.exec\", \"tw-sensor.heartbeat\"]",
        "field = \"source\"\nprefix = \"tw-sensor.\"",
    ] {
        refused("process", condition, &["tw-sensor."]);
    }
    accepted("process", "field = \"source\"\nprefix = \"ebpf.\"");
}

#[test]
fn cidr_blocks_are_canonical() {
    let cidr = |block: &str| format!("field = \"target.source_ip\"\ncidr = [\"{block}\"]");
    for good in [
        "10.0.0.0/8",
        "203.0.113.7/32",
        "0.0.0.0/0",
        "2001:db8::/32",
        "::/0",
        "::1/128",
    ] {
        accepted(AUTH, &cidr(good));
    }
    refused(AUTH, &cidr("10.0.0.1/8"), &["10.0.0.0/8"]);
    refused(AUTH, &cidr("2001:db8::1/32"), &["2001:db8::/32"]);
    refused(AUTH, &cidr("10.0.0.0/33"), &["32"]);
    refused(AUTH, &cidr("::/129"), &["128"]);
    refused(AUTH, &cidr("10.0.0.0"), &["equals"]);
    refused(AUTH, &cidr("10.0.0.0/+8"), &["CIDR"]);
    refused(AUTH, &cidr("10.0.0.0/"), &["CIDR"]);
    refused(AUTH, &cidr("ten/8"), &["CIDR"]);
    refused(AUTH, &cidr("::ffff:10.0.0.0/104"), &["IPv4-mapped"]);
    refused(AUTH, &cidr("::ffff:0:0/96"), &["IPv4-mapped"]);
}

#[test]
fn a_path_prefix_must_end_with_a_slash() {
    refused(
        AUTH,
        "field = \"actor.exe\"\nprefix = \"/usr/bin\"",
        &["end with '/'", "/usr/bin-evil", "\"/usr/bin/\""],
    );
    refused(
        "file",
        "field = \"target.path\"\nprefix = \"/etc/ssh\"",
        &["end with '/'"],
    );
    refused(
        "process",
        "field = \"target.exe\"\nprefix = \"/tmp\"",
        &["end with '/'"],
    );
    accepted("process", "field = \"target.exe\"\nprefix = \"/tmp/\"");
    // A username is not a path: any prefix is fine.
    accepted(AUTH, "field = \"target.user\"\nprefix = \"adm\"");
}

#[test]
fn except_blocks_are_checked_the_same_way() {
    refused(
        AUTH,
        "field = \"target.user\"\nequals = \"root\"\n\n[[except]]\nfield = \"target.ip\"\nequals = \"10.0.0.1\"",
        &["except #1", "\"target.ip\"", "does not exist"],
    );
}

#[test]
fn an_exception_on_an_attacker_chosen_field_must_be_exact() {
    let except = |operator: &str| {
        format!(
            "field = \"target.outcome\"\nequals = \"failure\"\n\n[[except]]\n\
             field = \"target.user\"\n{operator}"
        )
    };
    refused(
        AUTH,
        &except("prefix = \"svc_\""),
        &[
            "except #1",
            "\"target.user\"",
            "attacker",
            "\"svc_root\"",
            "equals or in",
        ],
    );
    // An exact exception is a deliberate choice.
    accepted(AUTH, &except("equals = \"svc_backup\""));
    accepted(AUTH, &except("in = [\"svc_backup\", \"svc_deploy\"]"));
    // In [[match]], a prefix only widens what fires.
    accepted(AUTH, "field = \"target.user\"\nprefix = \"svc_\"");
}

#[test]
fn a_path_suffix_is_whole_names_and_only_in_match() {
    let suffix = |field: &str, text: &str| format!("field = \"{field}\"\nsuffix = {text}");
    accepted("file", &suffix("target.path", "\"/.ssh/authorized_keys\""));
    accepted("process", &suffix("target.exe", "[\"/nc\", \"/ncat\"]"));
    accepted("process", &suffix("actor.exe", "\"/nc\""));
    refused(
        "file",
        &suffix("target.path", "[\"/rc\", \"authorized_keys\"]"),
        &[
            "start with '/'",
            "\"/tmp/not-authorized_keys\"",
            "\"/authorized_keys\"",
        ],
    );
    refused(
        "file",
        &suffix("target.path", "\"/.ssh/\""),
        &["can never match"],
    );
    refused("file", &suffix("target.path", "\"\""), &["can never match"]);
    refused(AUTH, &suffix("target.user", "\"/x\""), &["only to paths"]);
    refused(
        AUTH,
        &suffix("target.source_ip", "\"/x\""),
        &["only to paths"],
    );
    refused(
        "process",
        "field = \"actor.uid\"\nequals = 0\n\n[[except]]\nfield = \"actor.exe\"\nsuffix = \"/usr/bin/ssh\"",
        &["except #1", "`suffix` is refused", "\"/tmp/usr/bin/ssh\""],
    );
}

#[test]
fn a_part_of_a_path_is_one_text_or_a_list() {
    accepted(
        "file",
        "field = \"target.path\"\nprefix = [\"/etc/cron.d/\", \"/etc/udev/\"]",
    );
    for operator in ["prefix", "suffix", "under"] {
        let list = |items: &str| format!("field = \"target.path\"\n{operator} = {items}");
        refused("file", &list("[]"), &[&format!("`{operator}` is empty")]);
        refused("file", &list("3"), &["a string or a list of strings"]);
        refused("file", &list("[3]"), &["string"]);
        let many = vec!["\"/a\""; 1025].join(", ");
        refused(
            "file",
            &list(&format!("[{many}]")),
            &["the maximum is 1024"],
        );
    }
    // Each one is checked.
    refused(
        "file",
        "field = \"target.path\"\nprefix = [\"/etc/cron.d/\", \"/etc/udev\"]",
        &["\"/etc/udev/\""],
    );
}

#[test]
fn the_kind_of_a_file_is_one_that_exists() {
    let kind = |value: &str| format!("field = \"target.after.kind\"\n{value}");
    accepted(
        "file_change",
        &kind("in = [\"file\", \"folder\", \"link\", \"other\"]"),
    );
    // There is none after a deletion.
    accepted("file_change", &kind("present = false"));
    refused(
        "file_change",
        &kind("equals = \"symlink\""),
        &["can never match", "link"],
    );
    refused(
        "file",
        &kind("equals = \"link\""),
        &["do not have this field"],
    );
}

#[test]
fn under_takes_full_paths() {
    let under = |field: &str, value: &str| format!("field = \"{field}\"\nunder = {value}");
    accepted("file", &under("target.path", "\"/etc/sudoers\""));
    accepted("process", &under("actor.exe", "[\"/tmp\", \"/dev/shm\"]"));
    for path in ["/etc/", "etc", "/", "/etc/../tmp", "/etc//ssh"] {
        refused(
            "file",
            &under("target.path", &format!("\"{path}\"")),
            &["full path", path],
        );
    }
    refused("file", &under("target.path", "\"\""), &["can never match"]);
    refused(AUTH, &under("target.user", "\"/x\""), &["only to paths"]);
}

#[test]
fn a_web_request_has_its_own_fields() {
    let web = "web_request";
    for good in [
        "field = \"target.sign\"\nin = [\"secret_file\", \"web_shell\"]",
        "field = \"target.sign\"\npresent = false",
        "field = \"target.status\"\nin = [200, 206]",
        "field = \"target.uri\"\nprefix = \"/admin\"",
        "field = \"target.source_ip\"\ncidr = [\"10.0.0.0/8\"]",
        "field = \"target.fallback\"\npresent = true",
    ] {
        accepted(web, good);
    }
    refused(
        web,
        "field = \"target.sign\"\nequals = \"sqli\"",
        &["can never match", "sql_injection"],
    );
    refused(
        web,
        "field = \"target.status\"\nequals = 1000",
        &["0 to 999"],
    );
    refused(
        web,
        "field = \"target.fallback\"\nequals = \"true\"",
        &["`present`"],
    );
    refused(
        web,
        "field = \"target.uri\"\nsuffix = \"/x\"",
        &["only to paths"],
    );
    refused(
        web,
        "field = \"actor.uid\"\nequals = 0",
        &["do not have this field"],
    );
    refused(
        AUTH,
        "field = \"target.uri\"\nequals = \"/\"",
        &["do not have this field"],
    );
    // Anyone can ask for a path that starts as they like.
    refused(
        web,
        "field = \"target.status\"\nequals = 200\n\n[[except]]\nfield = \"target.uri\"\nprefix = \"/api\"",
        &["`prefix` is refused in [[except]]"],
    );
}

#[test]
fn a_device_has_its_own_fields() {
    let device = "device";
    for good in [
        "field = \"target.is.keyboard\"\npresent = true",
        "field = \"target.is.storage\"\npresent = false",
        "field = \"target.new\"\npresent = true",
        "field = \"target.vendor_id\"\nin = [\"046d\", \"1050\"]",
        "field = \"target.product\"\nprefix = \"USB\"",
    ] {
        accepted(device, good);
    }
    for bad in ["046D", "46d", "0x046d", "+46d"] {
        refused(
            device,
            &format!("field = \"target.vendor_id\"\nequals = \"{bad}\""),
            &["can never match", "four lowercase hexadecimal digits"],
        );
    }
    refused(
        device,
        "field = \"target.is.printer\"\npresent = true",
        &["target.is.printer"],
    );
    refused(
        device,
        "field = \"actor.uid\"\nequals = 0",
        &["do not have this field"],
    );
    // A device says the name it likes.
    refused(
        device,
        "field = \"target.new\"\npresent = true\n\n[[except]]\nfield = \"target.product\"\nprefix = \"USB\"",
        &["`prefix` is refused in [[except]]"],
    );
}

#[test]
fn a_file_may_hold_a_secret() {
    for good in [
        "field = \"target.secret\"\nequals = \"browser\"",
        "field = \"target.secret\"\nin = [\"keyring\", \"gpg_key\"]",
        "field = \"target.secret\"\npresent = true",
        // Who may read it, by programs that only root can write.
        "field = \"target.secret\"\npresent = true\n\n[[except]]\nfield = \"actor.exe\"\nunder = \"/snap/firefox\"",
    ] {
        accepted("file", good);
    }
    refused(
        "file",
        "field = \"target.secret\"\nequals = \"cookies\"",
        &["can never match", "browser, ssh_key"],
    );
    refused(
        "file_change",
        "field = \"target.secret\"\npresent = true",
        &["do not have this field"],
    );
}
