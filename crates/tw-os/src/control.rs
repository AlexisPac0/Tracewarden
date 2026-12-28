//! The programs that let someone elsewhere see and use this machine (ADR 0052), and how they are recognised.
//!
//! They are honest programs, that false supports have people install. A file can be given another name; on Windows, what its maker wrote in it says what it is all
//! the same. Viewers, which only control other machines, are left out.

use tw_schema::ToolName;

/// A tool, under each of its names.
struct Tool {
    /// What people call it.
    name: &'static str,
    /// How its files are called, without `.exe`. What follows that is not a letter does not count: `anydesk (1)`, `rustdesk-1.4.6-x86_64`.
    files: &'static [&'static str],
    /// How the product that is written in the file is called, on Windows. The same holds for what follows.
    products: &'static [&'static str],
}

const fn tool(
    name: &'static str,
    files: &'static [&'static str],
    products: &'static [&'static str],
) -> Tool {
    Tool {
        name,
        files,
        products,
    }
}

/// In lower case. The names of files come from the tools themselves and from the public list of LOLRMM, those of products from the files.
const TOOLS: &[Tool] = &[
    // The ones that false supports use most.
    tool("AnyDesk", &["anydesk"], &["anydesk"]),
    tool(
        "TeamViewer",
        &[
            "teamviewer",
            "teamviewerd",
            "teamviewerhost",
            "teamviewerqs",
            "teamviewerqsc",
        ],
        &["teamviewer"],
    ),
    tool(
        "UltraViewer",
        &["ultraviewer"],
        &["ultraviewer", "ultraviewerservice"],
    ),
    tool("RustDesk", &["rustdesk"], &["rustdesk"]),
    tool("HopToDesk", &["hoptodesk"], &["hoptodesk"]),
    tool(
        "Supremo",
        &[
            "supremo",
            "supremohelper",
            "supremosystem",
            "supremoservice",
        ],
        &["supremo"],
    ),
    tool("AeroAdmin", &["aeroadmin"], &["aeroadmin"]),
    tool("Ammyy Admin", &["ammyy", "aa_v"], &["ammyy"]),
    tool("Alpemix", &["alpemix", "alpemixservice"], &["alpemix"]),
    tool("Iperius Remote", &["iperiusremote"], &["iperius remote"]),
    tool("AnyViewer", &["anyviewer"], &["anyviewer"]),
    tool("ToDesk", &["todesk"], &["todesk"]),
    tool("AweSun", &["awesun", "aweray"], &["awesun", "aweray"]),
    tool(
        "Sunlogin",
        &["sunlogin", "sunloginclient", "orayremoteservice"],
        &["sunlogin", "oray sunlogin"],
    ),
    tool("Getscreen.me", &["getscreen"], &["getscreen"]),
    tool("GotoHTTP", &["gotohttp"], &["gotohttp"]),
    tool("HelpWire", &["helpwire"], &["helpwire"]),
    tool(
        "Distant Desktop",
        &["distant-desktop", "ddsystem"],
        &["distant desktop"],
    ),
    tool("ShowMyPC", &["showmypc"], &["showmypc"]),
    tool(
        "DWService",
        &["dwagent", "dwagsvc", "dwaglnc"],
        &["dwagent", "dwservice"],
    ),
    tool("RuDesktop", &["rudesktop"], &["rudesktop"]),
    // Windows has its own.
    tool("Quick Assist", &["quickassist"], &["quick assist"]),
    tool("Windows Remote Assistance", &["msra"], &[]),
    // Those of companies, that are sent by mail as an invoice or an invitation.
    tool(
        "ScreenConnect",
        &["screenconnect", "connectwisecontrol"],
        &["screenconnect", "connectwise control"],
    ),
    tool(
        "Splashtop",
        &[
            "splashtop",
            "splashtopsos",
            "srserver",
            "srservice",
            "srmanager",
        ],
        &["splashtop"],
    ),
    tool(
        "LogMeIn",
        &["logmein", "lmi_rescue", "support-logmeinrescue"],
        &["logmein"],
    ),
    tool(
        "GoTo",
        &[
            "gotoassist",
            "gotoresolve",
            "gotoresolveunattended",
            "gotomypc",
            "g2ax_comm_customer",
        ],
        &["goto resolve", "gotoassist", "gotomypc", "goto assist"],
    ),
    tool(
        "Zoho Assist",
        &[
            "za_connect",
            "za_access",
            "zohoursservice",
            "zohours",
            "zaservice",
        ],
        &["zoho assist", "zohours"],
    ),
    tool(
        "BeyondTrust",
        &["bomgar-scc", "bomgar-pac"],
        &["beyondtrust remote support", "bomgar"],
    ),
    tool(
        "ISL Light",
        &[
            "isllight",
            "isllightclient",
            "isllightservice",
            "islalwaysonmonitor",
        ],
        &["isl light", "isl alwayson"],
    ),
    tool(
        "RemotePC",
        &["remotepc", "remotepcservice", "remotepchost"],
        &["remotepc"],
    ),
    tool("NetSupport", &["client32"], &["netsupport"]),
    tool(
        "SimpleHelp",
        &[
            "simplehelpcustomer",
            "simpleservice",
            "simplegatewayservice",
        ],
        &["simplehelp"],
    ),
    tool(
        "FixMe.IT",
        &["fixmeit", "fixmeitclient"],
        &["fixme.it", "fixmeit"],
    ),
    tool(
        "FleetDeck",
        &["fleetdeck", "fleetdeck_agent_svc"],
        &["fleetdeck"],
    ),
    tool("MeshAgent", &["meshagent"], &["meshcentral", "meshagent"]),
    tool("Atera", &["ateraagent"], &["ateraagent"]),
    tool(
        "Action1",
        &["action1_agent", "action1_remote"],
        &["action1"],
    ),
    tool("Tactical RMM", &["tacticalrmm"], &["tactical rmm"]),
    tool("NinjaOne", &["ninjarmmagent"], &["ninjarmm", "ninjaone"]),
    tool(
        "Syncro",
        &["syncro.service", "syncrolive.agent"],
        &["syncro"],
    ),
    tool("Pulseway", &["pcmonitorsrv"], &["pulseway"]),
    tool(
        "PDQ Connect",
        &["pdq-connect-agent"],
        &["pdq connect", "pdqconnect"],
    ),
    tool(
        "Datto RMM",
        &["cagservice", "aemagent"],
        &["datto rmm", "centrastage"],
    ),
    tool(
        "Remotely",
        &["remotely_agent", "remotely_desktop"],
        &["remotely"],
    ),
    // Those that people put on their own machines.
    tool(
        "Chrome Remote Desktop",
        &[
            "chrome-remote-desktop",
            "chrome-remote-desktop-host",
            "remote-assistance-host",
            "remoting_host",
        ],
        &["chrome remote desktop"],
    ),
    tool("Parsec", &["parsecd", "pservice"], &["parsec"]),
    tool(
        "NoMachine",
        &["nxserver", "nxd", "nxnode", "nomachine"],
        &["nomachine"],
    ),
    tool(
        "Remote Utilities",
        &["rutserv", "rfusclient"],
        &["remote utilities", "remote manipulator"],
    ),
    tool(
        "LiteManager",
        &["romserver", "romfusclient", "lmnoipserver"],
        &["litemanager"],
    ),
    tool("Radmin Server", &["rserver3"], &["radmin server"]),
    tool("DameWare", &["dwrcs", "dwrcst"], &["dameware"]),
    tool("Aspia", &["aspia_host", "aspia_host_service"], &[]),
    tool("Mikogo", &["mikogo", "mikogo-service"], &["mikogo"]),
    tool(
        "VNC",
        &[
            "vncserver",
            "vncserverui",
            "vncagent",
            "tvnserver",
            "winvnc",
            "x11vnc",
            "x0vncserver",
            "x0tigervncserver",
            "wayvnc",
        ],
        &[],
    ),
];

/// Longest name of a tool with that of its folder.
const ID: usize = 16;

/// The tool that the program at `path` is, if it is one. `product` is what its maker wrote in it: on Windows, its first name and the product, or nothing.
#[must_use]
pub fn tool_of(path: &str, product: &[&str]) -> Option<ToolName> {
    let mut parts = path.rsplit(['/', '\\']);
    let file = parts.next()?.to_ascii_lowercase();
    // What installs one is let through: the tool itself comes after.
    if ["setup", "install", ".appimage"]
        .iter()
        .any(|word| file.contains(word))
    {
        return None;
    }
    let written: Vec<String> = product
        .iter()
        .map(|text| text.trim().to_lowercase())
        .collect();
    let is_written = |name: &&str| written.iter().any(|text| is_called(text, name));
    let found = TOOLS.iter().find(|tool| {
        tool.files
            .iter()
            .any(|name| is_called(&file, name) || is_written(name))
            || tool.products.iter().any(is_written)
    })?;
    let folder = parts.next().unwrap_or_default();
    named(found.name, folder)
}

/// The tool whose folder or file is called `name`, if it is one.
#[must_use]
pub fn tool_called(name: &str) -> Option<ToolName> {
    let name = name.trim_start_matches('.').to_ascii_lowercase();
    let found = TOOLS.iter().find(|tool| {
        tool.files.iter().any(|file| is_called(&name, file))
            || tool.products.iter().any(|product| *product == name)
    })?;
    named(found.name, &name)
}

/// The name of every tool, without what tells two of the same apart.
pub fn names() -> impl Iterator<Item = &'static str> {
    TOOLS.iter().map(|tool| tool.name)
}

/// Whether `tool` is called `name`, one of [`names`]: whatever tells it from another of the same.
#[must_use]
pub fn is_a(tool: &ToolName, name: &str) -> bool {
    tool.as_str()
        .strip_prefix(name)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(" ("))
}

/// Whether the file `file`, in lower case, is called `name`, with a version or a number after it, or not.
fn is_called(file: &str, name: &str) -> bool {
    file.strip_prefix(name)
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// Each client of ScreenConnect obeys one server, whose number is in the name of its folder: `ScreenConnect Client (1a2b3c4d5e6f7a8b)`. Another one is another
/// tool: that of a thief, beside the one of a company.
fn named(name: &str, folder: &str) -> Option<ToolName> {
    let id = folder
        .rsplit_once('(')
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .filter(|id| id.len() == ID && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let name = match id {
        Some(id) if name == "ScreenConnect" => format!("{name} ({})", id.to_ascii_lowercase()),
        _ => name.to_owned(),
    };
    ToolName::new(name).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn check(path: &str, product: &[&str], expected: Option<&str>) {
        let found = tool_of(path, product);
        assert_eq!(found.as_ref().map(ToolName::as_str), expected, "{path}");
    }

    #[test]
    fn a_tool_is_known_by_its_file() {
        for (path, tool) in [
            ("/usr/bin/anydesk", "AnyDesk"),
            ("/opt/teamviewer/tv_bin/teamviewerd", "TeamViewer"),
            ("/opt/teamviewer/tv_bin/TeamViewer", "TeamViewer"),
            ("/tmp/.mount_rustdeAb12Cd/usr/bin/rustdesk", "RustDesk"),
            (
                "/opt/google/chrome-remote-desktop/chrome-remote-desktop-host",
                "Chrome Remote Desktop",
            ),
            (r"C:\Users\al\Downloads\AnyDesk (1).exe", "AnyDesk"),
            (
                r"C:\Users\al\Downloads\rustdesk-1.4.6-x86_64.exe",
                "RustDesk",
            ),
            (r"C:\Users\al\Downloads\AA_v3.exe", "Ammyy Admin"),
            (r"C:\Users\al\Downloads\TeamViewerQS_x64.exe", "TeamViewer"),
            (
                r"C:\Program Files\TeamViewer\TeamViewer_Service.exe",
                "TeamViewer",
            ),
            (r"C:\Program Files\NoMachine\bin\nxserver.bin", "NoMachine"),
            (r"C:\Windows\System32\msra.exe", "Windows Remote Assistance"),
        ] {
            check(path, &[], Some(tool));
        }
    }

    #[test]
    fn a_tool_with_another_name_is_known_by_what_its_maker_wrote() {
        // As Windows gives them, for the files that each maker had on its site in December 2026.
        for (first, product, tool) in [
            ("", "AnyDesk", "AnyDesk"),
            ("TeamViewer.exe", "TeamViewer Full", "TeamViewer"),
            ("Supremo.exe", "Supremo Remote Control", "Supremo"),
            ("SupremoHelper.exe", "Supremo Helper", "Supremo"),
            (
                "UltraViewer_Service.exe",
                "UltraViewerService",
                "UltraViewer",
            ),
            ("", "Splashtop\u{ae} SOS", "Splashtop"),
            ("nxd.exe", "NoMachine NX Server", "NoMachine"),
            ("vncserver.exe", "VNC\u{ae}", "VNC"),
            (
                "quickassist.exe",
                "Microsoft\u{ae} Windows\u{ae} Operating System",
                "Quick Assist",
            ),
            ("", "DWAgent", "DWService"),
        ] {
            check(
                r"C:\Users\al\Downloads\invoice.exe",
                &[first, product],
                Some(tool),
            );
        }
    }

    #[test]
    fn what_only_looks_like_one_is_not() {
        for path in [
            "/usr/bin/connect",
            "/usr/bin/bash",
            "/home/al/anydesktop",
            "/home/al/Downloads/rustdesk-1.4.6-x86_64.AppImage",
            r"C:\Users\al\Downloads\UltraViewer_setup_6.6_en.exe",
            r"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe",
            r"C:\Windows\System32\mstsc.exe",
        ] {
            check(path, &["", "VNC\u{ae}"], None);
        }
        check(
            r"C:\x.exe",
            &[
                "mstsc.exe.mui",
                "Microsoft\u{ae} Windows\u{ae} Operating System",
            ],
            None,
        );
    }

    #[test]
    fn each_client_of_screenconnect_is_a_tool_of_its_own() {
        let of = |id: &str| {
            format!(
                r"C:\Program Files (x86)\ScreenConnect Client ({id})\ScreenConnect.ClientService.exe"
            )
        };
        check(
            &of("1A2b3c4d5e6f7a8b"),
            &[],
            Some("ScreenConnect (1a2b3c4d5e6f7a8b)"),
        );
        check(&of("1"), &[], Some("ScreenConnect"));
        let tool = tool_of(&of("1a2b3c4d5e6f7a8b"), &[]).unwrap();
        assert!(is_a(&tool, "ScreenConnect") && !is_a(&tool, "Screen"));
        let folder = tool_called("ScreenConnect Client (1a2b3c4d5e6f7a8b)").unwrap();
        assert_eq!(folder, tool);
    }

    #[test]
    fn a_folder_says_which_tool_was_there() {
        for (folder, tool) in [
            (".anydesk", "AnyDesk"),
            ("teamviewer15", "TeamViewer"),
            ("RustDesk", "RustDesk"),
            ("chrome-remote-desktop", "Chrome Remote Desktop"),
            ("Remote Utilities", "Remote Utilities"),
        ] {
            let found = tool_called(folder);
            assert_eq!(found.as_ref().map(ToolName::as_str), Some(tool), "{folder}");
        }
        assert!(tool_called("Google").is_none() && tool_called("").is_none());
    }

    #[test]
    fn the_list_is_in_lower_case_and_says_nothing_twice() {
        let mut seen = std::collections::HashSet::new();
        for tool in TOOLS {
            assert!(ToolName::new(tool.name).is_ok(), "{}", tool.name);
            for name in tool.files.iter().chain(tool.products) {
                assert_eq!(*name, name.to_ascii_lowercase());
                assert!(!name.is_empty());
            }
            for file in tool.files {
                assert!(seen.insert(*file), "{file}");
            }
        }
        assert_eq!(names().count(), TOOLS.len());
    }
}
