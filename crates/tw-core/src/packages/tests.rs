#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{FileTarget, Hostname, LogRecord, Process, Timestamp};

use super::*;

const HOME_LIST: &str = "/home/al/.local/share/tracewarden/malicious-packages.txt";

fn event(action: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(RAW).unwrap(),
        action: Action::new(action).unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn npm() -> Process {
    Process {
        pid: 42,
        ppid: Some(41),
        uid: 1000,
        exe: FilePath::new("/usr/bin/node").unwrap(),
    }
}

/// What the sensor sends of the file at `path`, with these files.
fn sent(action: &str, path: &str, files: &[(&str, &str)]) -> Vec<Event> {
    let path = FilePath::new(path).unwrap();
    let log = |bytes: &[u8]| Body::Log(LogRecord::truncating(bytes).read_from(path.clone()));
    let target = Target::File(FileTarget {
        path: path.clone(),
        secret: None,
        scrambled: false,
        script: None,
        assistant: None,
    });
    let about = Body::Act {
        actor: npm(),
        target,
    };
    let mut all = vec![event(action, about)];
    for (name, text) in files {
        all.push(event("file", log(name.as_bytes())));
        let parts = text.as_bytes().chunks(60_000);
        all.extend(parts.map(|part| event("more", log(part))));
    }
    all.push(event("end", log(b"end")));
    all
}

fn told(parser: &Parser, events: &[Event]) -> Vec<(String, Trap, String)> {
    let all = events.iter().flat_map(|event| parser.parse(event).unwrap());
    all.map(|event| {
        assert_eq!(
            (event.source.as_str(), event.action.as_str()),
            (SOURCE, "install")
        );
        assert_eq!(event.actor(), Some(&npm()));
        let Some(Target::Package(package)) = event.target() else {
            panic!("{event:?}");
        };
        let name = String::from_utf8_lossy(package.name.as_bytes()).into_owned();
        (name, package.trap, package.file.as_str().to_owned())
    })
    .collect()
}

fn list(npm: &[&str], pypi: &[&str]) -> String {
    let filler: Vec<String> = (0..1000).map(|number| format!("zz-{number}")).collect();
    format!(
        "tw.packages/1 2027-01-01T00:49:41Z\nnpm:\n{}\n{}\npypi:\n{}\nend\n",
        npm.join("\n"),
        filler.join("\n"),
        pypi.join("\n")
    )
}

fn with_list(text: &str) -> Parser {
    let parser = Parser::default();
    assert_eq!(
        told(
            &parser,
            &sent(LIST, HOME_LIST, &[("malicious-packages.txt", text)])
        ),
        []
    );
    parser
}

fn installs(name: &str, version: &str) -> Vec<Event> {
    let text = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
    let path = format!("/home/al/app/node_modules/{name}/package.json");
    sent("install", &path, &[("package.json", &text)])
}

fn python(folder: &str) -> Vec<Event> {
    let path = format!("/home/al/v/lib/python3.14/site-packages/{folder}/METADATA");
    sent("install", &path, &[])
}

#[test]
fn a_package_of_the_list_is_told_as_it_arrives() {
    let parser = with_list(&list(&["chalk 5.6.1", "fake-chalk"], &["requessts"]));
    let bad =
        |name: &str, file: &str| vec![(name.to_owned(), Trap::KnownMalicious, file.to_owned())];
    assert_eq!(
        told(&parser, &installs("chalk", "5.6.1")),
        bad(
            "chalk@5.6.1",
            "/home/al/app/node_modules/chalk/package.json"
        )
    );
    assert_eq!(told(&parser, &installs("chalk", "5.6.2")), []);
    assert_eq!(told(&parser, &installs("fake-chalk", "9.0.0")).len(), 1);
    let file = "/home/al/v/lib/python3.14/site-packages/Requessts-1.0.dist-info/METADATA";
    assert_eq!(
        told(&parser, &python("Requessts-1.0.dist-info")),
        bad("requessts==1.0", file)
    );
    assert_eq!(told(&parser, &python("requests-2.32.5.dist-info")), []);
    // One that was asked for under another name.
    let other = sent(
        "install",
        "/home/al/app/node_modules/colors/package.json",
        &[("package.json", r#"{"name":"fake-chalk","version":"1.0.0"}"#)],
    );
    assert_eq!(told(&parser, &other)[0].0, "colors@1.0.0");
}

#[test]
fn a_list_takes_the_place_of_the_one_before_and_a_broken_one_does_not() {
    let parser = with_list(&list(&["a"], &[]));
    let send = |text: &str| {
        let _ = told(
            &parser,
            &sent(LIST, HOME_LIST, &[("malicious-packages.txt", text)]),
        );
    };
    send("<html>");
    assert_eq!(told(&parser, &installs("a", "1")).len(), 1);
    send(&list(&["b"], &[]));
    assert_eq!(
        (
            told(&parser, &installs("a", "1")),
            told(&parser, &installs("b", "1")).len()
        ),
        (Vec::new(), 1)
    );
    // Its owner removed it.
    send("");
    assert_eq!(told(&parser, &installs("b", "1")), []);
    // Each person of the machine can have one, and there are only so many.
    for number in 0..20 {
        let path = HOME_LIST.replace("/al/", &format!("/u{number}/"));
        let _ = told(
            &parser,
            &sent(LIST, &path, &[("x", &list(&[&format!("n{number}")], &[]))]),
        );
    }
    assert_eq!(told(&parser, &installs("n7", "1")).len(), 1);
    assert_eq!(told(&parser, &installs("n8", "1")), []);
}

#[test]
fn what_hides_is_told_without_any_list() {
    let parser = Parser::default();
    let code: String = (0..40)
        .map(|number| format!("var _0x{number:04x}=_0x{:04x};", number + 100))
        .collect();
    let manifest = r#"{"name":"x","version":"1.2.3","scripts":{"preinstall":"node setup.js"}}"#;
    let path = r"C:\Users\al\app\node_modules\x\package.json";
    let files = [("package.json", manifest), ("setup.js", code.as_str())];
    assert_eq!(
        told(&parser, &sent("install", path, &files)),
        [(
            "x@1.2.3".to_owned(),
            Trap::HiddenCode,
            r"C:\Users\al\app\node_modules\x\setup.js".to_owned()
        )]
    );
    let honest = [
        ("package.json", manifest),
        ("setup.js", "console.log('hello')"),
    ];
    assert_eq!(told(&parser, &sent("install", path, &honest)), []);
    let startup = "/home/al/v/lib/python3.14/site-packages/x_init.pth";
    let bad = [(
        "x_init.pth",
        "import base64;exec(base64.b64decode('cHJpbnQoMSk='))",
    )];
    assert_eq!(
        told(&parser, &sent("install", startup, &bad)),
        [("x_init".to_owned(), Trap::HiddenCode, startup.to_owned())]
    );
    assert_eq!(
        told(
            &parser,
            &sent("install", startup, &[("x_init.pth", "/home/al/src\n")])
        ),
        []
    );
}

#[test]
fn what_is_no_package_says_nothing() {
    let parser = with_list(&list(&["a"], &[]));
    for files in [&[][..], &[("package.json", "{")], &[("other", "{}")]] {
        assert_eq!(
            told(
                &parser,
                &sent("install", "/home/al/app/node_modules/a/package.json", files)
            ),
            []
        );
    }
    assert_eq!(
        told(
            &parser,
            &sent(
                "install",
                "/home/al/app/package.json",
                &[("package.json", "{}")]
            )
        ),
        []
    );
    let long = "n".repeat(3000);
    let text = format!(r#"{{"name":"a","version":"{long}"}}"#);
    let all = told(
        &parser,
        &sent(
            "install",
            "/home/al/node_modules/a/package.json",
            &[("package.json", &text)],
        ),
    );
    assert!(all[0].0.len() <= PackageTarget::LONGEST);
}
