use tw_os::packages::plain;

use super::*;

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn folder(&self, path: &str) -> PathBuf {
        let path = self.0.path().join(path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn npm(&self, path: &str, name: &str, version: &str) {
        let text = format!(r#"{{"name":"{name}","version":"{version}","dependencies":{{}}}}"#);
        fs::write(self.folder(path).join("package.json"), text).unwrap();
    }

    /// `name version`, sorted.
    fn look(&self) -> Vec<String> {
        let all = installed(&[self.0.path().to_owned()]);
        assert!(!all.is_cut);
        let shown = all.found.iter();
        shown
            .map(|one| format!("{} {}", one.name, one.version))
            .collect()
    }
}

#[test]
fn packages_of_npm_are_found_wherever_they_are() {
    let home = Home::new();
    home.npm("app", "my-app", "1.0.0");
    home.npm("app/node_modules/chalk", "chalk", "5.6.1");
    home.npm("app/node_modules/@types/node", "@types/node", "24.0.0");
    home.npm("app/node_modules/chalk/node_modules/ansi", "ansi", "1.2.3");
    home.npm(
        "app/node_modules/.pnpm/ms@2.1.3/node_modules/ms",
        "ms",
        "2.1.3",
    );
    home.npm(".npm/_npx/ab12/node_modules/cowsay", "cowsay", "1.6.0");
    // Not a package: a part of one.
    home.npm("app/node_modules/chalk/source", "source", "9");
    assert_eq!(
        home.look(),
        [
            "@types/node 24.0.0",
            "ansi 1.2.3",
            "chalk 5.6.1",
            "cowsay 1.6.0",
            "ms 2.1.3"
        ]
    );
}

#[test]
fn packages_of_python_are_named_by_their_folders() {
    let home = Home::new();
    for name in [
        "v/lib/python3.14/site-packages/requests-2.32.5.dist-info",
        "v/lib/python3.14/site-packages/Flask_SQLAlchemy-3.1.1.dist-info",
        ".local/share/uv/tools/x/lib/python3.14/site-packages/old-1.0-py3.9.egg-info",
        "v/lib/python3.14/site-packages/requests",
    ] {
        home.folder(name);
    }
    assert_eq!(
        home.look(),
        ["flask-sqlalchemy 3.1.1", "old 1.0", "requests 2.32.5"]
    );
}

#[test]
fn what_is_no_package_is_nothing() {
    let home = Home::new();
    let folder = home.folder("app/node_modules/broken");
    fs::write(folder.join("package.json"), "not json").unwrap();
    home.folder("app/node_modules/empty");
    home.folder("x/.dist-info");
    home.folder("x/noversion.dist-info");
    #[cfg(unix)]
    {
        let link = home.folder("app/node_modules/linked").join("package.json");
        std::os::unix::fs::symlink("/dev/zero", link).unwrap();
        // Whoever makes a loop does not have us turn in it.
        std::os::unix::fs::symlink(home.0.path(), home.0.path().join("app/loop")).unwrap();
    }
    assert_eq!(home.look(), [""; 0]);
}

#[test]
fn python_has_one_name_for_all_of_its_names() {
    assert_eq!(plain("Flask._-SQLAlchemy"), "flask-sqlalchemy");
    assert_eq!(plain("requests"), "requests");
}
