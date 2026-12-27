//! What PipeWire says: who is linked to a webcam, a microphone or a screen.
//!
//! It is read from `pw-dump`. Programs write part of it: nothing here is sure but the number of the process at the
//! other end of a connection, which PipeWire has from the kernel.

use std::collections::{BTreeSet, HashMap};

use serde::Deserialize;
use serde_json::{Map, Value};
use tw_schema::Secret;

/// One object that appeared, changed or went away.
#[derive(Debug, Deserialize)]
pub struct Change {
    id: u64,
    #[serde(default, rename = "type")]
    kind: String,
    /// Nothing once it is gone, and for a few objects that do not matter here.
    #[serde(default)]
    info: Option<Info>,
}

#[derive(Debug, Deserialize)]
struct Info {
    #[serde(default)]
    state: Option<String>,
    #[serde(default, rename = "output-node-id")]
    output: Option<u64>,
    #[serde(default, rename = "input-node-id")]
    input: Option<u64>,
    #[serde(default)]
    props: Map<String, Value>,
}

/// The objects of PipeWire, by number.
#[derive(Debug, Default)]
pub struct Graph {
    nodes: HashMap<u64, Node>,
    clients: HashMap<u64, Client>,
    /// From a node to another, for those in use.
    links: HashMap<u64, (u64, u64)>,
}

#[derive(Debug)]
struct Node {
    /// What it gives, if that is a picture or a sound from outside, or what may be a screen.
    gives: Option<Secret>,
    client: Option<u64>,
}

/// A program that receives something worth stealing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Use {
    /// What it receives. A picture that is not one of a webcam is said to be a screen: who gives it tells whether it is.
    pub kind: Secret,
    /// The program.
    pub client: Client,
    /// Who gives a screen.
    pub giver: Option<Client>,
}

/// A program connected to PipeWire.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Client {
    /// The process at the other end, from the kernel. It can be a go-between.
    pub peer: Option<u32>,
    /// The process it says it is.
    pub says_pid: Option<u32>,
    /// The program it says it is.
    pub says_program: Option<String>,
    /// The Flatpak it is, as a go-between says.
    pub flatpak: Option<String>,
}

impl Graph {
    /// Takes in what changed.
    pub fn update(&mut self, changes: Vec<Change>) {
        for change in changes {
            let id = change.id;
            // The number of an object that went away can be given to another.
            self.nodes.remove(&id);
            self.clients.remove(&id);
            self.links.remove(&id);
            let Some(info) = change.info else {
                continue;
            };
            match change.kind.rsplit(':').next() {
                Some("Node") => {
                    self.nodes.insert(id, Node::of(&info.props));
                }
                Some("Client") => {
                    self.clients.insert(id, Client::of(&info.props));
                }
                Some("Link") => {
                    if let (Some(from), Some(to), Some("active")) =
                        (info.output, info.input, info.state.as_deref())
                    {
                        self.links.insert(id, (from, to));
                    }
                }
                _ => {}
            }
        }
    }

    /// Who receives what a webcam, a microphone or a screen gives. Not the class of the receiver: it chose it.
    #[must_use]
    pub fn users(&self) -> BTreeSet<Use> {
        let client = |node: u64| {
            let client = self.nodes.get(&node)?.client?;
            self.clients.get(&client).cloned()
        };
        let user = |(from, to): &(u64, u64)| {
            let kind = self.nodes.get(from)?.gives?;
            let giver = match kind {
                Secret::Screen => Some(client(*from)?),
                _ => None,
            };
            Some(Use {
                kind,
                client: client(*to)?,
                giver,
            })
        };
        self.links.values().filter_map(user).collect()
    }
}

impl Node {
    fn of(props: &Map<String, Value>) -> Self {
        let class = text(props, "media.class").unwrap_or_default();
        // A screen is a `Video/Source` too, or the output of a program.
        let is_camera = || {
            text(props, "media.role").is_some_and(|role| role == "Camera")
                || text(props, "device.api").is_some_and(|api| api == "v4l2" || api == "libcamera")
        };
        let gives = if class.starts_with("Audio/Source") || class.starts_with("Audio/Duplex") {
            Some(Secret::Microphone)
        } else if class.starts_with("Video/Source") && is_camera() {
            Some(Secret::Camera)
        } else if class.starts_with("Video/Source") || class == "Stream/Output/Video" {
            Some(Secret::Screen)
        } else {
            None
        };
        Self {
            gives,
            client: number(props, "client.id"),
        }
    }
}

impl Client {
    fn of(props: &Map<String, Value>) -> Self {
        let pid = |key| number(props, key).and_then(|pid| u32::try_from(pid).ok());
        let program = text(props, "application.process.binary");
        Self {
            peer: pid("pipewire.sec.pid"),
            says_pid: pid("application.process.id"),
            says_program: program
                .or_else(|| text(props, "application.name"))
                .map(str::to_owned),
            flatpak: text(props, "pipewire.access.portal.app_id").map(str::to_owned),
        }
    }
}

fn text<'a>(props: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    let text = props.get(key)?.as_str()?;
    (!text.is_empty()).then_some(text)
}

/// A number, which some programs write as text.
fn number(props: &Map<String, Value>, key: &str) -> Option<u64> {
    let value = props.get(key)?;
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}
