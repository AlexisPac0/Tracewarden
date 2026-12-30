//! How the network is, as `tw-act` says it: the other end of the link is the test.

use std::io::BufReader;
use std::thread;

use tw_os::net::UnixStream;
use tw_schema::act;

use super::*;

struct Bench {
    watch: NetworkWatch,
    actor: BufReader<UnixStream>,
}

fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos(1_797_000_000_000_000_000 + seconds * 1_000_000_000).unwrap()
}

impl Bench {
    fn new() -> Self {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let link = ActorLink::default();
        link.set(Some(ours));
        Self {
            watch: NetworkWatch::new(link),
            actor: BufReader::new(theirs),
        }
    }

    fn asked(&mut self) -> AskNetwork {
        match act::read(&mut self.actor).unwrap().unwrap() {
            Request::Network(ask) => ask,
            other @ (Request::Stop(_) | Request::Named(_)) => panic!("{other:?}"),
        }
    }

    fn says(&mut self, network: Network, seconds: i128) -> AskNetwork {
        let ask = self.asked();
        let answer = AnswerNetwork {
            id: ask.id,
            network,
        };
        self.watch.answered(answer, at(seconds));
        ask
    }

    fn news(&self) -> Vec<NetworkChange> {
        self.watch.news(Instant::now())
    }

    /// Asks to cut it, while `tw-act` answers this.
    fn cut(&mut self, network: Network) -> Network {
        let watch = self.watch.clone();
        let asking = thread::spawn(move || watch.cut(Some(1000)));
        assert!(self.says(network, 10).cut);
        asking.join().unwrap()
    }
}

const CUT: NetworkChange = NetworkChange {
    cut: true,
    uid: Some(1000),
};
const BACK: NetworkChange = NetworkChange {
    cut: false,
    uid: None,
};

#[test]
fn it_is_cut_then_an_administrator_gives_it_back() {
    let mut bench = Bench::new();
    assert_eq!(bench.watch.status().state, "unknown");
    bench.watch.look();
    assert!(!bench.says(Network::Open, 0).cut);
    assert_eq!(bench.watch.status().state, "open");
    assert_eq!(bench.news(), []);

    assert_eq!(bench.cut(Network::Cut), Network::Cut);
    let status = bench.watch.status();
    assert_eq!((status.state.as_str(), status.uid), ("cut", Some(1000)));
    assert_eq!(status.since, Some(at(10)));
    assert_eq!(bench.news(), [CUT]);
    // Cut already: nobody is disturbed for it.
    assert_eq!(bench.watch.cut(Some(1001)), Network::Cut);

    // It is looked at from time to time, and nobody told us that it was given back.
    let later = Instant::now() + LOOK_EVERY;
    assert_eq!(bench.watch.news(later), []);
    bench.says(Network::Cut, 12);
    assert_eq!(bench.watch.news(later + LOOK_EVERY), []);
    bench.says(Network::Open, 14);
    assert_eq!(bench.news(), [BACK]);
    let status = bench.watch.status();
    assert_eq!(
        (status.state.as_str(), status.since, status.uid),
        ("open", None, None)
    );
}

#[test]
fn it_says_when_it_could_not() {
    for (network, state) in [
        (Network::NoFirewall, "no_firewall"),
        (Network::Failed, "failed"),
    ] {
        let mut bench = Bench::new();
        assert_eq!(bench.cut(network), network);
        assert_eq!(bench.watch.status().state, state);
        assert_eq!(bench.news(), []);
    }
}

#[test]
fn one_that_was_cut_before_we_started_is_known_and_not_told() {
    let mut bench = Bench::new();
    bench.watch.look();
    bench.says(Network::Cut, 5);
    assert_eq!(bench.watch.status().since, Some(at(5)));
    assert_eq!(bench.watch.status().uid, None);
    assert_eq!(bench.news(), []);
}

#[test]
fn without_tw_act_nobody_waits() {
    let nobody = NetworkWatch::default();
    let since = Instant::now();
    assert_eq!(nobody.cut(Some(1000)), Network::Failed);
    assert_eq!(nobody.news(Instant::now()), []);
    // It leaves while someone waits.
    let mut bench = Bench::new();
    let watch = bench.watch.clone();
    let asking = thread::spawn(move || watch.cut(None));
    assert!(bench.asked().cut);
    bench.watch.left();
    assert_eq!(asking.join().unwrap(), Network::Failed);
    assert_eq!(bench.watch.status().state, "unknown");
    assert!(since.elapsed() < PATIENCE);
}

#[test]
fn what_was_cut_is_still_so_when_tw_act_leaves() {
    let mut bench = Bench::new();
    bench.cut(Network::Cut);
    bench.watch.left();
    assert_eq!(bench.watch.status().state, "cut");
}
