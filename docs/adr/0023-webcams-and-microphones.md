# 0023. Knowing who uses the webcam and the microphone

- Status: Accepted
- Date: 2026-12-23

## Context

A program that spies turns on the webcam or listens. The light of the webcam says that it is on, not for whom, and a microphone
has none. TW-PHY-006 says which program it is.

There are two roads to a webcam on a Linux desktop:

- **Directly**: a program opens `/dev/video0`. Chrome does, and so does a script of ten lines.
- **Through PipeWire**, a service of the user's session that has the devices and shares them. Firefox does on Fedora. Nearly every
  program that records sound does too, also through the PulseAudio interface it offers.

Seen from the kernel, the second road shows only PipeWire. Each road needs its own answer.

It lands in steps: the devices, the rule, then PipeWire.

## Decision

### The devices, in `tw-sensor`

`fanotify` tells who opens `/dev/video*` and the recording side of sound cards (`/dev/snd/pcm*c`), as for secrets
([ADR 0022](0022-who-reads-secrets.md)), with two differences:

- **Nobody waits.** The kernel does not ask for devices, it tells afterwards. A program that only lives for a thousandth of
  a second may not be named. A webcam takes a good part of a second to give a picture: whoever takes one is still there.
- **The sensor is never handed the device.** The kernel usually gives the file that was opened, by opening it again, which would
  turn the webcam on. It is asked not to. The price: it does not say which webcam it was. The sensor looks at what the
  program has open, and otherwise names the first one.

These are `file` events, with `target.secret` set to `camera` or `microphone`: what a thief would take is there too. The same program
is told once in ten minutes for all the webcams, as browsers open each to list them.

### PipeWire, from the user's session

Only the user can ask their own PipeWire. So this part is in `tracewarden`, which runs as the user: `tracewarden capture` on
demand, and the desktop notifications all the time.

- It asks `pw-dump`, a tool of PipeWire, rather than speak its protocol.
- PipeWire knows the process of each program from the kernel. Behind its PulseAudio side and the portal, only what the program says
  of itself is known, and it can lie: a program that gives the number of the browser passes for it. What it says is still checked: a
  process that does not run that program is `unknown`.
- What counts is the link from a webcam or a microphone, not what the program that receives says it is. To record what the
  speakers play is not to listen.
- **The same rule decides**, with the same exceptions: TW-PHY-006 is read by `tracewarden` too.

Such an alert is shown by `tracewarden watch` and its notifications, and is **not in the journal**: `tw-core` takes events from root only. A program of the user could
make them up, or stop the one that tells.

### The service sees the devices

`PrivateDevices` hid them. `DevicePolicy=closed` replaces it: the kernel refuses the sensor every device, except to read webcams and
sound cards, which it needs to be told about them. They are allowed by their numbers, 81 and 116, not by their names: systemd looks for a name
when the service starts, and there is none before the first webcam is plugged in.

## Consequences

- **Opening is not filming.** A browser that lists the webcams opens them. The rule leaves out the programs made to use one.
- A spy that goes through PipeWire is seen only while the user's `tracewarden-notify` runs.
- What a program allowed to film does with the picture is not known: a web page that was given the webcam in Firefox is Firefox.
- A webcam on the network, or a phone, is not a device of this machine.
- A webcam plugged in is watched within 5 seconds.

## Alternatives considered

- **Reading `/proc` all the time** for who has a webcam open: misses the short ones, and never rests.
- **eBPF on the call that starts the stream** (`VIDIOC_STREAMON`): would tell filming from listing. A good step later, with the other
  programs of P2.
- **`tw-sensor` talking to PipeWire**: root would read what a service of the user writes.
- **Turning the webcam off**: `usbguard`, or a piece of tape, which has no bugs.
