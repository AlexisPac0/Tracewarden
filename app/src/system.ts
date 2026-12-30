import type { ProfileName } from "./api";

/** What the page says another way on Windows: the commands to copy. */
export type Commands = {
  /** Starts the sensor again. */
  sensor: string;
  /** Starts everything, now and with the machine. */
  start: string;
  /** Lets this user see the alerts. */
  join: string;
  /** Shows the programs of every account. */
  ports: string;
  /** Makes every check. */
  audit: string;
  /** Says that what an alert is about is normal. */
  approve: (seq: number) => string;
  /** Stops the program that an alert is about. */
  stop: (seq: number) => string;
  /** Lets a tool control this machine. */
  allow: (tool: string) => string;
  /** Cuts the network, and gives it back. */
  cut: string;
  giveBack: string;
  /** Says what this machine is, and has tw-core read it. */
  profile: (name: ProfileName) => string;
};

const LINUX: Commands = {
  sensor: "sudo systemctl restart tw-sensor",
  start: "sudo systemctl enable --now tw-core tw-sensor",
  join: 'sudo usermod -aG tracewarden "$USER"',
  ports: "sudo tracewarden ports",
  audit: "sudo tracewarden audit",
  approve: (seq) => `sudo tracewarden approve ${seq}`,
  stop: (seq) => `sudo tracewarden stop ${seq}`,
  allow: (tool) => `sudo tracewarden approve --tool "${tool}"`,
  cut: "tracewarden internet off",
  giveBack: "sudo tracewarden internet on",
  profile: (name) => `sudo tracewarden profile ${name} --set\nsudo systemctl restart tw-core`,
};

/** For PowerShell. */
const WINDOWS: Commands = {
  sensor: "Restart-Service TracewardenSensor",
  start: "Start-Service TracewardenCore, TracewardenSensor",
  join: "powershell -ExecutionPolicy Bypass -File packaging\\windows\\install.ps1 -User $env:USERNAME",
  ports: "tracewarden ports",
  audit: "tracewarden audit",
  approve: (seq) => `tracewarden approve ${seq}`,
  stop: (seq) => `tracewarden stop ${seq}`,
  allow: (tool) => `tracewarden approve --tool "${tool}"`,
  cut: "tracewarden internet off",
  giveBack: "tracewarden internet on",
  profile: (name) => `tracewarden profile ${name} --set\nRestart-Service TracewardenCore`,
};

/** Whether the page is shown on Windows, as its engine says it. */
export const onWindows = () => navigator.userAgent.includes("Windows");

export const commands = () => (onWindows() ? WINDOWS : LINUX);

/** The name of a file, without its folders. */
export const fileName = (path: string) => path.split(/[/\\]/).at(-1) || path;
