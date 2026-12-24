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
};

const LINUX: Commands = {
  sensor: "sudo systemctl restart tw-sensor",
  start: "sudo systemctl enable --now tw-core tw-sensor",
  join: 'sudo usermod -aG tracewarden "$USER"',
  ports: "sudo tracewarden ports",
  audit: "sudo tracewarden audit",
};

/** For PowerShell. */
const WINDOWS: Commands = {
  sensor: "Restart-Service TracewardenSensor",
  start: "Start-Service TracewardenCore, TracewardenSensor",
  join: "powershell -ExecutionPolicy Bypass -File packaging\\windows\\install.ps1 -User $env:USERNAME",
  ports: "tracewarden ports",
  audit: "tracewarden audit",
};

/** Whether the page is shown on Windows, as its engine says it. */
export const onWindows = () => navigator.userAgent.includes("Windows");

export const commands = () => (onWindows() ? WINDOWS : LINUX);

/** The name of a file, without its folders. */
export const fileName = (path: string) => path.split(/[/\\]/).at(-1) || path;
