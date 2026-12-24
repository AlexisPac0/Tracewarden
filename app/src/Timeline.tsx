import type { State } from "./api";
import { lastDay } from "./groups";
import { useText } from "./text";
import { clock } from "./time";

const HOUR = 3600 * 1000;

/** The last 24 hours, one lane for each kind of activity. */
export function Timeline({ state, now }: { state: State; now: number }) {
  const text = useText();
  const { lanes, place } = lastDay(state, now);
  const at = (time: number) => ({ left: `${place(time) * 100}%` });
  const hours = [24, 18, 12, 6, 0].map((ago) => clock(now - ago * HOUR, text.lang));
  return (
    <section className="day">
      <div className="heading">
        <h2>{text.day}</h2>
        <p>{text.dayLegend}</p>
      </div>
      {lanes.map(({ lane, busy, alerts }) => (
        <div className="lane" key={lane}>
          <span className="lane-name">{text.lanes[lane]}</span>
          <div
            className="lane-marks"
            role="img"
            aria-label={`${text.lanes[lane]}: ${text.laneSummary(busy.length, alerts.length)}`}
          >
            {busy.map((mark) => (
              <i
                key={mark.at}
                className="mark"
                style={at(mark.at)}
                title={`${clock(mark.at, text.lang)}, ${text.events(mark.events)}`}
              />
            ))}
            {alerts.map((alert) => (
              <i
                key={alert.seq}
                className="mark mark-alert"
                style={at(alert.time)}
                title={`${clock(alert.time, text.lang)}, ${text.title(alert.feature, alert.title)}`}
              />
            ))}
          </div>
        </div>
      ))}
      <div className="lane lane-hours" aria-hidden="true">
        <span className="lane-name" />
        <div>
          {hours.map((hour, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: always the same five, and the first is the last.
            <span key={index}>{hour}</span>
          ))}
        </div>
      </div>
    </section>
  );
}
