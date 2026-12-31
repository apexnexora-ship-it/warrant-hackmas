// Silent 60s demo, 30fps, 1800 frames. Beats match DEMO-SILENT.md and
// demo-captions.srt exactly (0-8 / 8-20 / 20-30 / 30-48 / 48-60s).
// Motion rules: seal stamps once at open; a score changes by cut at the
// verify moment, never by counting through false numbers; SKIP stamps
// once on the trap; progress bar is total runtime, never per-beat.
// Remotion free licence: individual use is free (see DESIGN-SKILLS.md).
// Render (local, Rp0): npx remotion render src/index.tsx WarrantDemo out.mp4
// Not rendered in this repo state: render downloads Chromium; no claim made.
import React from "react";
import {AbsoluteFill, Sequence, interpolate, spring, useCurrentFrame, useVideoConfig} from "remotion";

const INK = "#161812", PAPER = "#edf0ec", SEAL = "#b3351c", GREEN = "#1d5c3f", MUT = "#5c665e";
const SERIF = "Georgia, 'Times New Roman', serif";
const SANS = "'Helvetica Neue', Helvetica, Arial, sans-serif";
const MONO = "ui-monospace, Menlo, monospace";

// Same geometry as logo.svg / favicon.svg / in-page logo. Icon = logo.
const SEAL_PATH =
  "M28.5 4.1 Q32 2 35.5 4.1 Q38.9 6.1 43 6.1 Q47 6 49 9.5 Q51 13 54.5 15 Q58 17 57.9 21 Q57.9 25.1 59.9 28.5 Q62 32 59.9 35.5 Q57.9 38.9 57.9 43 Q58 47 54.5 49 Q51 51 49 54.5 Q47 58 43 57.9 Q38.9 57.9 35.5 59.9 Q32 62 28.5 59.9 Q25.1 57.9 21 57.9 Q17 58 15 54.5 Q13 51 9.5 49 Q6 47 6.1 43 Q6.1 38.9 4.1 35.5 Q2 32 4.1 28.5 Q6.1 25.1 6.1 21 Q6 17 9.5 15 Q13 13 15 9.5 Q17 6 21 6.1 Q25.1 6.1 28.5 4.1Z";

const Seal: React.FC<{size: number; scale?: number; rotate?: number}> = ({size, scale = 1, rotate = -2}) => (
  <svg width={size} height={size} viewBox="0 0 64 64" style={{transform: `scale(${scale}) rotate(${rotate}deg)`, flex: "none"}}>
    <path d={SEAL_PATH} fill={SEAL} />
    <path d="M20 33l8.5 9L45 22" fill="none" stroke="#f3ead8" strokeWidth="9" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

type Beat = {from: number; dur: number; at: string; title: string; line: string; token: string};
const BEATS: Beat[] = [
  {from: 0, dur: 240, at: "0:00", title: "Today\u2019s plan first", line: "Urgent work owns the minutes. Far-future work waits.", token: "09:00 \u00b7 \u25f7 QUEUED"},
  {from: 240, dur: 360, at: "0:08", title: "Verify evidence", line: "A link alone caps the score. Checked content lifts the cap.", token: "CHECK 64 \u2192 DO 82"},
  {from: 600, dur: 300, at: "0:20", title: "Trap refused", line: "$100k prize, $50 deposit. Paid entry never enters the plan.", token: "\u00d7 SKIP 5"},
  {from: 900, dur: 540, at: "0:30", title: "Import. Approve. Sync.", line: "A GitHub issue enters the queue through the connector. Approval joins the plan; sync writes back.", token: "issue \u2192 queue \u2192 plan"},
  {from: 1440, dur: 360, at: "0:48", title: "Every claim checkable", line: "/api/evidence says proven, false, or not yet. Nothing is dressed up.", token: "evidence before hours"},
];

const BeatView: React.FC<{beat: Beat}> = ({beat}) => {
  const frame = useCurrentFrame(); // local to this Sequence
  const {fps} = useVideoConfig();
  const enter = interpolate(frame, [0, 14], [0, 1], {extrapolateRight: "clamp"});
  // Verify beat: 64 holds, then cuts to 82 at 5s in (the owner Verify click).
  const verified = beat.from === 240 && frame >= 150;
  // Trap beat: SKIP stamp lands once at 1s in, then holds still.
  const stamp = spring({frame: Math.max(0, frame - 30), fps, config: {damping: 14, stiffness: 220}});
  const token =
    beat.from === 240 ? (verified ? "DO 82 \u00b7 cap lifted" : "CHECK 64 \u00b7 link only, capped") : beat.token;
  return (
    <div style={{opacity: enter, transform: `translateY(${(1 - enter) * 18}px)`, marginTop: 120}}>
      <div style={{fontFamily: MONO, fontSize: 26, letterSpacing: 5, color: GREEN, fontWeight: 800}}>
        {beat.at} / 1:00
      </div>
      <h1 style={{fontFamily: SERIF, fontWeight: 700, fontSize: 104, lineHeight: 1.02, margin: "22px 0 18px", letterSpacing: -1}}>
        {beat.title}
      </h1>
      <p style={{fontSize: 40, lineHeight: 1.35, color: "#3d3f36", maxWidth: 1250, margin: 0}}>{beat.line}</p>
      <div
        style={{
          display: "inline-block", marginTop: 44, padding: "12px 26px",
          fontFamily: MONO, fontSize: 34, fontWeight: 800, letterSpacing: 1,
          color: "#fff", background: beat.from === 600 ? SEAL : GREEN,
          transform:
            beat.from === 600
              ? `scale(${1.7 - stamp * 0.7}) rotate(${-9 + stamp * 7}deg)`
              : "rotate(-1.5deg)",
          opacity: beat.from === 600 ? Math.min(1, stamp * 1.6) : 1,
        }}
      >
        {token}
      </div>
    </div>
  );
};

export const WarrantDemo: React.FC = () => {
  const frame = useCurrentFrame();
  const {fps, durationInFrames} = useVideoConfig();
  // Seal stamps once at open, then is furniture. No per-beat re-stamp.
  const open = spring({frame, fps, config: {damping: 15, stiffness: 200}});
  const progress = interpolate(frame, [0, durationInFrames], [0, 100], {extrapolateRight: "clamp"});
  return (
    <AbsoluteFill style={{background: PAPER, color: INK, fontFamily: SANS, padding: "80px 100px 170px"}}>
      <div style={{display: "flex", alignItems: "center", gap: 26}}>
        <Seal size={104} scale={1.55 - open * 0.55} rotate={-10 + open * 8} />
        <div>
          <div style={{fontSize: 58, fontWeight: 800, letterSpacing: -2, lineHeight: 1}}>Warrant</div>
          <div style={{fontFamily: MONO, fontSize: 19, letterSpacing: 5, textTransform: "uppercase", color: MUT, marginTop: 8}}>
            evidence before hours
          </div>
        </div>
      </div>
      {BEATS.map((b) => (
        <Sequence key={b.from} from={b.from} durationInFrames={b.dur}>
          <BeatView beat={b} />
        </Sequence>
      ))}
      {/* Bottom 160px stays caption-safe; progress is one honest total bar. */}
      <div style={{position: "absolute", left: 0, right: 0, bottom: 0, height: 8, background: "#cfd6cc"}}>
        <div style={{width: `${progress}%`, height: "100%", background: SEAL}} />
      </div>
    </AbsoluteFill>
  );
};
