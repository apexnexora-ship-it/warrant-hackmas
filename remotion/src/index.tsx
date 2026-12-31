import {registerRoot} from "remotion";
import React from "react";
import {Composition} from "remotion";
import {WarrantDemo} from "./WarrantDemo";
const Root: React.FC = () => (
  <Composition id="WarrantDemo" component={WarrantDemo} durationInFrames={1800} fps={30} width={1920} height={1080} />
);
registerRoot(Root);
