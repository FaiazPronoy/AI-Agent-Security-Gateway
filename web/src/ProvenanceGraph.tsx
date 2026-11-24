import { useLayoutEffect, useRef, useState } from "react";
import type { Graph, GraphNode } from "./api";

const NODE_H = 52;
const GAP = 14;

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function tone(node: GraphNode, blockedSink: boolean): string {
  if (node.type === "source") return node.trust === "trusted" ? "ok" : "deny";
  if (node.type === "argument") {
    return node.status === "blocked" ? "deny" : node.status === "ok" ? "ok" : "neutral";
  }
  return blockedSink ? "deny" : "ok";
}

function caption(node: GraphNode, blockedSink: boolean): string {
  if (node.type === "source") return node.provenance ?? "source";
  if (node.type === "argument") {
    if (node.status === "blocked") return "argument, blocked";
    return node.status === "ok" ? "argument, verified" : "argument, unprotected";
  }
  return blockedSink ? "sink, not executed" : "sink";
}

interface Placed extends GraphNode {
  x: number;
  y: number;
  w: number;
}

export function ProvenanceGraph({ graph, blocked }: { graph: Graph; blocked: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);

  useLayoutEffect(() => {
    const element = box.current;
    if (!element) return undefined;
    const update = () => setWidth(Math.max(280, element.clientWidth));
    update();
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const columns: GraphNode[][] = [
    graph.nodes.filter((node) => node.type === "source"),
    graph.nodes.filter((node) => node.type === "argument"),
    graph.nodes.filter((node) => node.type === "sink"),
  ];
  const stacked = width < 620;
  const placed = new Map<string, Placed>();
  let height: number;

  if (stacked) {
    let y = 0;
    columns.forEach((column) => {
      if (!column.length) return;
      const w = (width - GAP * (column.length > 1 ? 1 : 0)) / Math.min(column.length, 2);
      column.forEach((node, index) => {
        const rowIndex = Math.floor(index / 2);
        placed.set(node.id, {
          ...node,
          w,
          x: column.length > 1 ? (index % 2) * (w + GAP) : 0,
          y: y + rowIndex * (NODE_H + GAP),
        });
      });
      y += Math.ceil(column.length / 2) * (NODE_H + GAP) + 26;
    });
    height = Math.max(NODE_H, y - 26 - GAP);
  } else {
    const nodeWidth = Math.min(210, (width - 2 * 64) / 3);
    const tallest = Math.max(...columns.map((column) => column.length), 1);
    height = tallest * NODE_H + (tallest - 1) * GAP;
    const step = (width - nodeWidth) / 2;
    columns.forEach((column, columnIndex) => {
      const used = column.length * NODE_H + Math.max(0, column.length - 1) * GAP;
      column.forEach((node, index) => {
        placed.set(node.id, {
          ...node,
          w: nodeWidth,
          x: columnIndex * step,
          y: (height - used) / 2 + index * (NODE_H + GAP),
        });
      });
    });
  }

  const maxChars = (w: number) => Math.max(10, Math.floor((w - 20) / 7));

  return (
    <div ref={box} className="graph">
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`Provenance graph with ${graph.nodes.length} nodes, from data sources through arguments to the tool`}
      >
        <defs>
          {["deny", "ok", "neutral"].map((name) => (
            <marker key={name} id={`arrow-${name}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M0 0 8 4 0 8z" className={`arrow ${name}`} />
            </marker>
          ))}
        </defs>
        {graph.edges.map((edge) => {
          const from = placed.get(edge.from);
          const to = placed.get(edge.to);
          if (!from || !to) return null;
          const name = tone(from, blocked) === "deny" || tone(to, blocked) === "deny" && from.type !== "source"
            ? tone(from, blocked) === "ok" ? "neutral" : "deny"
            : tone(from, blocked) === "ok" ? "ok" : "neutral";
          const dashed = edge.kind === "session-taint";
          let d: string;
          if (stacked) {
            const x1 = from.x + from.w / 2;
            const y1 = from.y + NODE_H;
            const x2 = to.x + to.w / 2;
            const y2 = to.y - 2;
            const mid = (y1 + y2) / 2;
            d = `M${x1} ${y1} C${x1} ${mid} ${x2} ${mid} ${x2} ${y2}`;
          } else {
            const x1 = from.x + from.w;
            const y1 = from.y + NODE_H / 2;
            const x2 = to.x - 2;
            const y2 = to.y + NODE_H / 2;
            const mid = (x1 + x2) / 2;
            d = `M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`;
          }
          return (
            <path
              key={`${edge.from}-${edge.to}-${edge.kind}`}
              d={d}
              className={`edge ${name}`}
              strokeDasharray={dashed ? "5 4" : undefined}
              markerEnd={`url(#arrow-${name})`}
            >
              <title>{edge.kind}</title>
            </path>
          );
        })}
        {[...placed.values()].map((node) => {
          const nodeTone = tone(node, blocked);
          const text = caption(node, blocked);
          return (
            <g key={node.id} transform={`translate(${node.x} ${node.y})`}>
              <title>{`${node.label}: ${text}`}</title>
              <rect width={node.w} height={NODE_H} rx="4" className={`node ${nodeTone}`} />
              <text x="10" y="22" className="node-label">{clip(node.label, maxChars(node.w))}</text>
              <text x="10" y="40" className="node-caption">{clip(text, maxChars(node.w) + 3)}</text>
            </g>
          );
        })}
      </svg>
      <p className="legend">
        Solid lines are traced values. Dashed lines mean the session read untrusted content.
      </p>
    </div>
  );
}
