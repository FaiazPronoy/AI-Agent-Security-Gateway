import { useLayoutEffect, useRef, useState } from "react";
import type { Graph, GraphNode } from "./api";

const NODE_H = 52;
const GAP = 14;

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export type SinkState = "blocked" | "held" | "ran";

function tone(node: GraphNode, sink: SinkState): string {
  if (node.type === "source") return node.trust === "trusted" ? "ok" : "deny";
  if (node.type === "argument") {
    return node.status === "blocked" ? "deny" : node.status === "ok" ? "ok" : "neutral";
  }
  return sink === "blocked" ? "deny" : sink === "held" ? "wait" : "ok";
}

function caption(node: GraphNode, sink: SinkState): string {
  if (node.type === "source") return node.provenance ?? "source";
  if (node.type === "argument") {
    if (node.status === "blocked") return "argument, blocked";
    return node.status === "ok" ? "argument, verified" : "argument, no source rule";
  }
  if (sink === "blocked") return "tool, not executed";
  return sink === "held" ? "tool, waiting for a human" : "tool, executed";
}

interface Placed extends GraphNode {
  x: number;
  y: number;
  w: number;
}

function TraceList({ graph, sink }: { graph: Graph; sink: SinkState }) {
  const byId = new Map(graph.nodes.map((node) => [node.id, node]));
  const target = graph.nodes.find((node) => node.type === "sink");
  const tainted = graph.edges
    .filter((edge) => edge.kind === "session-taint")
    .map((edge) => byId.get(edge.from))
    .filter((node): node is GraphNode => Boolean(node));
  return (
    <ol className="trace" aria-label="Provenance of each argument">
      {graph.nodes
        .filter((node) => node.type === "argument")
        .map((node) => {
          const sources = graph.edges
            .filter((edge) => edge.to === node.id)
            .map((edge) => byId.get(edge.from))
            .filter((item): item is GraphNode => Boolean(item));
          return (
            <li key={node.id} className={tone(node, sink)}>
              <span className="mono strong">{node.label}</span>
              <span className="muted">{caption(node, sink)}</span>
              {sources.map((source) => (
                <span key={source.id} className={`trace-source ${tone(source, sink)}`}>
                  from <span className="mono">{source.label}</span> ({source.provenance})
                </span>
              ))}
            </li>
          );
        })}
      {tainted.length > 0 && (
        <li className="deny">
          <span className="strong">Session exposure</span>
          {tainted.map((source) => (
            <span key={source.id} className="trace-source deny">
              read <span className="mono">{source.label}</span> ({source.provenance})
            </span>
          ))}
        </li>
      )}
      {target && (
        <li className={tone(target, sink)}>
          <span className="mono strong">{target.label}</span>
          <span className="muted">{caption(target, sink)}</span>
        </li>
      )}
    </ol>
  );
}

export function ProvenanceGraph({ graph, sink }: { graph: Graph; sink: SinkState }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);

  useLayoutEffect(() => {
    const element = box.current;
    if (!element) return undefined;
    // clientWidth includes the padding, so the svg would be wider than the room inside it
    // and the tool on the right would be cut off.
    const update = () => {
      const style = window.getComputedStyle(element);
      const padding = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
      setWidth(Math.max(280, Math.floor(element.clientWidth - (padding || 0))));
    };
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
  if (width < 620) {
    return (
      <div ref={box} className="graph">
        <TraceList graph={graph} sink={sink} />
      </div>
    );
  }

  const placed = new Map<string, Placed>();
  const nodeWidth = Math.min(210, (width - 2 * 64) / 3);
  const tallest = Math.max(...columns.map((column) => column.length), 1);
  const height = tallest * NODE_H + (tallest - 1) * GAP;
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
          const name = tone(from, sink);
          const dashed = edge.kind === "session-taint";
          const x1 = from.x + from.w;
          const y1 = from.y + NODE_H / 2;
          const x2 = to.x - 2;
          const y2 = to.y + NODE_H / 2;
          const mid = (x1 + x2) / 2;
          const d = `M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`;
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
          const nodeTone = tone(node, sink);
          const text = caption(node, sink);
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
